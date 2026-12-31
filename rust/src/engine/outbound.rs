//! Outbound policy v1. Cryptography is provided exclusively by rPGP.
//! Stateless and fail closed: no legacy fallback, network, storage or logging.
use super::*;
use pgp::composed::{
    EncryptionCaps, KeyType, MessageBuilder, SecretKeyParamsBuilder, SubkeyParamsBuilder,
    SubpacketConfig,
};
use pgp::crypto::{
    aead::{AeadAlgorithm, ChunkSize},
    ecc_curve::ECCCurve,
    sym::SymmetricKeyAlgorithm,
};
use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};
use pgp::packet::{SecretKey, SecretSubkey};
use pgp::types::{
    EddsaLegacyPublicParams, KeyVersion, PublicParams, S2kParams, SecretParams, SigningKey,
    StringToKey, Timestamp,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng, Rng, TryRng};
use serde::Deserialize;

pub const POLICY_VERSION: u32 = 1;
pub const DEFAULT_EXPIRY_SECS: u32 = 2 * 365 * 86_400;
pub const MAX_KEY_INPUT: usize = 1024 * 1024;
pub const MAX_OPTIONS: usize = 16 * 1024;
pub const MAX_PASSPHRASE: usize = 1024;
pub const MAX_REPROTECT_COMPONENTS: usize = 32;
/// Largest payload `encrypt` and `sign_encrypt` accept: its armored message
/// (about 4/3 larger, plus line breaks) stays within `MAX_INPUT`, so our own
/// receiver reads it.
pub const MAX_ENCRYPT_PAYLOAD: usize = 32 * 1024 * 1024;
/// Smallest RSA modulus a v4 recipient may have (RFC 9580 §12.4: 3072 bits
/// or more for new keys; NIST SP 800-57 rates it at 128-bit strength).
pub const RSA_MIN_BITS: usize = 3072;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    #[default]
    Modern,
    NistCurves,
    /// GnuPG's layout, for correspondents whose software reads only v4 keys
    /// and SEIPD v1: an Ed25519 (EdDSALegacy) [SC] primary key and a Cv25519
    /// (ECDH) encryption subkey, both v4.
    V4Compatible,
}
fn schema() -> u32 {
    POLICY_VERSION
}
fn expiry() -> u32 {
    DEFAULT_EXPIRY_SECS
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyGenerationOptions {
    #[serde(default = "schema")]
    pub schema_version: u32,
    #[serde(default)]
    pub profile: Profile,
    pub user_id: String,
    #[serde(default = "expiry")]
    pub expires_in_secs: u32,
}
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SigningOptions {
    #[serde(default = "schema")]
    pub schema_version: u32,
    pub signing_key_fingerprint: Option<String>,
}
impl Default for SigningOptions {
    fn default() -> Self {
        Self {
            schema_version: POLICY_VERSION,
            signing_key_fingerprint: None,
        }
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionOptions {
    #[serde(default = "schema")]
    pub schema_version: u32,
    pub recipient_fingerprints: Vec<String>,
    pub sender_fingerprint: String,
    #[serde(default)]
    pub encryption_keys: std::collections::BTreeMap<String, String>,
}

pub struct GeneratedKeyMaterial {
    pub key: KeySummary,
    pub profile: Profile,
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<Vec<u8>>,
    /// A public certificate carrying its valid primary-key revocation.
    pub revocation: Zeroizing<Vec<u8>>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecipientSelection {
    pub fingerprint: String,
    pub encryption_key_fingerprint: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EncryptionPlan {
    pub policy_version: u32,
    pub cipher: &'static str,
    pub aead: &'static str,
    pub seipd_version: u8,
    pub recipients: Vec<RecipientSelection>,
}

pub fn capabilities() -> serde_json::Value {
    serde_json::json!({"schema_version": 1, "policy_version": POLICY_VERSION,
        "profiles": ["modern", "nist_curves", "v4_compatible"], "default_profile": "modern",
        "key_version": 6, "key_versions": [6, 4], "hash": "sha256", "ciphers": ["aes256", "aes128"],
        "aead": "gcm", "seipd_version": 2, "seipd_versions": [2, 1], "compression": false,
        "v4_encryption": true, "rsa_min_bits": RSA_MIN_BITS,
        "secret_key_protection": {"cipher":"aes256", "aead":"gcm", "s2k":"argon2id", "memory_kib":65536, "passes":3, "parallelism":1},
        "default_expiry_secs": DEFAULT_EXPIRY_SECS, "max_recipients": MAX_SESSION_KEYS,
        "max_key_input": MAX_KEY_INPUT, "max_payload": MAX_ENCRYPT_PAYLOAD,
        "max_signed_payload": MAX_INPUT, "max_reprotect_components": MAX_REPROTECT_COMPONENTS,
        "v4_legacy_signing": true,
        "client_defaults": {"sign":false, "encrypt":false, "sign_when_encrypting":true,
            "encrypt_to_self":true, "attach_public_key":false, "publish_public_key":false,
            "format":"pgp_mime", "passphrase_cache_secs":300},
        "operations": ["generate_key", "merge_certificates", "reprotect_secret", "sign_detached", "plan_encryption", "encrypt", "sign_encrypt"]})
}

pub fn options<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, EngineError> {
    if bytes.len() > MAX_OPTIONS {
        return Err(EngineError::TooLarge);
    }
    serde_json::from_slice(bytes).map_err(|_| EngineError::InvalidOptions)
}
fn check_schema(version: u32) -> Result<(), EngineError> {
    if version != POLICY_VERSION {
        return Err(EngineError::InvalidOptions);
    }
    Ok(())
}
fn clock(now: SystemTime) -> Result<Timestamp, EngineError> {
    let seconds = now_secs(now);
    if seconds == 0 || seconds > u64::from(u32::MAX) {
        return Err(EngineError::InvalidOptions);
    }
    Ok(Timestamp::from_secs(seconds as u32))
}
/// The system generator, probed first: rPGP takes only an infallible one,
/// which panics if the system fails after the probe.
fn rng() -> Result<UnwrapErr<SysRng>, EngineError> {
    SysRng
        .try_fill_bytes(&mut [0u8; 32])
        .map_err(|_| EngineError::RandomnessUnavailable)?;
    Ok(UnwrapErr(SysRng))
}
fn password(bytes: &[u8]) -> Result<Password, EngineError> {
    if bytes.is_empty() {
        return Err(EngineError::PassphraseRequired);
    }
    if bytes.len() > MAX_PASSPHRASE {
        return Err(EngineError::TooLarge);
    }
    Ok(Password::from(bytes))
}
fn fp(key: &impl KeyDetails) -> String {
    hex(key.fingerprint().as_bytes())
}
fn fingerprint(value: &str) -> Result<String, EngineError> {
    if !matches!(value.len(), 40 | 64) || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(EngineError::InvalidOptions);
    }
    Ok(value.to_ascii_uppercase())
}
fn strong_hash(sig: &Signature) -> bool {
    matches!(
        sig.hash_alg(),
        Some(HashAlgorithm::Sha256 | HashAlgorithm::Sha384 | HashAlgorithm::Sha512)
    )
}
fn signature_current(sig: &Signature, now: SystemTime) -> bool {
    in_force(sig, now, 0)
}
fn subpackets(key: &(impl KeyDetails + ?Sized), now: Timestamp) -> Result<Vec<Subpacket>, EngineError> {
    [
        SubpacketData::IssuerFingerprint(key.fingerprint()),
        SubpacketData::SignatureCreationTime(now),
    ]
    .into_iter()
    .map(|s| Subpacket::regular(s).map_err(|_| EngineError::Internal))
    .collect()
}
fn signature_config(
    key: &impl KeyDetails,
    typ: SignatureType,
    now: Timestamp,
) -> Result<SignatureConfig, EngineError> {
    let mut c = match key.version() {
        KeyVersion::V6 => SignatureConfig::v6(&mut rng()?, typ, key.algorithm(), HashAlgorithm::Sha256)
            .map_err(|_| EngineError::Internal)?,
        KeyVersion::V4 => SignatureConfig::v4(typ, key.algorithm(), HashAlgorithm::Sha256),
        _ => return Err(EngineError::PolicyViolation),
    };
    c.hashed_subpackets = subpackets(key, now)?;
    Ok(c)
}
fn retime(sig: &Signature, now: Timestamp, expiry: u32) -> Result<SignatureConfig, EngineError> {
    let mut c = sig.config().ok_or(EngineError::Internal)?.clone();
    c.hash_alg = HashAlgorithm::Sha256;
    c.hashed_subpackets.retain(|s| {
        !matches!(
            s.data,
            SubpacketData::SignatureCreationTime(_) | SubpacketData::KeyExpirationTime(_)
        )
    });
    c.hashed_subpackets.push(
        Subpacket::regular(SubpacketData::SignatureCreationTime(now))
            .map_err(|_| EngineError::Internal)?,
    );
    c.hashed_subpackets.push(
        Subpacket::regular(SubpacketData::KeyExpirationTime(
            // Zero is refused before keys are made: it would mean no expiry.
            pgp::types::ExpirationDuration::from_secs(
                std::num::NonZero::new(expiry).ok_or(EngineError::Internal)?,
            ),
        ))
        .map_err(|_| EngineError::Internal)?,
    );
    Ok(c)
}
fn protection() -> Result<S2kParams, EngineError> {
    let mut rng = rng()?;
    let mut salt = [0; 16];
    let mut nonce = vec![0; 12];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);
    Ok(S2kParams::Aead {
        sym_alg: SymmetricKeyAlgorithm::AES256,
        aead_mode: AeadAlgorithm::Gcm,
        s2k: StringToKey::Argon2 {
            salt,
            t: 3,
            p: 1,
            m_enc: 16,
        },
        nonce: nonce.into(),
    })
}

pub fn generate_key(
    options: &KeyGenerationOptions,
    passphrase: &[u8],
    now: SystemTime,
) -> Result<GeneratedKeyMaterial, EngineError> {
    check_schema(options.schema_version)?;
    let time = clock(now)?;
    let pw = password(passphrase)?;
    if options.user_id.is_empty()
        || options.user_id.len() > 1024
        || options.user_id.chars().any(char::is_control)
        || options.expires_in_secs == 0
        || options.expires_in_secs > 10 * 365 * 86400
        || u64::from(time.as_secs()) + u64::from(options.expires_in_secs) > u64::from(u32::MAX)
    {
        return Err(EngineError::InvalidOptions);
    }
    let (sign_type, encrypt_type) = match options.profile {
        Profile::Modern => (KeyType::Ed25519, KeyType::X25519),
        Profile::NistCurves => (
            KeyType::ECDSA(ECCCurve::P256),
            KeyType::ECDH(ECCCurve::P256),
        ),
        Profile::V4Compatible => return generate_v4(options, &pw, time, now),
    };
    let make_subkey = |kind, sign| {
        SubkeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(kind)
            .created_at(time)
            .can_sign(sign)
            .can_encrypt(if sign {
                EncryptionCaps::None
            } else {
                EncryptionCaps::All
            })
            .build()
            .map_err(|_| EngineError::Internal)
    };
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(sign_type.clone())
        .created_at(time)
        .can_certify(true)
        .can_sign(false)
        .primary_user_id(options.user_id.clone())
        .feature_seipd_v1(false)
        .feature_seipd_v2(true)
        .preferred_symmetric_algorithms(
            [SymmetricKeyAlgorithm::AES256, SymmetricKeyAlgorithm::AES128]
                .into_iter()
                .collect(),
        )
        .preferred_hash_algorithms(
            [
                HashAlgorithm::Sha256,
                HashAlgorithm::Sha384,
                HashAlgorithm::Sha512,
            ]
            .into_iter()
            .collect(),
        )
        .preferred_aead_algorithms(
            [
                (SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Gcm),
                (SymmetricKeyAlgorithm::AES128, AeadAlgorithm::Gcm),
            ]
            .into_iter()
            .collect(),
        )
        .subkeys(vec![
            make_subkey(sign_type, true)?,
            make_subkey(encrypt_type, false)?,
        ])
        .build()
        .map_err(|_| EngineError::Internal)?
        .generate(&mut rng()?)
        .map_err(|_| EngineError::Internal)?;
    finish_generated(key, options, &pw, time, now)
}

/// The `v4_compatible` profile: GnuPG's default layout. The primary key
/// certifies and signs (outbound signing accepts it since DEC-230); the
/// Cv25519 subkey uses rPGP's KDF parameters for the curve (SHA-256,
/// AES-128), as GnuPG does. It advertises SEIPD v1 only and no AEAD
/// preferences, so GnuPG correspondents encrypt replies they can read.
fn generate_v4(
    options: &KeyGenerationOptions,
    pw: &Password,
    time: Timestamp,
    now: SystemTime,
) -> Result<GeneratedKeyMaterial, EngineError> {
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V4)
        .key_type(KeyType::Ed25519Legacy)
        .created_at(time)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(options.user_id.clone())
        .feature_seipd_v1(true)
        .feature_seipd_v2(false)
        .preferred_symmetric_algorithms(
            [SymmetricKeyAlgorithm::AES256, SymmetricKeyAlgorithm::AES128]
                .into_iter()
                .collect(),
        )
        .preferred_hash_algorithms(
            [
                HashAlgorithm::Sha256,
                HashAlgorithm::Sha384,
                HashAlgorithm::Sha512,
            ]
            .into_iter()
            .collect(),
        )
        .subkeys(vec![SubkeyParamsBuilder::default()
            .version(KeyVersion::V4)
            .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
            .created_at(time)
            .can_encrypt(EncryptionCaps::All)
            .build()
            .map_err(|_| EngineError::Internal)?])
        .build()
        .map_err(|_| EngineError::Internal)?
        .generate(&mut rng()?)
        .map_err(|_| EngineError::Internal)?;
    finish_generated(key, options, pw, time, now)
}

fn finish_generated(
    mut key: SignedSecretKey,
    options: &KeyGenerationOptions,
    pw: &Password,
    time: Timestamp,
    now: SystemTime,
) -> Result<GeneratedKeyMaterial, EngineError> {
    // The upstream builder uses wall-clock signature times. Re-sign all components
    // with the caller's clock, SHA-256 and explicit expiry before protecting them.
    let empty = Password::empty();
    for sig in &mut key.details.direct_signatures {
        *sig = retime(sig, time, options.expires_in_secs)?
            .sign_key(&key.primary_key, &empty, key.primary_key.public_key())
            .map_err(|_| EngineError::Internal)?;
    }
    for user in &mut key.details.users {
        for sig in &mut user.signatures {
            *sig = retime(sig, time, options.expires_in_secs)?
                .sign_certification(
                    &key.primary_key,
                    key.primary_key.public_key(),
                    &empty,
                    Tag::UserId,
                    &user.id,
                )
                .map_err(|_| EngineError::Internal)?;
        }
    }
    for sub in &mut key.secret_subkeys {
        for sig in &mut sub.signatures {
            let mut config = retime(sig, time, options.expires_in_secs)?;
            config
                .hashed_subpackets
                .retain(|s| !matches!(s.data, SubpacketData::EmbeddedSignature(_)));
            config
                .unhashed_subpackets
                .retain(|s| !matches!(s.data, SubpacketData::EmbeddedSignature(_)));
            if sig.key_flags().sign() {
                let back = signature_config(&sub.key, SignatureType::KeyBinding, time)?
                    .sign_primary_key_binding(
                        &sub.key,
                        sub.key.public_key(),
                        &empty,
                        key.primary_key.public_key(),
                    )
                    .map_err(|_| EngineError::Internal)?;
                config.hashed_subpackets.push(
                    Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(back)))
                        .map_err(|_| EngineError::Internal)?,
                );
            }
            *sig = config
                .sign_subkey_binding(
                    &key.primary_key,
                    key.primary_key.public_key(),
                    &empty,
                    sub.key.public_key(),
                )
                .map_err(|_| EngineError::Internal)?;
        }
    }
    let public = key.to_public_key();
    let mut revoked = public.clone();
    revoked.details.revocation_signatures.push(
        signature_config(&key.primary_key, SignatureType::KeyRevocation, time)?
            .sign_key(&key.primary_key, &empty, key.primary_key.public_key())
            .map_err(|_| EngineError::Internal)?,
    );
    key.primary_key
        .set_password_with_s2k(pw, protection()?)
        .map_err(|_| EngineError::Internal)?;
    for sub in &mut key.secret_subkeys {
        sub.key
            .set_password_with_s2k(pw, protection()?)
            .map_err(|_| EngineError::Internal)?;
    }
    Ok(GeneratedKeyMaterial {
        key: Cert::new(&public).summary(Some(&key), now),
        profile: options.profile,
        public_key: public
            .to_armored_bytes(ArmorOptions::default())
            .map_err(|_| EngineError::Internal)?,
        secret_key: Zeroizing::new(
            key.to_armored_bytes(ArmorOptions::default())
                .map_err(|_| EngineError::Internal)?,
        ),
        revocation: Zeroizing::new(
            revoked
                .to_armored_bytes(ArmorOptions::default())
                .map_err(|_| EngineError::Internal)?,
        ),
    })
}

fn cert_metadata(cert: &SignedPublicKey, now: SystemTime) -> Result<&Signature, EngineError> {
    let state = Cert::new(cert);
    match state.validity(now) {
        Validity::Expired => return Err(EngineError::KeyExpired),
        Validity::Revoked => return Err(EngineError::KeyRevoked),
        Validity::Valid => (),
        _ => return Err(EngineError::PolicyViolation),
    }
    // A subkey listed twice could hide a revocation in one listing: outbound
    // policy refuses such a certificate rather than merging it.
    let mut subkeys = std::collections::HashSet::new();
    if secs(cert.primary_key.created_at()) > now_secs(now)
        || !(allowed_signing(&cert.primary_key)
            || (cert.primary_key.algorithm() == PublicKeyAlgorithm::RSA
                && strong_rsa(&cert.primary_key)))
        || !state.users.iter().any(|(_, revoked)| !revoked)
        || !cert.public_subkeys.iter().all(|s| subkeys.insert(fp(&s.key)))
    {
        return Err(EngineError::PolicyViolation);
    }
    let signatures: Vec<&Signature> = if cert.primary_key.version() == KeyVersion::V6 {
        cert.details
            .direct_signatures
            .iter()
            .filter(|s| s.typ() == Some(SignatureType::Key))
            .collect()
    } else {
        state
            .users
            .iter()
            .filter(|(_, revoked)| !revoked)
            .flat_map(|(u, _)| u.signatures.iter())
            .filter(|s| {
                matches!(
                    s.typ(),
                    Some(
                        SignatureType::CertGeneric
                            | SignatureType::CertPersona
                            | SignatureType::CertCasual
                            | SignatureType::CertPositive
                    )
                )
            })
            .collect()
    };
    signatures
        .into_iter()
        .filter(|s| issued_by(s, &cert.primary_key))
        // One made on a clock running ahead is not in effect yet.
        .filter(|s| created(s) <= now_secs(now))
        .max_by_key(|s| created(s))
        .filter(|s| strong_hash(s) && signature_current(s, now))
        .ok_or(EngineError::PolicyViolation)
}
/// Native Ed25519 and P-256 ECDSA, and GnuPG's v4 Ed25519 (EdDSALegacy,
/// RFC 9580 §9.1: that encoding is for v4 keys only).
fn allowed_signing(key: &impl KeyDetails) -> bool {
    match key.public_params() {
        PublicParams::Ed25519(_) => true,
        PublicParams::ECDSA(p) => p.curve() == ECCCurve::P256,
        PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Ed25519 { .. }) => {
            key.version() == KeyVersion::V4
        }
        _ => false,
    }
}
/// Native X25519 and P-256 ECDH; on v4 keys also GnuPG's Cv25519 ECDH
/// (Curve25519Legacy, RFC 9580 §9.2: v4 only) and RSA of `RSA_MIN_BITS` or
/// more.
fn allowed_encryption(key: &impl KeyDetails) -> bool {
    match key.public_params() {
        PublicParams::X25519(_) => true,
        PublicParams::ECDH(p) => match p.curve_params.curve() {
            ECCCurve::P256 => true,
            ECCCurve::Curve25519Legacy => key.version() == KeyVersion::V4,
            _ => false,
        },
        PublicParams::RSA(_) => {
            matches!(key.algorithm(), PublicKeyAlgorithm::RSA | PublicKeyAlgorithm::RSAEncrypt)
                && strong_rsa(key)
        }
        _ => false,
    }
}
/// A v4 RSA key with a modulus of `RSA_MIN_BITS` or more. It may be a
/// certificate's primary key (GnuPG's RSA layout) or an encryption subkey;
/// outbound policy never signs with RSA.
fn strong_rsa(key: &impl KeyDetails) -> bool {
    let PublicParams::RSA(p) = key.public_params() else {
        return false;
    };
    // The serialized parameters begin with the modulus as an MPI, whose
    // two-octet header is its exact bit length (RFC 9580 §3.2).
    let bits = pgp::ser::Serialize::to_bytes(p)
        .ok()
        .and_then(|b| Some(usize::from(u16::from_be_bytes([*b.first()?, *b.get(1)?]))));
    key.version() == KeyVersion::V4 && bits.is_some_and(|bits| bits >= RSA_MIN_BITS)
}
fn binding<'a>(
    cert: &SignedPublicKey,
    sub: &'a pgp::composed::SignedPublicSubKey,
    now: SystemTime,
    signing: bool,
) -> Result<&'a Signature, EngineError> {
    let primary = &cert.primary_key;
    if secs(sub.key.created_at()) > now_secs(now) {
        return Err(EngineError::PolicyViolation);
    }
    let verified: Vec<&Signature> = sub
        .signatures
        .iter()
        .filter(|s| s.verify_subkey_binding(primary, &sub.key).is_ok())
        .collect();
    if verified
        .iter()
        .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation))
    {
        return Err(EngineError::KeyRevoked);
    }
    let sig = verified
        .into_iter()
        .filter(|s| s.typ() == Some(SignatureType::SubkeyBinding) && created(s) <= now_secs(now))
        .max_by_key(|s| created(s))
        .ok_or(EngineError::PolicyViolation)?;
    if !strong_hash(sig)
        || !signature_current(sig, now)
        || created(sig) < secs(sub.key.created_at())
    {
        return Err(EngineError::PolicyViolation);
    }
    if sig.key_expiration_time().and_then(|d| d.as_secs()).is_some_and(|d| {
        now_secs(now) >= secs(sub.key.created_at()) + u64::from(d)
    }) {
        return Err(EngineError::KeyExpired);
    }
    let flags = sig.key_flags();
    if signing {
        if !flags.sign() || !allowed_signing(&sub.key) {
            return Err(EngineError::NoSigningKey);
        }
        let back = sig
            .embedded_signature()
            .ok_or(EngineError::PolicyViolation)?;
        if !strong_hash(back)
            || !signature_current(back, now)
            || back.verify_primary_key_binding(&sub.key, primary).is_err()
        {
            return Err(EngineError::PolicyViolation);
        }
    } else if !(flags.encrypt_comms() || flags.encrypt_storage()) || !allowed_encryption(&sub.key) {
        return Err(EngineError::NoEncryptionKey);
    }
    Ok(sig)
}
fn select(
    cert: &SignedPublicKey,
    selected: Option<&str>,
    now: SystemTime,
    signing: bool,
) -> Result<usize, EngineError> {
    let selected = selected.map(fingerprint).transpose()?;
    let mut valid = Vec::new();
    for (index, sub) in cert.public_subkeys.iter().enumerate() {
        if selected.as_ref().is_some_and(|f| f != &fp(&sub.key)) {
            continue;
        }
        let check = binding(cert, sub, now, signing);
        if selected.is_some() {
            check?;
            return Ok(index);
        }
        if check.is_ok() {
            valid.push(index);
        }
    }
    valid
        .into_iter()
        .max_by_key(|i| {
            (
                secs(cert.public_subkeys[*i].key.created_at()),
                fp(&cert.public_subkeys[*i].key),
            )
        })
        .ok_or(if signing {
            EngineError::NoSigningKey
        } else {
            EngineError::NoEncryptionKey
        })
}
fn secret_key(bytes: &[u8]) -> Result<SignedSecretKey, EngineError> {
    if bytes.len() > MAX_KEY_INPUT {
        return Err(EngineError::TooLarge);
    }
    let (public, mut secret) = read_keys(bytes)?;
    if !public.is_empty() || secret.len() != 1 {
        return Err(EngineError::NoSecretKey);
    }
    Ok(secret.remove(0))
}
/// Outbound signing keys must be protected as `generate_key` protects them:
/// Argon2id with 64 MiB and 3 passes (RFC 9580's second recommendation, also
/// OpenPGP.js's default), at most 4 lanes, AES-256-GCM. An unprotected key
/// would sign with any passphrase, so it is refused.
fn check_protection(params: &SecretParams) -> Result<(), EngineError> {
    let SecretParams::Encrypted(e) = params else {
        return Err(EngineError::PolicyViolation);
    };
    match e.string_to_key_params() {
        S2kParams::Aead {
            sym_alg: SymmetricKeyAlgorithm::AES256,
            aead_mode: AeadAlgorithm::Gcm,
            s2k:
                StringToKey::Argon2 {
                    t: 3,
                    p: 1..=4,
                    m_enc: 16,
                    ..
                },
            ..
        } => Ok(()),
        _ => Err(EngineError::PolicyViolation),
    }
}

fn check_reprotection_input(version: KeyVersion, params: &SecretParams) -> Result<(), EngineError> {
    if !matches!(version, KeyVersion::V4 | KeyVersion::V6) {
        return Err(EngineError::PolicyViolation);
    }
    let SecretParams::Encrypted(encrypted) = params else {
        return Ok(());
    };
    // Usage 254 only: rPGP (since 0.22) parses usage 255, malleable CFB with
    // a two-octet checksum, as `MalleableCfb`, which falls to the refusal.
    let (cipher, s2k) = match encrypted.string_to_key_params() {
        S2kParams::Cfb { sym_alg, s2k, iv }
            if sym_alg.key_size() > 0
                && iv.len() == sym_alg.block_size()
                && !matches!(s2k, StringToKey::Argon2 { .. }) =>
        {
            (sym_alg, s2k)
        }
        S2kParams::Aead {
            sym_alg,
            aead_mode,
            s2k,
            nonce,
        } if matches!(
            aead_mode,
            AeadAlgorithm::Eax | AeadAlgorithm::Ocb | AeadAlgorithm::Gcm
        ) && matches!(
            sym_alg,
            SymmetricKeyAlgorithm::AES128
                | SymmetricKeyAlgorithm::AES192
                | SymmetricKeyAlgorithm::AES256
        ) && Some(nonce.len()) == aead_mode.nonce_size()
            && matches!(
                s2k,
                StringToKey::Argon2 { .. } | StringToKey::IteratedAndSalted { .. }
            ) =>
        {
            (sym_alg, s2k)
        }
        _ => return Err(EngineError::PolicyViolation),
    };
    if version == KeyVersion::V6
        && (!matches!(
            cipher,
            SymmetricKeyAlgorithm::AES128
                | SymmetricKeyAlgorithm::AES192
                | SymmetricKeyAlgorithm::AES256
        ) || matches!(s2k, StringToKey::Simple { .. }))
    {
        return Err(EngineError::PolicyViolation);
    }
    match s2k {
        StringToKey::Simple { hash_alg }
        | StringToKey::Salted { hash_alg, .. }
        | StringToKey::IteratedAndSalted { hash_alg, .. }
            if hash_alg.new_hasher().is_ok()
                && (version != KeyVersion::V6
                    || !matches!(
                        hash_alg,
                        HashAlgorithm::Md5 | HashAlgorithm::Sha1 | HashAlgorithm::Ripemd160
                    )) =>
        {
            Ok(())
        }
        StringToKey::Argon2 {
            t: 1..=3,
            p: p @ 1..=4,
            m_enc: m @ 3..=16,
            ..
        } if (1u32 << *m) >= 8 * u32::from(*p) => Ok(()),
        _ => Err(EngineError::PolicyViolation),
    }
}

/// Returns a protected copy only; never changes the caller's key or storage.
pub fn reprotect_secret(
    secret: &[u8],
    old_passphrase: &[u8],
    new_passphrase: &[u8],
    now: SystemTime,
) -> Result<Import, EngineError> {
    clock(now)?;
    if old_passphrase.len() > MAX_PASSPHRASE {
        return Err(EngineError::TooLarge);
    }
    let new_password = password(new_passphrase)?;
    let old_password = Password::from(old_passphrase);
    let mut key = secret_key(secret)?;
    if key.secret_subkeys.len() >= MAX_REPROTECT_COMPONENTS {
        return Err(EngineError::TooLarge);
    }
    check_reprotection_input(key.primary_key.version(), key.primary_key.secret_params())?;
    for sub in &key.secret_subkeys {
        check_reprotection_input(sub.key.version(), sub.key.secret_params())?;
    }
    let public = key.to_public_key();
    if matches!(
        Cert::new(&public).validity(now),
        Validity::Broken | Validity::Unsupported
    ) {
        return Err(EngineError::PolicyViolation);
    }
    key.primary_key
        .remove_password(&old_password)
        .map_err(|_| EngineError::BadPassphrase)?;
    key.primary_key
        .set_password_with_s2k(&new_password, protection()?)
        .map_err(|_| EngineError::Internal)?;
    for sub in &mut key.secret_subkeys {
        sub.key
            .remove_password(&old_password)
            .map_err(|_| EngineError::BadPassphrase)?;
        sub.key
            .set_password_with_s2k(&new_password, protection()?)
            .map_err(|_| EngineError::Internal)?;
    }
    let armored = Zeroizing::new(
        key.to_armored_bytes(ArmorOptions::default())
            .map_err(|_| EngineError::Internal)?,
    );
    if armored.len() > MAX_KEY_INPUT {
        return Err(EngineError::TooLarge);
    }
    Ok(Import {
        keys: vec![Cert::new(&public).summary(Some(&key), now)],
        armored,
    })
}
/// The primary key may sign data now: the certificate passes outbound
/// policy, its current self-signature carries the sign flag, and the
/// incoming rule (`Cert::primary_may_sign`) agrees.
fn primary_signing(state: &Cert<'_>, now: SystemTime) -> Result<(), EngineError> {
    if cert_metadata(state.cert, now)?.key_flags().sign()
        && allowed_signing(&state.cert.primary_key)
        && state.primary_may_sign(now)
    {
        Ok(())
    } else {
        Err(EngineError::NoSigningKey)
    }
}

/// A signing key unlocked for one call: the primary key or a subkey.
enum Unlocked {
    Primary(SecretKey),
    Subkey(SecretSubkey),
}
impl Unlocked {
    fn key(&self) -> &dyn SigningKey {
        match self {
            Unlocked::Primary(k) => k,
            Unlocked::Subkey(k) => k,
        }
    }
}

/// The signing key, unlocked for this call. Its standing is judged on the
/// sender's certificate as the app currently stores it (in `certs`), not on
/// the copy inside the secret key: a revocation imported later must stop it.
/// A valid signing subkey is preferred; the primary key signs when it is
/// selected by its fingerprint, or when nothing is selected and no subkey
/// may sign. An explicitly selected subkey never falls back.
fn signer(
    key: &SignedSecretKey,
    certs: &[u8],
    options: &SigningOptions,
    passphrase: &[u8],
    now: SystemTime,
) -> Result<Unlocked, EngineError> {
    check_schema(options.schema_version)?;
    clock(now)?;
    if certs.len() > MAX_KEY_INPUT {
        return Err(EngineError::TooLarge);
    }
    let (bundle, secret) = read_keys(certs)?;
    if !secret.is_empty() {
        return Err(EngineError::InvalidOptions);
    }
    let primary = fp(&key.primary_key);
    let mut own = bundle.into_iter().filter(|c| fp(&c.primary_key) == primary);
    let public = own.next().ok_or(EngineError::InvalidOptions)?;
    if own.next().is_some() {
        return Err(EngineError::InvalidOptions);
    }
    cert_metadata(&public, now)?;
    // A revocation kept only in the secret key's own copy applies as well.
    let own = key.to_public_key();
    if cert_metadata(&own, now) == Err(EngineError::KeyRevoked) {
        return Err(EngineError::KeyRevoked);
    }
    let selected = options
        .signing_key_fingerprint
        .as_deref()
        .map(fingerprint)
        .transpose()?;
    let index = if selected.as_deref() == Some(primary.as_str()) {
        None
    } else {
        match select(&public, selected.as_deref(), now, true) {
            Ok(index) => Some(index),
            Err(EngineError::NoSigningKey) if selected.is_none() => None,
            Err(error) => return Err(error),
        }
    };
    let Some(index) = index else {
        primary_signing(&Cert::new(&public), now)?;
        let primary = &key.primary_key;
        check_protection(primary.secret_params())?;
        let pw = password(passphrase)?;
        // rPGP's plain secret parameters zeroize on drop; keep this copy in this call only.
        return primary
            .unlock(&pw, |_, plain| {
                SecretKey::new(primary.public_key().clone(), SecretParams::Plain(plain.clone()))
            })
            .map_err(|_| EngineError::BadPassphrase)?
            .map(Unlocked::Primary)
            .map_err(|_| EngineError::Internal);
    };
    let fingerprint = fp(&public.public_subkeys[index].key);
    if own.public_subkeys.iter().any(|o| {
        fp(&o.key) == fingerprint && binding(&own, o, now, true) == Err(EngineError::KeyRevoked)
    }) {
        return Err(EngineError::KeyRevoked);
    }
    let sub = &key
        .secret_subkeys
        .iter()
        .find(|s| fp(&s.key) == fingerprint)
        .ok_or(EngineError::NoSigningKey)?
        .key;
    check_protection(sub.secret_params())?;
    let pw = password(passphrase)?;
    // rPGP's plain secret parameters zeroize on drop; keep this copy in this call only.
    sub.unlock(&pw, |_, plain| {
        SecretSubkey::new(sub.public_key().clone(), SecretParams::Plain(plain.clone()))
    })
    .map_err(|_| EngineError::BadPassphrase)?
    .map(Unlocked::Subkey)
    .map_err(|_| EngineError::Internal)
}

/// `certs` must hold the sender's own current public certificate.
pub fn sign_detached(
    data: &[u8],
    certs: &[u8],
    secret: &[u8],
    passphrase: &[u8],
    options: &SigningOptions,
    now: SystemTime,
) -> Result<Vec<u8>, EngineError> {
    check_size(data)?;
    let key = secret_key(secret)?;
    let unlocked = signer(&key, certs, options, passphrase, now)?;
    let signature = DetachedSignature::sign_binary_data_with_subpackets(
        &mut rng()?,
        &Box::new(unlocked.key()),
        &Password::empty(),
        HashAlgorithm::Sha256,
        data,
        SubpacketConfig::UserDefined {
            hashed: subpackets(unlocked.key(), clock(now)?)?,
            unhashed: vec![],
        },
    )
    .map_err(|_| EngineError::Internal)?;
    signature
        .to_armored_bytes(ArmorOptions::default())
        .map_err(|_| EngineError::Internal)
}

/// The negotiated container: SEIPD v2 with AES-GCM, or SEIPD v1 (MDC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Container {
    cipher: SymmetricKeyAlgorithm,
    seipd_v2: bool,
}

fn prepare(
    certs: &[u8],
    options: &EncryptionOptions,
    now: SystemTime,
) -> Result<(Vec<SignedPublicKey>, Vec<usize>, Container), EngineError> {
    check_schema(options.schema_version)?;
    clock(now)?;
    if certs.len() > MAX_KEY_INPUT
        || options.recipient_fingerprints.len() > MAX_SESSION_KEYS
        || options.encryption_keys.len() > MAX_SESSION_KEYS
    {
        return Err(EngineError::TooLarge);
    }
    if options.recipient_fingerprints.is_empty() {
        return Err(EngineError::InvalidOptions);
    }
    let mut fingerprints = options
        .recipient_fingerprints
        .iter()
        .map(|f| fingerprint(f))
        .collect::<Result<Vec<_>, _>>()?;
    fingerprints.push(fingerprint(&options.sender_fingerprint)?);
    fingerprints.sort();
    fingerprints.dedup();
    if fingerprints.len() > MAX_SESSION_KEYS {
        return Err(EngineError::TooLarge);
    }
    // Explicit primary fingerprints are the caller's acceptance decision. Never
    // encrypt to extra certificates merely because they occur in the input bundle.
    // Only selected certificates count towards MAX_SESSION_KEYS; the
    // bundle itself is bounded by MAX_KEY_INPUT.
    let (public, secret) = read_keys(certs)?;
    if !secret.is_empty() {
        return Err(EngineError::InvalidOptions);
    }
    let mut selected = Vec::new();
    let mut indices = Vec::new();
    // SEIPD v2 only when every key advertises it (feature 0x08; GnuPG's
    // 0x02 does not count), then with a GCM pair all of them list.
    let mut all_v2 = true;
    let (mut gcm256, mut gcm128, mut aes256, mut aes128) = (true, true, true, true);
    for fingerprint in &fingerprints {
        let mut matches = public.iter().filter(|k| fp(&k.primary_key) == *fingerprint);
        let cert = matches.next().ok_or(EngineError::RecipientKeyNotAccepted)?;
        if matches.next().is_some() {
            return Err(EngineError::InvalidOptions);
        }
        let meta = cert_metadata(cert, now)?;
        all_v2 &= meta.features().is_some_and(|f| f.seipd_v2());
        let listed = |cipher| meta.preferred_symmetric_algs().contains(&cipher);
        let gcm = |cipher| {
            listed(cipher)
                && meta
                    .preferred_aead_algs()
                    .contains(&(cipher, AeadAlgorithm::Gcm))
        };
        gcm256 &= gcm(SymmetricKeyAlgorithm::AES256);
        gcm128 &= gcm(SymmetricKeyAlgorithm::AES128);
        aes256 &= listed(SymmetricKeyAlgorithm::AES256);
        aes128 &= listed(SymmetricKeyAlgorithm::AES128);
        let explicit = options.encryption_keys.get(fingerprint).map(String::as_str);
        indices.push(select(cert, explicit, now, false)?);
        selected.push(cert.clone());
    }
    if options
        .encryption_keys
        .keys()
        .any(|f| !fingerprints.contains(f))
    {
        return Err(EngineError::InvalidOptions);
    }
    // Any key without SEIPD v2 makes the whole message SEIPD v1, with no
    // AEAD fallback inside it: one container for every recipient.
    let (aes256, aes128) = if all_v2 { (gcm256, gcm128) } else { (aes256, aes128) };
    let cipher = if aes256 {
        SymmetricKeyAlgorithm::AES256
    } else if aes128 {
        SymmetricKeyAlgorithm::AES128
    } else {
        return Err(EngineError::NoCommonAlgorithm);
    };
    Ok((selected, indices, Container { cipher, seipd_v2: all_v2 }))
}
fn plan(certs: &[SignedPublicKey], indices: &[usize], container: Container) -> EncryptionPlan {
    EncryptionPlan {
        policy_version: POLICY_VERSION,
        cipher: if container.cipher == SymmetricKeyAlgorithm::AES256 {
            "aes256"
        } else {
            "aes128"
        },
        aead: if container.seipd_v2 { "gcm" } else { "none" },
        seipd_version: if container.seipd_v2 { 2 } else { 1 },
        recipients: certs
            .iter()
            .zip(indices)
            .map(|(c, i)| RecipientSelection {
                fingerprint: fp(&c.primary_key),
                encryption_key_fingerprint: fp(&c.public_subkeys[*i].key),
            })
            .collect(),
    }
}
pub fn plan_encryption(
    certs: &[u8],
    options: &EncryptionOptions,
    now: SystemTime,
) -> Result<EncryptionPlan, EngineError> {
    let (certs, indices, container) = prepare(certs, options, now)?;
    Ok(plan(&certs, &indices, container))
}
pub fn encrypt(
    data: &[u8],
    certs: &[u8],
    options: &EncryptionOptions,
    now: SystemTime,
) -> Result<(EncryptionPlan, Vec<u8>), EngineError> {
    encrypt_inner(data, certs, options, None, now)
}
pub fn sign_encrypt(
    data: &[u8],
    certs: &[u8],
    options: &EncryptionOptions,
    secret: &[u8],
    passphrase: &[u8],
    signing: &SigningOptions,
    now: SystemTime,
) -> Result<(EncryptionPlan, Vec<u8>), EngineError> {
    check_payload(data)?;
    let key = secret_key(secret)?;
    if fp(&key.primary_key) != fingerprint(&options.sender_fingerprint)? {
        return Err(EngineError::PolicyViolation);
    }
    let unlocked = signer(&key, certs, signing, passphrase, now)?;
    encrypt_inner(data, certs, options, Some(unlocked.key()), now)
}
fn check_payload(data: &[u8]) -> Result<(), EngineError> {
    if data.len() > MAX_ENCRYPT_PAYLOAD {
        return Err(EngineError::TooLarge);
    }
    Ok(())
}
fn encrypt_inner(
    data: &[u8],
    certs: &[u8],
    options: &EncryptionOptions,
    signer: Option<&dyn SigningKey>,
    now: SystemTime,
) -> Result<(EncryptionPlan, Vec<u8>), EngineError> {
    check_payload(data)?;
    let (certs, indices, container) = prepare(certs, options, now)?;
    let plan = plan(&certs, &indices, container);
    // The SEIPD v1 and v2 builders are different types with the same steps.
    // No compression: the builder compresses nothing unless asked.
    macro_rules! seal {
        ($builder:expr) => {{
            let mut builder = $builder;
            for (cert, index) in certs.iter().zip(&indices) {
                builder
                    .encrypt_to_key(&mut rng()?, &cert.public_subkeys[*index].key)
                    .map_err(|_| EngineError::Internal)?;
            }
            if let Some(key) = signer {
                builder.sign_with_subpackets(
                    key,
                    Password::empty(),
                    HashAlgorithm::Sha256,
                    SubpacketConfig::UserDefined {
                        hashed: subpackets(key, clock(now)?)?,
                        unhashed: vec![],
                    },
                );
            }
            builder
                .to_armored_string(&mut rng()?, ArmorOptions::default())
                .map_err(|_| EngineError::Internal)?
        }};
    }
    let source = MessageBuilder::from_reader("", Cursor::new(data));
    let message = if container.seipd_v2 {
        seal!(source.seipd_v2(&mut rng()?, container.cipher, AeadAlgorithm::Gcm, ChunkSize::default()))
    } else {
        seal!(source.seipd_v1(&mut rng()?, container.cipher))
    }
    .into_bytes();
    // Include armor overhead in the bound so our existing receiver can read it.
    check_size(&message)?;
    Ok((plan, message))
}

/// Static signing checks; no passphrase or secret-key unlock is attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningUsability {
    NotEligible,
    NoSecretKey,
    NeedsReprotection,
    Usable,
}

/// Component metadata. Usability is checked under outbound policy v1,
/// including primary validity; it does not imply the app trusts the identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubkeySummary {
    pub fingerprint: String,
    pub algorithm: String,
    pub version: u8,
    pub created: u64,
    pub expires: Option<u64>,
    pub can_sign_outbound: bool,
    pub can_encrypt_outbound: bool,
    pub signing_usability: SigningUsability,
}

pub(super) fn inspect_subkeys(
    cert: &SignedPublicKey,
    secret: Option<&SignedSecretKey>,
    now: SystemTime,
) -> Vec<SubkeySummary> {
    // Do not call Cert::summary here: it calls this function.
    let primary_ok = cert_metadata(cert, now).is_ok();
    let mut secrets = std::collections::BTreeMap::new();
    for sub in secret.into_iter().flat_map(|key| &key.secret_subkeys) {
        secrets.entry(fp(&sub.key)).or_insert(sub.key.secret_params());
    }
    cert.public_subkeys
        .iter()
        .map(|sub| {
            let sign = binding(cert, sub, now, true).ok();
            let encrypt = binding(cert, sub, now, false).ok();
            let expires = sub
                .signatures
                .iter()
                .filter(|s| {
                    s.typ() == Some(SignatureType::SubkeyBinding)
                        && created(s) <= now_secs(now)
                        && self_hash_ok(s)
                        && s.verify_subkey_binding(&cert.primary_key, &sub.key).is_ok()
                })
                .max_by_key(|s| created(s))
                .and_then(|s| s.key_expiration_time())
                .and_then(|d| d.as_secs())
                .map(|d| secs(sub.key.created_at()) + u64::from(d));
            let fingerprint = fp(&sub.key);
            let can_sign_outbound = primary_ok && sign.is_some();
            let signing_usability = usability(can_sign_outbound, secrets.get(&fingerprint).copied());
            SubkeySummary {
                fingerprint,
                algorithm: algorithm_name(sub.key.algorithm()),
                version: sub.key.version().into(),
                created: secs(sub.key.created_at()),
                expires,
                can_sign_outbound,
                can_encrypt_outbound: primary_ok && encrypt.is_some(),
                signing_usability,
            }
        })
        .collect()
}

/// The primary key's own outbound signing standing (see `primary_signing`).
/// The secret's primary parameters count only if it is the same key.
pub(super) fn inspect_primary(
    state: &Cert<'_>,
    secret: Option<&SignedSecretKey>,
    now: SystemTime,
) -> (bool, SigningUsability) {
    let can_sign = primary_signing(state, now).is_ok();
    let params = secret
        .filter(|k| fp(&k.primary_key) == fp(&state.cert.primary_key))
        .map(|k| k.primary_key.secret_params());
    (can_sign, usability(can_sign, params))
}

fn usability(can_sign: bool, secret_params: Option<&SecretParams>) -> SigningUsability {
    match secret_params {
        _ if !can_sign => SigningUsability::NotEligible,
        None => SigningUsability::NoSecretKey,
        Some(params) if check_protection(params).is_ok() => SigningUsability::Usable,
        Some(_) => SigningUsability::NeedsReprotection,
    }
}

/// Stable names for the `algorithm` fields in key summaries: the names
/// rPGP 0.21's `Debug` gave, frozen here. They are part of the JSON the app
/// reads, and an automatic rPGP upgrade could rename a variant. Other
/// algorithms are reported by their RFC 9580 number.
pub fn algorithm_name(alg: pgp::crypto::public_key::PublicKeyAlgorithm) -> String {
    use pgp::crypto::public_key::PublicKeyAlgorithm as A;
    match alg {
        A::RSA => "RSA",
        A::RSAEncrypt => "RSAEncrypt",
        A::RSASign => "RSASign",
        A::DSA => "DSA",
        A::ElgamalEncrypt => "ElgamalEncrypt",
        A::Elgamal => "Elgamal",
        A::ECDH => "ECDH",
        A::ECDSA => "ECDSA",
        A::EdDSALegacy => "EdDSALegacy",
        A::Ed25519 => "Ed25519",
        A::X25519 => "X25519",
        A::Ed448 => "Ed448",
        A::X448 => "X448",
        other => return format!("unknown_{}", u8::from(other)),
    }
    .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::types::{EncryptedSecretParams, PlainSecretParams};
    use std::{sync::OnceLock, time::Duration};

    const PW: &[u8] = b"unit-test-only-passphrase";
    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }
    fn key() -> &'static SignedSecretKey {
        static KEY: OnceLock<SignedSecretKey> = OnceLock::new();
        KEY.get_or_init(|| {
            let generated = generate_key(
                &KeyGenerationOptions {
                    schema_version: 1,
                    profile: Profile::Modern,
                    user_id: "Test <test@example.org>".into(),
                    expires_in_secs: DEFAULT_EXPIRY_SECS,
                },
                PW,
                now(),
            )
            .unwrap();
            secret_key(&generated.secret_key).unwrap()
        })
    }

    fn own() -> Vec<u8> {
        key()
            .to_public_key()
            .to_armored_bytes(ArmorOptions::default())
            .unwrap()
    }

    #[test]
    fn reprotection_input_bounds_are_checked_without_deriving_keys() {
        let encrypted = |params| SecretParams::Encrypted(
            EncryptedSecretParams::new(vec![0; 32].into(), params));
        let argon = |t, p, m_enc| S2kParams::Aead {
            sym_alg: SymmetricKeyAlgorithm::AES256, aead_mode: AeadAlgorithm::Gcm,
            s2k: StringToKey::Argon2 { salt: [0; 16], t, p, m_enc }, nonce: vec![0; 12].into(),
        };
        for (t, p, m) in [(1, 1, 3), (3, 4, 5), (3, 4, 16)] {
            assert_eq!(check_reprotection_input(KeyVersion::V6, &encrypted(argon(t, p, m))), Ok(()));
        }
        for (t, p, m) in [(0, 1, 16), (4, 1, 16), (3, 0, 16), (3, 5, 16),
            (3, 1, 2), (3, 1, 17), (3, 1, 255), (3, 4, 3)] {
            assert_eq!(check_reprotection_input(KeyVersion::V6, &encrypted(argon(t, p, m))),
                Err(EngineError::PolicyViolation));
        }
        let classic = |hash_alg| S2kParams::Cfb {
            sym_alg: SymmetricKeyAlgorithm::AES256,
            s2k: StringToKey::IteratedAndSalted { hash_alg, salt: [0; 8], count: 255 },
            iv: vec![0; 16].into(),
        };
        assert_eq!(check_reprotection_input(KeyVersion::V4, &encrypted(classic(HashAlgorithm::Sha1))), Ok(()));
        assert_eq!(check_reprotection_input(KeyVersion::V6, &encrypted(classic(HashAlgorithm::Sha1))),
            Err(EngineError::PolicyViolation));
        assert_eq!(check_reprotection_input(KeyVersion::V6, &encrypted(classic(HashAlgorithm::Sha256))), Ok(()));
        let mut bad_nonce = argon(3, 1, 16);
        if let S2kParams::Aead { nonce, .. } = &mut bad_nonce { *nonce = vec![0; 11].into(); }
        let mut bad_iv = classic(HashAlgorithm::Sha256);
        if let S2kParams::Cfb { iv, .. } = &mut bad_iv { *iv = vec![0; 15].into(); }
        let private_s2k = S2kParams::Cfb {
            sym_alg: SymmetricKeyAlgorithm::AES256,
            s2k: StringToKey::Reserved { unknown: vec![0; 4].into() }, iv: vec![0; 16].into(),
        };
        let malleable = S2kParams::MalleableCfb {
            sym_alg: SymmetricKeyAlgorithm::AES256,
            s2k: StringToKey::IteratedAndSalted { hash_alg: HashAlgorithm::Sha256, salt: [0; 8], count: 255 },
            iv: vec![0; 16].into(),
        };
        for params in [bad_nonce, bad_iv, private_s2k, malleable, S2kParams::LegacyCfb {
            sym_alg: SymmetricKeyAlgorithm::AES256, iv: vec![0; 16].into(),
        }] {
            assert_eq!(check_reprotection_input(KeyVersion::V4, &encrypted(params)), Err(EngineError::PolicyViolation));
        }
        assert_eq!(check_reprotection_input(KeyVersion::V5, key().primary_key.secret_params()),
            Err(EngineError::PolicyViolation));
    }

    /// RSA encrypts only as algorithm 1 or 2, on a v4 key, from 3072 bits.
    #[test]
    fn rsa_encryption_needs_a_v4_encrypt_capable_key_of_3072_bits() {
        use pgp::composed::{KeyType, SecretKeyParamsBuilder};
        use pgp::packet::{PubKeyInner, PublicSubkey};
        let params = |bits| {
            SecretKeyParamsBuilder::default()
                .key_type(KeyType::Rsa(bits))
                .can_certify(true)
                .primary_user_id("RSA <rsa@example.org>".into())
                .build()
                .unwrap()
                .generate(&mut UnwrapErr(SysRng))
                .unwrap()
                .primary_key
                .public_params()
                .clone()
        };
        let (strong, weak) = (params(3072), params(2048));
        let subkey = |version, algorithm, params: &PublicParams| {
            PublicSubkey::from_inner(
                PubKeyInner::new(version, algorithm, Timestamp::from_secs(1), None, params.clone())
                    .unwrap(),
            )
            .unwrap()
        };
        for (version, algorithm, params, accepted) in [
            (KeyVersion::V4, PublicKeyAlgorithm::RSA, &strong, true),
            (KeyVersion::V4, PublicKeyAlgorithm::RSAEncrypt, &strong, true),
            (KeyVersion::V4, PublicKeyAlgorithm::RSASign, &strong, false),
            (KeyVersion::V4, PublicKeyAlgorithm::RSA, &weak, false),
            (KeyVersion::V6, PublicKeyAlgorithm::RSA, &strong, false),
        ] {
            let key = subkey(version, algorithm, params);
            assert_eq!(allowed_encryption(&key), accepted, "{version:?} {algorithm:?}");
            assert!(!allowed_signing(&key));
        }
    }

    #[test]
    fn selected_signer_does_not_read_a_password_again_when_signing() {
        fn zeroizes_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        zeroizes_on_drop::<PlainSecretParams>();
        zeroizes_on_drop::<SecretParams>();
        assert!(matches!(
            signer(key(), &own(), &SigningOptions::default(), b"wrong", now()),
            Err(EngineError::BadPassphrase)
        ));
        let Unlocked::Subkey(unlocked) =
            signer(key(), &own(), &SigningOptions::default(), PW, now()).unwrap()
        else {
            panic!("the signing subkey is preferred")
        };
        let unexpected_password =
            Password::from(|| -> Zeroizing<Vec<u8>> { panic!("second password derivation") });
        let sig = DetachedSignature::sign_binary_data(
            &mut UnwrapErr(SysRng),
            &unlocked,
            &unexpected_password,
            HashAlgorithm::Sha256,
            &b"payload"[..],
        )
        .unwrap();
        sig.verify(unlocked.public_key(), b"payload").unwrap();
        assert!(key().secret_subkeys[0].key.secret_params().is_encrypted());
    }

    #[test]
    fn imported_signer_protection_rejects_unsupported_parameters_before_unlock() {
        let argon = |t, p, m_enc| StringToKey::Argon2 {
            salt: [0; 16],
            t,
            p,
            m_enc,
        };
        let aead = |sym_alg, aead_mode, s2k| S2kParams::Aead {
            sym_alg,
            aead_mode,
            s2k,
            nonce: vec![0; 12].into(),
        };
        let standard = |s2k| aead(SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Gcm, s2k);
        let mut rejected = vec![
            aead(
                SymmetricKeyAlgorithm::AES128,
                AeadAlgorithm::Gcm,
                argon(3, 1, 16),
            ),
            aead(
                SymmetricKeyAlgorithm::AES256,
                AeadAlgorithm::Ocb,
                argon(3, 1, 16),
            ),
            standard(StringToKey::Simple {
                hash_alg: HashAlgorithm::Sha256,
            }),
            S2kParams::Cfb {
                sym_alg: SymmetricKeyAlgorithm::AES256,
                s2k: StringToKey::Simple {
                    hash_alg: HashAlgorithm::Sha256,
                },
                iv: vec![0; 16].into(),
            },
        ];
        for (t, p, m) in [
            (0, 1, 16),
            (4, 1, 16),
            (3, 0, 16),
            (3, 5, 16),
            (3, 1, 2),
            (3, 1, 17),
            (1, 1, 16),
            (2, 1, 16),
            (3, 1, 15),
            (1, 1, 3),
        ] {
            rejected.push(standard(argon(t, p, m)));
        }
        for params in rejected {
            let mut key = key().clone();
            let sub = &mut key.secret_subkeys[0].key;
            // Invalid ciphertext plus a wrong password makes any attempted unlock fail differently.
            *sub = pgp::packet::SecretSubkey::new(
                sub.public_key().clone(),
                SecretParams::Encrypted(EncryptedSecretParams::new(vec![0; 32].into(), params)),
            )
            .unwrap();
            let inspected = Cert::new(&key.to_public_key()).summary(Some(&key), now());
            assert!(inspected.subkeys[0].can_sign_outbound);
            assert_eq!(inspected.subkeys[0].signing_usability, SigningUsability::NeedsReprotection);
            assert!(matches!(
                signer(&key, &own(), &SigningOptions::default(), b"wrong", now()),
                Err(EngineError::PolicyViolation)
            ));
        }
        // An unprotected key would sign with any passphrase.
        let Unlocked::Subkey(plain) =
            signer(key(), &own(), &SigningOptions::default(), PW, now()).unwrap()
        else {
            panic!("the signing subkey is preferred")
        };
        assert_eq!(
            check_protection(plain.secret_params()),
            Err(EngineError::PolicyViolation)
        );
        let mut unprotected = key().clone();
        unprotected.secret_subkeys[0].key = plain;
        let inspected = Cert::new(&unprotected.to_public_key()).summary(Some(&unprotected), now());
        assert_eq!(inspected.subkeys[0].signing_usability, SigningUsability::NeedsReprotection);
        for (t, p, m) in [(3, 1, 16), (3, 4, 16)] {
            let params = SecretParams::Encrypted(EncryptedSecretParams::new(
                vec![0; 32].into(),
                standard(argon(t, p, m)),
            ));
            assert_eq!(check_protection(&params), Ok(()));
            let mut key = key().clone();
            key.secret_subkeys[0].key = pgp::packet::SecretSubkey::new(
                key.secret_subkeys[0].key.public_key().clone(), params,
            ).unwrap();
            let inspected = Cert::new(&key.to_public_key()).summary(Some(&key), now());
            // Header inspection must not unlock this deliberately invalid ciphertext.
            assert_eq!(inspected.subkeys[0].signing_usability, SigningUsability::Usable);
        }
        assert!(signer(key(), &own(), &SigningOptions::default(), PW, now()).is_ok());
    }
}
