//! Safe Rust side of DreaMail's OpenPGP engine: incoming and outgoing
//! operations, with cryptography delegated to rPGP. Stateless: every call
//! receives the certificates and secret keys it may use; the app stores them
//! (Keychain, encrypted database), not this crate.
//!
//! Everything cryptographic is rPGP's. What lives here is *policy*, which
//! rPGP leaves to the application: which algorithms and hashes are
//! accepted, which key in a certificate may have made a signature, whether
//! a certificate and a signature are valid at a given time, and size limits.
//! It is deliberately strict and simple; see `cert_state` and `candidates`.
//!
//! Nothing here logs. The process must not install a `log` logger: rPGP logs
//! packet details at debug level.

pub mod outbound;
pub mod certificates;

use std::io::{BufReader, Cursor, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use pgp::composed::{
    ArmorOptions, CleartextSignedMessage, DecryptionOptions, Deserializable, DetachedSignature,
    CompressedDataReader, Edata, Esk, Message, MessageReader, PublicOrSecret, SignedPublicKey,
    SignedSecretKey, TheRing,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::errors::Error as PgpError;
use pgp::packet::{PublicKey, PublicKeyEncryptedSessionKey, PublicSubkey, Signature, SignatureType};
use pgp::types::{KeyDetails, Password, Tag, VerifyingKey};
use serde::Serialize;
use zeroize::Zeroizing;

/// Largest input accepted (a message, a signature or a key file). Gmail's
/// limit for a whole message is 25 MB of attachments, about 35 MB encoded.
pub const MAX_INPUT: usize = 48 * 1024 * 1024;
/// Largest plaintext released by `decrypt`, after decompression. A
/// compression bomb stops here instead of exhausting memory.
pub const MAX_PLAINTEXT: u64 = 64 * 1024 * 1024;
/// Signatures checked per message, and session-key packets per message.
pub const MAX_SIGNATURES: usize = 16;
pub const MAX_SESSION_KEYS: usize = 32;
/// Tolerated clock difference for a signature created "in the future".
pub const CLOCK_SKEW_SECS: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineError {
    InvalidOptions,
    PolicyViolation,
    KeyExpired,
    KeyRevoked,
    NoSigningKey,
    NoEncryptionKey,
    BadPassphrase,
    RecipientKeyNotAccepted,
    NoCommonAlgorithm,
    RandomnessUnavailable,
    Malformed,
    NoSecretKey,
    PassphraseRequired,
    /// Encrypted without an integrity check (legacy SED), or the check
    /// (MDC or AEAD tag) failed: no plaintext is released.
    NotIntegrityProtected,
    TooLarge,
    Unsupported,
    Internal,
}

/// A certificate's standing at the time of the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Validity {
    Valid,
    Expired,
    Revoked,
    /// A self-signature does not verify, uses a rejected hash, or no user
    /// ID is bound: nothing in it can be trusted.
    Broken,
    /// An algorithm this engine refuses (Ed448, X448: rPGP implements them
    /// with the unaudited `ed448-goldilocks` and `x448` crates).
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeySummary {
    pub algorithm: String,
    pub version: u8,
    pub subkeys: Vec<outbound::SubkeySummary>,
    pub fingerprint: String,
    pub user_ids: Vec<String>,
    pub has_secret: bool,
    pub created: u64,
    pub expires: Option<u64>,
    pub validity: Validity,
    /// The primary key itself may sign outbound (see docs/OUTBOUND.md).
    pub can_sign_outbound: bool,
    pub signing_usability: outbound::SigningUsability,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignatureResult {
    Good { signer: KeySummary },
    Bad,
    UnknownKey { key_id: String },
    /// Good maths, but the key is expired or revoked, the signing subkey is
    /// expired or revoked, or the signature itself has expired.
    KeyNotValid { signer: KeySummary },
    /// Good maths, but the certificate that holds the key is `Broken`: it
    /// proves neither whose key it is nor whether it was revoked. `key_id` is
    /// the fingerprint of the key that verified; no user ID is given.
    KeyUnusable { key_id: String },
    /// A rejected hash (MD5, RIPEMD-160, SHA-1, or on an ECDSA key one
    /// shorter than the curve) or algorithm (Ed448).
    Unsupported,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Decryption {
    /// True on every success; failures are errors, never `false`.
    pub integrity_protected: bool,
    pub signatures: Vec<SignatureResult>,
    #[serde(skip)]
    pub plaintext: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cleartext {
    pub signatures: Vec<SignatureResult>,
    #[serde(skip)]
    pub signed_text: Vec<u8>,
}

/// Keys accepted for storage, re-serialized by rPGP: only what was parsed
/// and checked is kept, never the bytes the user handed in.
pub struct Import {
    pub keys: Vec<KeySummary>,
    pub armored: Zeroizing<Vec<u8>>,
}

fn now_secs(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The caller's clock, refusing a missing or absurd one (fail closed).
pub fn system_time(unix_secs: i64) -> Result<SystemTime, EngineError> {
    if unix_secs <= 0 {
        return Err(EngineError::Internal);
    }
    UNIX_EPOCH.checked_add(std::time::Duration::from_secs(unix_secs as u64)).ok_or(EngineError::Internal)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn check_size(data: &[u8]) -> Result<(), EngineError> {
    if data.len() > MAX_INPUT {
        Err(EngineError::TooLarge)
    } else {
        Ok(())
    }
}

fn looks_armored(data: &[u8]) -> bool {
    let start = data.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(data.len());
    data[start..].starts_with(b"-----BEGIN ")
}

fn secs(t: pgp::types::Timestamp) -> u64 {
    u64::from(t.as_secs())
}

/// Data signatures: MD5, RIPEMD-160 and SHA-1 are refused (practical or
/// near-practical collisions). Self-signatures and bindings: MD5 and
/// RIPEMD-160 are refused, SHA-1 is accepted, because many long-lived keys
/// still carry SHA-1 self-signatures and rPGP checks them with
/// collision-detecting SHA-1 (`sha1-checked`). On ECDSA keys rPGP itself
/// (since 0.23) also requires a hash as long as the curve; a data signature
/// with a shorter one is refused too (`hash_too_short`).
fn data_hash_ok(sig: &Signature) -> bool {
    !matches!(sig.hash_alg(), None | Some(HashAlgorithm::Md5 | HashAlgorithm::Ripemd160 | HashAlgorithm::Sha1))
}

fn self_hash_ok(sig: &Signature) -> bool {
    !matches!(sig.hash_alg(), None | Some(HashAlgorithm::Md5 | HashAlgorithm::Ripemd160))
}

fn refused_algorithm(alg: PublicKeyAlgorithm) -> bool {
    matches!(alg, PublicKeyAlgorithm::Ed448 | PublicKeyAlgorithm::X448)
}

// MARK: - Keys

/// Every certificate and secret key in `data` (armored or binary, any
/// number of blocks). Unparseable data is an error; an empty input is none.
pub fn read_keys(data: &[u8]) -> Result<(Vec<SignedPublicKey>, Vec<SignedSecretKey>), EngineError> {
    check_size(data)?;
    let mut public = Vec::new();
    let mut secret = Vec::new();
    if data.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok((public, secret));
    }
    if data[0] & 0x80 == 0 {
        // Several armored blocks may follow one another. Armor headers such
        // as `Comment:` may be Latin-1; only the base64 lines matter, so the
        // text is read lossily.
        let text = String::from_utf8_lossy(data);
        let blocks = split_armor_blocks(&text);
        if blocks.is_empty() {
            return Err(EngineError::Malformed);
        }
        for block in blocks {
            let (keys, _) = PublicOrSecret::from_armor_many(Cursor::new(block.as_bytes()))
                .map_err(|_| EngineError::Malformed)?;
            for key in keys {
                push_key(key.map_err(|_| EngineError::Malformed)?, &mut public, &mut secret);
            }
        }
    } else {
        // Do not let rPGP auto-detect armor and bypass the line-boundary check.
        let keys = PublicOrSecret::from_bytes_many(Cursor::new(data))
            .map_err(|_| EngineError::Malformed)?;
        for key in keys {
            push_key(key.map_err(|_| EngineError::Malformed)?, &mut public, &mut secret);
        }
    }
    Ok((public, secret))
}

fn push_key(key: PublicOrSecret, public: &mut Vec<SignedPublicKey>, secret: &mut Vec<SignedSecretKey>) {
    match key {
        PublicOrSecret::Public(k) => public.push(k),
        PublicOrSecret::Secret(k) => secret.push(k),
    }
}

fn split_armor_blocks(text: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim_end();
        if trimmed.starts_with("-----BEGIN PGP ") {
            current = Some(String::new());
        }
        if let Some(block) = current.as_mut() {
            block.push_str(trimmed);
            block.push('\n');
        }
        if trimmed.starts_with("-----END PGP ") {
            if let Some(block) = current.take() {
                blocks.push(block);
            }
        }
    }
    blocks
}

/// What the keys in `data` are. Nothing is stored.
pub fn inspect_keys(data: &[u8], now: SystemTime) -> Result<Vec<KeySummary>, EngineError> {
    let (public, secret) = read_keys(data)?;
    if public.is_empty() && secret.is_empty() {
        return Err(EngineError::Malformed);
    }
    let mut out: Vec<KeySummary> = public.iter().map(|k| Cert::new(k).summary(None, now)).collect();
    out.extend(secret.iter().map(|k| Cert::new(&k.to_public_key()).summary(Some(k), now)));
    Ok(out)
}

/// Public halves of every key in `data` that may be kept (not broken, not
/// an unsupported algorithm), re-serialized. Expired and revoked keys are
/// kept: they still say who signed an old message, and that the key is
/// revoked. Secret material is never part of the output. Each certificate
/// is filtered as `certificates::merge_certificates` filters its inputs:
/// only the owner's signatures, within the same work budget and limits
/// (a certificate over the limits is not kept).
pub fn import_public(data: &[u8], now: SystemTime) -> Result<Import, EngineError> {
    let (public, secret) = read_keys(data)?;
    let mut too_large = false;
    let mut certs = Vec::new();
    for cert in public.into_iter().chain(secret.iter().map(|k| k.to_public_key())) {
        match certificates::filtered(cert) {
            Ok(cert) => certs.push(cert),
            Err(EngineError::TooLarge) => too_large = true,
            Err(error) => return Err(error),
        }
    }
    let mut keys = Vec::new();
    let mut armored = Zeroizing::new(Vec::new());
    for cert in &certs {
        let summary = Cert::new(cert).summary(None, now);
        if matches!(summary.validity, Validity::Broken | Validity::Unsupported) {
            continue;
        }
        armored.extend(cert.to_armored_bytes(ArmorOptions::default()).map_err(|_| EngineError::Internal)?);
        keys.push(summary);
    }
    if keys.is_empty() {
        return Err(if too_large { EngineError::TooLarge } else { EngineError::Malformed });
    }
    Ok(Import { keys, armored })
}

/// Secret keys in `data` that may be used to decrypt (valid, supported),
/// re-serialized, still protected by their own passphrase. A separate,
/// explicit action from importing public keys.
pub fn import_secret(data: &[u8], now: SystemTime) -> Result<Import, EngineError> {
    let (_, secret) = read_keys(data)?;
    let mut keys = Vec::new();
    let mut armored = Zeroizing::new(Vec::new());
    for key in &secret {
        let summary = Cert::new(&key.to_public_key()).summary(Some(key), now);
        if summary.validity != Validity::Valid {
            continue;
        }
        armored.extend(key.to_armored_bytes(ArmorOptions::default()).map_err(|_| EngineError::Internal)?);
        keys.push(summary);
    }
    if keys.is_empty() {
        return Err(EngineError::NoSecretKey);
    }
    Ok(Import { keys, armored })
}

// MARK: - Certificate policy

/// True when `sig` names `key` as its issuer (fingerprint or key ID).
fn issued_by(sig: &Signature, key: &impl KeyDetails) -> bool {
    let fingerprint = key.fingerprint();
    let key_id = key.legacy_key_id();
    sig.issuer_fingerprint().iter().any(|f| f.as_bytes() == fingerprint.as_bytes())
        || sig.issuer_key_id().iter().any(|k| k.as_ref() == key_id.as_ref())
}

/// A data signature's issuer subpackets, read once: rPGP rebuilds the list
/// from all subpackets on every call, and a signature is matched against
/// every key given.
struct Issuers {
    fingerprints: Vec<Vec<u8>>,
    key_ids: Vec<Vec<u8>>,
}

/// More issuer subpackets than any real signature carries.
const MAX_ISSUERS: usize = 8;
/// Keys a signature is tried against before it is `Bad`.
const MAX_VERIFY_ATTEMPTS: usize = 4;

impl Issuers {
    fn of(sig: &Signature) -> Option<Self> {
        let fingerprints: Vec<Vec<u8>> =
            sig.issuer_fingerprint().iter().map(|f| f.as_bytes().to_vec()).collect();
        let key_ids: Vec<Vec<u8>> = sig.issuer_key_id().iter().map(|k| k.as_ref().to_vec()).collect();
        (fingerprints.len() + key_ids.len() <= MAX_ISSUERS).then_some(Issuers { fingerprints, key_ids })
    }

    fn name(&self, key: &impl KeyDetails) -> bool {
        let fingerprint = key.fingerprint();
        let key_id = key.legacy_key_id();
        self.fingerprints.iter().any(|f| f.as_slice() == fingerprint.as_bytes())
            || self.key_ids.iter().any(|k| k.as_slice() == key_id.as_ref())
    }
}

fn created(sig: &Signature) -> u64 {
    sig.created().map(secs).unwrap_or(0)
}

/// A signing-capable key of a certificate, with its standing.
#[derive(Clone, Copy)]
enum SigningKey<'a> {
    Primary(&'a PublicKey),
    Subkey(&'a PublicSubkey),
}

impl<'a> SigningKey<'a> {
    fn as_dyn(self) -> &'a dyn VerifyingKey {
        match self {
            SigningKey::Primary(k) => k,
            SigningKey::Subkey(k) => k,
        }
    }

    fn verify(self, sig: &Signature, data: &[u8]) -> bool {
        match self {
            SigningKey::Primary(k) => sig.verify(k, data).is_ok(),
            SigningKey::Subkey(k) => sig.verify(k, data).is_ok(),
        }
    }

    fn created(self) -> u64 {
        match self {
            SigningKey::Primary(k) => secs(k.created_at()),
            SigningKey::Subkey(k) => secs(k.created_at()),
        }
    }

    fn algorithm(self) -> PublicKeyAlgorithm {
        match self {
            SigningKey::Primary(k) => k.algorithm(),
            SigningKey::Subkey(k) => k.algorithm(),
        }
    }

    /// An ECDSA key, and a hash shorter than its curve (512 bits for P-521):
    /// rPGP refuses the pair (RFC 9580 §5.2.3.2), with the untyped error it
    /// gives a signature that does not match.
    fn hash_too_short(self, sig: &Signature) -> bool {
        let params = match self {
            SigningKey::Primary(k) => k.public_params(),
            SigningKey::Subkey(k) => k.public_params(),
        };
        let pgp::types::PublicParams::ECDSA(p) = params else { return false };
        let digest = sig.hash_alg().and_then(HashAlgorithm::digest_size);
        matches!((digest, p.field_size()), (Some(digest), Some(field)) if digest < field.min(64))
    }
}

struct Candidate<'a> {
    key: SigningKey<'a>,
    /// Usable for data signatures now (flag present, not revoked, not expired).
    usable: bool,
}

/// A certificate with its self-signatures checked once.
struct Cert<'a> {
    cert: &'a SignedPublicKey,
    /// Bound user IDs and whether each is revoked by its owner.
    users: Vec<(&'a pgp::types::SignedUser, bool)>,
    validity: Validity,
    /// Every verified self-signature of a bound, unrevoked user ID, and
    /// every direct-key signature: the newest one in force at the time of a
    /// check says whether the primary key may sign data.
    grants: Vec<&'a Signature>,
    fingerprint: pgp::types::Fingerprint,
    /// Another copy of this primary key in the same list is not broken.
    sound_copy: bool,
}

impl<'a> Cert<'a> {
    /// Strict certificate policy:
    /// - only self-signatures count (third-party certifications are ignored:
    ///   there is no web of trust, and rPGP's own `verify_bindings` rejects a
    ///   key that carries one); each must verify with an accepted hash, and
    ///   at least one user ID must be bound, else `Broken`;
    /// - a user ID revoked by its owner is not listed;
    /// - any key revocation that verifies against the primary key means
    ///   `Revoked`, whatever its issuer subpacket or reason;
    /// - expiry: the latest self-signature in force (direct-key for v6),
    ///   with equal-time conflicts resolved toward the earliest expiry;
    /// - Ed448/X448 primary keys are `Unsupported`.
    fn new(cert: &'a SignedPublicKey) -> Self {
        let mut this = Cert { cert, users: Vec::new(), validity: Validity::Broken,
                              grants: Vec::new(),
                              fingerprint: cert.primary_key.fingerprint(), sound_copy: false };
        if refused_algorithm(cert.primary_key.algorithm()) {
            this.validity = Validity::Unsupported;
            return this;
        }
        let primary = &cert.primary_key;
        for user in &cert.details.users {
            let mut certifications: Vec<&Signature> = Vec::new();
            let mut revoked = false;
            for sig in user.signatures.iter().filter(|s| issued_by(s, primary)
                || s.verify_certification(primary, Tag::UserId, &user.id).is_ok()) {
                if !self_hash_ok(sig)
                    || sig.verify_certification(primary, Tag::UserId, &user.id).is_err()
                {
                    return this;
                }
                if sig.typ() == Some(SignatureType::CertRevocation) {
                    revoked = true;
                } else {
                    certifications.push(sig);
                }
            }
            if !certifications.is_empty() {
                this.users.push((user, revoked));
                if !revoked {
                    this.grants.extend(certifications);
                }
            }
        }
        if this.users.is_empty() {
            return this;
        }
        for sig in cert.details.direct_signatures.iter().filter(|s| issued_by(s, primary)
            || s.verify_key(primary).is_ok()) {
            if !self_hash_ok(sig) || sig.verify_key(primary).is_err() {
                return this;
            }
            this.grants.push(sig);
        }
        // Every revocation is tried against the primary key, whatever issuer
        // it names (an issuer subpacket is not authenticated).
        let revoked = cert.details.revocation_signatures.iter()
            .any(|s| self_hash_ok(s) && s.verify_key(primary).is_ok());
        this.validity = if revoked { Validity::Revoked } else { Validity::Valid };
        this
    }

    fn expiration(&self, now: SystemTime) -> Option<u64> {
        let grants = self.grants.iter().copied().filter(|s| {
            created(s) <= now_secs(now)
                && (self.cert.primary_key.version() != pgp::types::KeyVersion::V6
                    || s.typ() == Some(SignatureType::Key))
        });
        let newest = grants.clone().map(created).max()?;
        grants.filter(|s| created(s) == newest)
            .filter_map(|s| s.key_expiration_time().and_then(|d| d.as_secs()))
            .map(|d| secs(self.cert.primary_key.created_at()) + u64::from(d))
            .min()
    }

    fn validity(&self, now: SystemTime) -> Validity {
        // V6 stores primary expiry in direct-key signatures; stripping them
        // must not turn an expired certificate into a non-expiring one.
        if self.validity == Validity::Valid
            && self.cert.primary_key.version() == pgp::types::KeyVersion::V6
            && !self.grants.iter().copied()
                .filter(|s| s.typ() == Some(SignatureType::Key) && created(s) <= now_secs(now))
                .max_by_key(|s| created(s))
                .is_some_and(|s| in_force(s, now, 0))
        {
            return Validity::Broken;
        }
        match (self.validity, self.expiration(now)) {
            (Validity::Valid, Some(at)) if now_secs(now) >= at => Validity::Expired,
            (v, _) => v,
        }
    }

    fn summary(&self, secret: Option<&SignedSecretKey>, now: SystemTime) -> KeySummary {
        let (can_sign_outbound, signing_usability) = outbound::inspect_primary(self, secret, now);
        KeySummary {
            algorithm: outbound::algorithm_name(self.cert.primary_key.algorithm()),
            version: self.cert.primary_key.version().into(),
            subkeys: outbound::inspect_subkeys(self.cert, secret, now),
            fingerprint: hex(self.fingerprint.as_bytes()),
            user_ids: self.users.iter()
                .filter(|(_, revoked)| !revoked)
                .filter_map(|(u, _)| u.id.as_str().map(str::to_owned))
                .collect(),
            has_secret: secret.is_some(),
            created: secs(self.cert.primary_key.created_at()),
            expires: self.expiration(now),
            validity: self.validity(now),
            can_sign_outbound,
            signing_usability,
        }
    }

    /// The primary key may sign data now: the newest self-signature already
    /// made carries the sign flag and is in force (one dated beyond the clock
    /// skew is not yet in effect). Incoming and outbound checks share it.
    fn primary_may_sign(&self, now: SystemTime) -> bool {
        self.grants
            .iter()
            .filter(|g| created(g) <= now_secs(now) + CLOCK_SKEW_SECS)
            .max_by_key(|g| created(g))
            .is_some_and(|g| g.key_flags().sign() && in_force(g, now, CLOCK_SKEW_SECS))
    }

    /// Keys that may have issued `sig` (by issuer subpacket), each with
    /// whether it may sign data now. A subkey may sign only if its newest
    /// verifying binding carries the sign flag, it has no verifying
    /// revocation, and that binding's expiry has not passed. The
    /// signature granting signing (newest self-signature, or binding) must
    /// itself be in force at `now`. A subkey whose newest binding lacks the
    /// sign flag or a verifying back-signature (the subkey's consent to this
    /// primary, RFC 9580 5.2.1) is not tied to this certificate for signing
    /// at all, so its signatures are never attributed to this certificate.
    fn candidates(&self, issuers: &Issuers, now: SystemTime) -> Vec<Candidate<'a>> {
        let primary = &self.cert.primary_key;
        let mut out = Vec::new();
        if issuers.name(primary) {
            let usable = self.primary_may_sign(now);
            out.push(Candidate { key: SigningKey::Primary(primary), usable });
        }
        // The same subkey may be listed more than once: it is judged once, on
        // the signatures of all its listings, so a revocation in any applies.
        let matching: Vec<_> = self.cert.public_subkeys.iter()
            .filter(|sub| issuers.name(&sub.key))
            .map(|sub| (sub, sub.key.fingerprint()))
            .collect();
        let mut seen = Vec::new();
        for (index, (sub, fingerprint)) in matching.iter().enumerate() {
            if seen.contains(&fingerprint) {
                continue;
            }
            seen.push(fingerprint);
            let mut newest: Option<&Signature> = None;
            let mut revoked = false;
            let listings = matching[index..].iter().filter(|(_, f)| f == fingerprint);
            for s in listings.flat_map(|(o, _)| &o.signatures) {
                if !self_hash_ok(s) || s.verify_subkey_binding(primary, &sub.key).is_err() {
                    continue;
                }
                match s.typ() {
                    Some(SignatureType::SubkeyRevocation) => revoked = true,
                    // A binding dated beyond the clock skew is not yet in effect.
                    Some(SignatureType::SubkeyBinding)
                        if created(s) <= now_secs(now) + CLOCK_SKEW_SECS
                            && newest.is_none_or(|n| created(s) > created(n)) => newest = Some(s),
                    _ => {}
                }
            }
            let Some(binding) = newest else { continue };
            if !binding.key_flags().sign()
                || !binding.embedded_signature().is_some_and(|back| {
                    self_hash_ok(back) && back.verify_primary_key_binding(&sub.key, primary).is_ok()
                })
            {
                continue;
            }
            let expired = binding
                .key_expiration_time()
                .and_then(|d| d.as_secs())
                .map(u64::from)
                .is_some_and(|d| now_secs(now) >= secs(sub.key.created_at()) + d);
            let usable = !revoked && !expired
                && in_force(binding, now, CLOCK_SKEW_SECS);
            out.push(Candidate { key: SigningKey::Subkey(&sub.key), usable });
        }
        out
    }
}

/// A signature is in force at `now`: it has a creation time, no later than
/// `skew` seconds ahead, and its own expiry (if any) has not passed.
fn in_force(sig: &Signature, now: SystemTime, skew: u64) -> bool {
    let made = created(sig);
    let now_s = now_secs(now);
    made > 0
        && made <= now_s + skew
        && !sig
            .signature_expiration_time()
            .and_then(|d| d.as_secs())
            .map(u64::from)
            .is_some_and(|d| now_s >= made + d)
}

// MARK: - Signatures

fn issuer_label(sig: &Signature) -> String {
    if let Some(f) = sig.issuer_fingerprint().first() {
        return hex(f.as_bytes());
    }
    sig.issuer_key_id().first().map(|k| hex(k.as_ref())).unwrap_or_default()
}

/// One signature against every certificate given.
///
/// Order of checks: hash (its length for an ECDSA key once the issuer is
/// known), issuer, maths, then time and standing. A
/// signature that verifies is reported against the key's standing; one
/// created before its key existed or beyond the clock skew is `Bad`; an
/// expired signature, or one by a revoked or expired key, is `KeyNotValid`;
/// one by a key whose certificate is broken is `KeyUnusable`.
fn check_signature(
    sig: &Signature,
    certs: &[Cert<'_>],
    now: SystemTime,
    verify: impl Fn(SigningKey<'_>) -> bool,
) -> SignatureResult {
    if !data_hash_ok(sig) {
        return SignatureResult::Unsupported;
    }
    // The first certificate holding a verifying candidate decides. Another
    // primary cannot claim a signing subkey (that takes the subkey's own
    // back-signature), so only copies of the signer's own certificate can
    // compete, and the caller's order (its current copy first) decides.
    let Some(issuers) = Issuers::of(sig) else { return SignatureResult::Bad };
    let mut issuer_known = false;
    let mut hash_too_short = false;
    // Each attempt hashes the whole signed data: a signature naming many
    // keys must not multiply that. Two copies of one key cost two.
    let mut attempts = 0;
    // A broken certificate around another's key packet (say, Alice's subkey
    // re-tagged as a primary) is tried last, so it cannot take the place of a
    // sound one. A broken copy of a key that also has a sound copy keeps its
    // place: it may hold the revocation the sound copy lacks.
    let (sound, broken): (Vec<_>, Vec<_>) =
        certs.iter().partition(|c| c.validity != Validity::Broken || c.sound_copy);
    for cert in sound.into_iter().chain(broken) {
        for candidate in cert.candidates(&issuers, now) {
            issuer_known = true;
            if candidate.key.hash_too_short(sig) {
                hash_too_short = true;
                continue;
            }
            attempts += 1;
            if attempts > MAX_VERIFY_ATTEMPTS {
                return SignatureResult::Bad;
            }
            if verify(candidate.key) {
                return judge(sig, cert, &candidate, now);
            }
        }
    }
    // Maths that was tried and failed is not hidden by another named key.
    if hash_too_short && attempts == 0 {
        SignatureResult::Unsupported
    } else if issuer_known {
        SignatureResult::Bad
    } else {
        SignatureResult::UnknownKey { key_id: issuer_label(sig) }
    }
}

/// A signature whose maths verified under `candidate` of `cert`.
fn judge(sig: &Signature, cert: &Cert<'_>, candidate: &Candidate<'_>, now: SystemTime) -> SignatureResult {
    if refused_algorithm(candidate.key.algorithm()) || cert.validity == Validity::Unsupported {
        return SignatureResult::Unsupported;
    }
    let made = created(sig);
    let now_s = now_secs(now);
    if made == 0 || made < candidate.key.created() || made > now_s + CLOCK_SKEW_SECS {
        return SignatureResult::Bad;
    }
    let signature_expired = sig
        .signature_expiration_time()
        .and_then(|d| d.as_secs())
        .map(u64::from)
        .is_some_and(|d| now_s >= made + d);
    let summary = cert.summary(None, now);
    match summary.validity {
        Validity::Broken => SignatureResult::KeyUnusable {
            key_id: hex(candidate.key.as_dyn().fingerprint().as_bytes()),
        },
        Validity::Unsupported => SignatureResult::Unsupported,
        Validity::Valid if candidate.usable && !signature_expired => {
            SignatureResult::Good { signer: summary }
        }
        _ => SignatureResult::KeyNotValid { signer: summary },
    }
}

/// At most `MAX_SIGNATURES`, identical ones once.
fn capped<T: PartialEq>(items: Vec<T>) -> Result<Vec<T>, EngineError> {
    let mut out: Vec<T> = Vec::new();
    for item in items {
        if !out.contains(&item) {
            out.push(item);
            if out.len() > MAX_SIGNATURES {
                return Err(EngineError::Malformed);
            }
        }
    }
    Ok(out)
}

/// Certificates as the signature checks see them, each knowing whether a
/// sound copy of its primary key is also in the list (computed once).
fn cert_list(public: &[SignedPublicKey]) -> Vec<Cert<'_>> {
    let mut certs: Vec<Cert<'_>> = public.iter().map(Cert::new).collect();
    let sound: std::collections::HashSet<Vec<u8>> = certs
        .iter()
        .filter(|c| c.validity != Validity::Broken)
        .map(|c| c.fingerprint.as_bytes().to_vec())
        .collect();
    for cert in &mut certs {
        cert.sound_copy = sound.contains(cert.fingerprint.as_bytes());
    }
    certs
}

fn parse_certs(certs: &[u8]) -> Result<Vec<SignedPublicKey>, EngineError> {
    let (public, secret) = read_keys(certs)?;
    Ok(public.into_iter().chain(secret.iter().map(|k| k.to_public_key())).collect())
}

/// A detached signature (`application/pgp-signature`) over `data`, which
/// for PGP/MIME is the canonical (CRLF) signed part.
pub fn verify_detached(
    data: &[u8],
    signature: &[u8],
    certs: &[u8],
    now: SystemTime,
) -> Result<Vec<SignatureResult>, EngineError> {
    check_size(data)?;
    check_size(signature)?;
    let certs = parse_certs(certs)?;
    let certs = cert_list(&certs);
    let sigs: Vec<DetachedSignature> = if looks_armored(signature) {
        // Several armored blocks may follow one another.
        let text = String::from_utf8_lossy(signature);
        let mut all = Vec::new();
        for (index, block) in split_armor_blocks(&text).into_iter().enumerate() {
            if index >= MAX_SIGNATURES * 4 {
                return Err(EngineError::Malformed);
            }
            let (iter, _) = DetachedSignature::from_armor_many(Cursor::new(block.into_bytes()))
                .map_err(|_| EngineError::Malformed)?;
            for sig in iter.take(MAX_SIGNATURES * 4 + 1) {
                all.push(sig.map_err(|_| EngineError::Malformed)?);
                if all.len() > MAX_SIGNATURES * 4 {
                    return Err(EngineError::Malformed);
                }
            }
        }
        all
    } else {
        DetachedSignature::from_bytes_many(BufReader::new(Cursor::new(signature)))
            .map_err(|_| EngineError::Malformed)?
            .take(MAX_SIGNATURES * 4 + 1)
            .collect::<Result<_, _>>()
            .map_err(|_| EngineError::Malformed)?
    };
    if sigs.len() > MAX_SIGNATURES * 4 {
        return Err(EngineError::Malformed);
    }
    let sigs = capped(sigs)?;
    if sigs.is_empty() {
        return Err(EngineError::Malformed);
    }
    Ok(sigs
        .iter()
        .map(|d| check_signature(&d.signature, &certs, now, |key| key.verify(&d.signature, data)))
        .collect())
}

/// A cleartext-signed message. The signed text returned is rPGP's view of
/// it (dash-escaping undone, CRLF): the only text that may be shown as
/// signed.
pub fn verify_cleartext(message: &[u8], certs: &[u8], now: SystemTime) -> Result<Cleartext, EngineError> {
    check_size(message)?;
    let certs = parse_certs(certs)?;
    let certs = cert_list(&certs);
    let (msg, _) = CleartextSignedMessage::from_armor(Cursor::new(message))
        .map_err(|_| EngineError::Malformed)?;
    let text = msg.signed_text();
    let sigs = capped(msg.signatures().to_vec())?;
    let signatures = sigs
        .iter()
        .map(|sig| check_signature(sig, &certs, now, |key| key.verify(sig, text.as_bytes())))
        .collect();
    Ok(Cleartext { signatures, signed_text: text.into_bytes() })
}

// MARK: - Decryption

/// Decrypts with any of `secret_keys` (unlocked with `passphrase`), then
/// verifies signatures inside against `certs` plus the secret keys' own
/// public halves.
pub fn decrypt(
    message: &[u8],
    secret_keys: &[u8],
    passphrase: &[u8],
    certs: &[u8],
    now: SystemTime,
) -> Result<Decryption, EngineError> {
    check_size(message)?;
    let (_, secrets) = read_keys(secret_keys)?;
    if secrets.is_empty() {
        return Err(EngineError::NoSecretKey);
    }
    let mut public = parse_certs(certs)?;
    public.extend(secrets.iter().map(|k| k.to_public_key()));
    let certs = cert_list(&public);

    let source = BufReader::new(Cursor::new(message));
    let parsed = if looks_armored(message) {
        Message::from_armor(source).map(|(m, _)| m)
    } else {
        Message::from_bytes(source)
    }
    .map_err(|e| content_error(&e, false))?;
    let (addressed, excluded) = recipients(&parsed, &secrets)?;

    // A key whose addressed component is under malleable or legacy CFB never
    // reaches rPGP's unlock, and neither does a subkey on a refused algorithm:
    // an anonymous recipient would match it through any other component.
    let usable: Vec<SignedSecretKey> = secrets.iter().zip(&excluded)
        .filter(|(_, out)| !**out).map(|(k, _)| {
            let mut key = k.clone();
            key.secret_subkeys.retain(|sub| !refused_algorithm(sub.key.algorithm()));
            key
        }).collect();
    let password = Password::from(passphrase);
    let ring = decryption_ring(&usable, &password);
    let (mut decrypted, _) = parsed
        .decrypt_the_ring(ring, true)
        .map_err(|e| map_decrypt_error(e, &addressed, &password))?;
    // Compressed, or signed-then-compressed, possibly nested a few times.
    // rPGP reports failures seen while it parses our layers' trailing data
    // only as "unexpected trailing bytes", so the layers note what they were.
    let state = Arc::new(LayerState::default());
    let layer_error = |e: &PgpError| {
        if state.too_large.load(Ordering::Relaxed) {
            EngineError::TooLarge
        } else if state.integrity.load(Ordering::Relaxed) {
            EngineError::NotIntegrityProtected
        } else {
            content_error(e, addressed.gnupg_aead)
        }
    };
    decrypted = unpack(decrypted, &state, 4).map_err(|e| layer_error(&e))?;
    // Before any plaintext is hashed: rPGP hashes it once per signature.
    if signature_count(&decrypted).map_err(|_| EngineError::Internal)? > MAX_SIGNATURES {
        return Err(EngineError::Malformed);
    }
    let mut plaintext = Zeroizing::new(Vec::new());
    // For SEIPD v1 rPGP checks the MDC before releasing plaintext; for SEIPD
    // v2 and GnuPG's OCB packet each chunk's tag is checked before its
    // plaintext is read, and the final tag at the end. A failed check
    // surfaces as an error here or above, and nothing is returned.
    (&mut decrypted)
        .take(MAX_PLAINTEXT + 1)
        .read_to_end(&mut plaintext)
        .map_err(|e| layer_error(&e.into()))?;
    if plaintext.len() as u64 > MAX_PLAINTEXT {
        return Err(EngineError::TooLarge);
    }

    let mut signatures = Vec::new();
    if let Message::Signed { reader, .. } = &decrypted {
        // The plaintext was read to its end: an errored reader cannot get here.
        for index in 0..reader.num_signatures().map_err(|_| EngineError::Internal)? {
            let Some(sig) = reader.signature(index).map_err(|_| EngineError::Internal)?.cloned() else {
                continue;
            };
            signatures.push(check_signature(&sig, &certs, now, |key| {
                decrypted.verify_nested_explicit(index, key.as_dyn()).is_ok()
            }));
        }
    }
    Ok(Decryption { integrity_protected: true, signatures, plaintext })
}

/// Signature and one-pass signature packets in all signed layers.
fn signature_count(message: &Message<'_>) -> std::io::Result<usize> {
    match message {
        Message::Signed { reader, .. } => Ok(reader.num_signatures()? + signature_count(reader.get_ref()?)?),
        _ => Ok(0),
    }
}

/// Bytes rPGP may parse from a decompressed layer before it reaches the
/// layer's data: room for `MAX_SIGNATURES` large signature packets.
const MAX_PRELUDE: u64 = 1024 * 1024;

/// Decompresses every compressed layer, including one under signatures.
/// rPGP keeps every signature packet it parses ahead of the data, and
/// compression lets a small message expand into millions of them; so each
/// decompressed layer is parsed from a reader that allows `MAX_PRELUDE`
/// bytes until the layer's message is built, then the plaintext limit.
fn unpack<'a>(message: Message<'a>, state: &Arc<LayerState>, depth: u8) -> pgp::errors::Result<Message<'a>> {
    match message {
        Message::Compressed { reader, .. } => {
            if depth == 0 {
                return Err(PgpError::Message { message: "too deeply nested".into(),
                                               backtrace: None });
            }
            let left = Arc::new(AtomicU64::new(MAX_PRELUDE));
            let source = Budget { inner: reader.decompress()?, left: left.clone(),
                                  state: state.clone(), finished: false };
            let inner = Message::from_bytes(BufReader::new(source))?;
            left.store(MAX_PLAINTEXT + MAX_PRELUDE, Ordering::Relaxed);
            unpack(inner, state, depth - 1)
        }
        // Signed layers sit between compressed ones, so only those count
        // towards `depth`.
        Message::Signed { mut reader, is_nested } => {
            let inner = std::mem::replace(reader.get_mut()?, placeholder()?);
            *reader.get_mut()? = unpack(inner, state, depth)?;
            Ok(Message::Signed { reader, is_nested })
        }
        other => Ok(other),
    }
}

/// An empty literal message, to hold a place while a layer is swapped.
fn placeholder() -> pgp::errors::Result<Message<'static>> {
    const EMPTY_LITERAL: &[u8] = &[0xCB, 6, b'b', 0, 0, 0, 0, 0];
    Message::from_bytes(Cursor::new(EMPTY_LITERAL))
}

/// A decompressed layer that fails once `left` bytes have been read, and
/// says so. At its end it finishes the enclosing stream as rPGP's own
/// decompression does: the rest of the compressed packet is drained, then
/// only padding-like packets may follow, read to the end of the enclosing
/// data, so that the encrypted packet's final integrity check runs.
#[derive(Debug)]
struct Budget<'a> {
    inner: CompressedDataReader<MessageReader<'a>>,
    left: Arc<AtomicU64>,
    state: Arc<LayerState>,
    finished: bool,
}

/// What made a decompressed layer fail, shared by all layers of a message.
#[derive(Debug, Default)]
struct LayerState {
    too_large: AtomicBool,
    integrity: AtomicBool,
}

impl Budget<'_> {
    fn finish(&mut self) -> std::io::Result<()> {
        if std::mem::replace(&mut self.finished, true) {
            return Ok(());
        }
        self.drain_enclosing().inspect_err(|e| {
            let integrity = e.get_ref().is_some_and(|inner| {
                inner.downcast_ref::<PgpError>().is_some_and(|p| matches!(cause(p), Cause::Mdc | Cause::Aead(_)))
                    || inner.is::<pgp::crypto::aead::Error>()
            });
            if integrity {
                self.state.integrity.store(true, Ordering::Relaxed);
            }
        })
    }

    fn drain_enclosing(&mut self) -> std::io::Result<()> {
        let body = self.inner.get_mut()?;
        std::io::copy(body, &mut std::io::sink())?;
        let enclosing = body.get_mut()?;
        only_padding(&mut *enclosing)?;
        // Directly inside the encrypted packet: also what follows that packet.
        if let MessageReader::Edata(edata) = enclosing {
            only_padding(edata.get_mut()?.get_mut()?)?;
        }
        Ok(())
    }
}

/// Reads `source` to its end, accepting only padding-like packets.
fn only_padding(source: impl std::io::BufRead) -> std::io::Result<()> {
    let mut parser = pgp::packet::PacketParser::new(source);
    while let Some(packet) = parser.next_ref() {
        let mut packet = packet.map_err(std::io::Error::other)?;
        match packet.packet_header().tag() {
            Tag::Padding | Tag::Marker | Tag::UnassignedNonCritical(_) | Tag::Experimental(_) => {
                std::io::copy(&mut packet, &mut std::io::sink())?;
            }
            _ => return Err(std::io::Error::other("unexpected packet after the message data")),
        }
    }
    Ok(())
}

impl Read for Budget<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let left = self.left.load(Ordering::Relaxed);
        if left == 0 {
            // Only fail if more data really follows.
            let mut probe = [0u8; 1];
            if self.inner.read(&mut probe)? == 0 {
                self.finish()?;
                return Ok(0);
            }
            self.state.too_large.store(true, Ordering::Relaxed);
            return Err(std::io::Error::other("decompressed layer too large"));
        }
        let max = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..max])?;
        if n == 0 {
            self.finish()?;
        }
        self.left.fetch_sub(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

/// A secret component under S2K usage 255 (malleable CFB, a two-octet
/// checksum and no integrity) or legacy CFB (no S2K, no integrity). rPGP
/// unlocks both since 0.22; decryption refuses them, as signing and
/// re-protection do, so a tampered key file is never used.
/// Check `is_stub` first: a stub can carry usage 255 too.
fn weak_protection(params: &pgp::types::SecretParams) -> bool {
    use pgp::types::{S2kParams, SecretParams};
    let SecretParams::Encrypted(e) = params else { return false };
    matches!(e.string_to_key_params(), S2kParams::MalleableCfb { .. } | S2kParams::LegacyCfb { .. })
}

/// A private S2K type is not protection but a stub with no secret (GnuPG's
/// gnu-dummy for an offline primary key, written as usage 255, or
/// divert-to-card). No passphrase opens it, so it counts as a key we do not
/// have; `--export-secret-subkeys` keys must still decrypt with their subkeys.
fn is_stub(params: &pgp::types::SecretParams) -> bool {
    use pgp::types::{S2kParams, SecretParams, StringToKey};
    let SecretParams::Encrypted(e) = params else { return false };
    matches!(e.string_to_key_params(), S2kParams::Cfb { s2k: StringToKey::Private { .. }, .. }
             | S2kParams::MalleableCfb { s2k: StringToKey::Private { .. }, .. })
}

fn decryption_ring<'a>(secrets: &'a [SignedSecretKey], password: &'a Password) -> TheRing<'a> {
    TheRing {
        secret_keys: secrets.iter().collect(),
        // rPGP tries every candidate password for each matching key.
        key_passwords: vec![password],
        decrypt_options: decryption_options(),
        ..Default::default()
    }
}

/// What rPGP may decrypt besides SEIPD v1 and v2: GnuPG's OCB Encrypted
/// Data packet (type 20, LibrePGP), which GnuPG 2.4 emits by default for
/// keys that advertise AEAD. It is authenticated encryption, bounded by
/// rPGP itself: OCB only (EAX and other modes fail to parse), AES only
/// (other ciphers are `UnsupporedAlgorithm`), chunks of 64 B to 4 MiB, each
/// chunk's tag checked before its plaintext is released and a final tag
/// over the total length, so truncation fails. The plaintext is read in
/// full before anything is returned, so a failure releases nothing.
/// The option also lets rPGP use GnuPG's v5 SKESK, but only with a message
/// password, and `decrypt` passes none. Legacy SED stays off (refused in
/// `recipients` before decryption, and never enabled here); the SEIPD v1
/// read mode stays rPGP's default, which checks the MDC before releasing
/// any plaintext.
fn decryption_options() -> DecryptionOptions {
    DecryptionOptions::new().enable_gnupg_aead()
}

/// Which of our keys the message is for, and which of them are
/// passphrase-protected; stubs (`is_stub`) are not ours. Refuses legacy SED
/// (no integrity protection), too many session-key packets, and recipients
/// we would only reach through an X448 key.
/// Also which of `secrets` to leave out of the key ring: those with an
/// addressed component under weak protection (`weak_protection`). Such a
/// key's other addressed components count as weak too, so a key is never
/// addressed yet missing from the ring.
fn recipients<'a>(message: &Message<'_>, secrets: &'a [SignedSecretKey])
                  -> Result<(Recipients<'a>, Vec<bool>), EngineError> {
    let Message::Encrypted { esk, edata, .. } = message else { return Err(EngineError::Malformed) };
    if matches!(edata, Edata::SymEncryptedData { .. }) {
        return Err(EngineError::NotIntegrityProtected);
    }
    if esk.len() > MAX_SESSION_KEYS {
        return Err(EngineError::Malformed);
    }
    let mut found = Recipients { addressed: false, named: false, locked: Vec::new(), refused: false, weak: false,
                                 gnupg_aead: matches!(edata, Edata::GnupgAeadData { .. }) };
    let pkesks: Vec<_> = esk.iter().filter_map(|e| match e {
        Esk::PublicKeyEncryptedSessionKey(p) => Some(p),
        Esk::SymKeyEncryptedSessionKey(_) => None,
    }).collect();
    // An anonymous recipient (wildcard key ID) matches every key.
    let named: Vec<_> = pkesks.iter().filter(|p| match p {
        PublicKeyEncryptedSessionKey::V3 { id, .. } => !id.is_wildcard(),
        PublicKeyEncryptedSessionKey::V6 { fingerprint, .. } => fingerprint.is_some(),
        _ => false,
    }).collect();
    let mut excluded = Vec::with_capacity(secrets.len());
    for key in secrets {
        // (refused algorithm, weak protection, named, locked) of each addressed component.
        let mut matched = Vec::new();
        let params = key.primary_key.secret_params();
        if !is_stub(params) && pkesks.iter().any(|p| p.match_identity(&key.primary_key)) {
            matched.push((refused_algorithm(key.primary_key.algorithm()), weak_protection(params),
                          named.iter().any(|p| p.match_identity(&key.primary_key)),
                          params.is_encrypted().then_some(Locked::Primary(&key.primary_key))));
        }
        for sub in &key.secret_subkeys {
            let params = sub.key.secret_params();
            if !is_stub(params) && pkesks.iter().any(|p| p.match_identity(&sub.key)) {
                matched.push((refused_algorithm(sub.key.algorithm()), weak_protection(params),
                              named.iter().any(|p| p.match_identity(&sub.key)),
                              params.is_encrypted().then_some(Locked::Subkey(&sub.key))));
            }
        }
        // A weak component is never unlocked, even on a refused algorithm:
        // rPGP tries every addressed component of every key in the ring.
        let weak = matched.iter().any(|&(_, weak, ..)| weak);
        for (refused, _, named, locked) in matched {
            found.note(refused, weak, named, locked);
        }
        excluded.push(weak);
    }
    if !found.addressed {
        if found.refused {
            return Err(EngineError::Unsupported);
        }
        if found.weak {
            return Err(EngineError::PolicyViolation);
        }
    }
    Ok((found, excluded))
}

/// An addressed component under a passphrase.
enum Locked<'a> {
    Primary(&'a pgp::packet::SecretKey),
    Subkey(&'a pgp::packet::SecretSubkey),
}

impl Locked<'_> {
    fn opens(&self, password: &Password) -> bool {
        match self {
            Locked::Primary(key) => key.unlock(password, |_, _| Ok(())),
            Locked::Subkey(key) => key.unlock(password, |_, _| Ok(())),
        }
        .is_ok()
    }
}

struct Recipients<'a> {
    /// One of our supported keys is a recipient.
    addressed: bool,
    /// The message names such a key; otherwise only anonymous recipients
    /// match, and the message may be for somebody else.
    named: bool,
    /// Those of them that are passphrase-protected, once each.
    locked: Vec<Locked<'a>>,
    /// One of our keys is a recipient, but only through a refused algorithm.
    refused: bool,
    /// One of our keys is a recipient, but it is under malleable or legacy
    /// CFB protection (`weak_protection`), which decryption refuses.
    weak: bool,
    /// The container is GnuPG's OCB packet (type 20), not SEIPD.
    gnupg_aead: bool,
}

impl<'a> Recipients<'a> {
    fn note(&mut self, refused: bool, weak: bool, named: bool, locked: Option<Locked<'a>>) {
        if refused {
            self.refused = true;
        } else if weak {
            self.weak = true;
        } else {
            self.addressed = true;
            self.named |= named;
            self.locked.extend(locked);
        }
    }
}

/// rPGP reports "no usable key" (including a wrong passphrase, which leaves
/// the key unusable) as `MissingKey`; which one it was follows from whether
/// a recipient key is ours and stays locked. It says the same of a session
/// key that does not decrypt or, since 0.23, does not fit the cipher in
/// SEIPD v2's unauthenticated header: with the right passphrase that is
/// damage or tampering, never a wrong passphrase. If the message names none
/// of our keys, an anonymous recipient was not us.
fn map_decrypt_error(error: PgpError, found: &Recipients<'_>, password: &Password) -> EngineError {
    match error {
        PgpError::MissingKey if !found.addressed => EngineError::NoSecretKey,
        PgpError::MissingKey if found.locked.iter().any(|key| !key.opens(password)) => {
            EngineError::PassphraseRequired
        }
        PgpError::MissingKey if !found.named && found.refused => EngineError::Unsupported,
        PgpError::MissingKey if !found.named && found.weak => EngineError::PolicyViolation,
        PgpError::MissingKey if !found.named => EngineError::NoSecretKey,
        _ => content_error(&error, found.gnupg_aead),
    }
}

/// Errors while parsing, decrypting, or reading decrypted content
/// (decompression reads it).
///
/// - A failed MDC, and every AEAD error, is an integrity failure. In SEIPD
///   v2 the cipher and AEAD octets of the header are not authenticated
///   before use, so an AEAD "unsupported algorithm" there may be an edited
///   header: it must not read as anything softer.
/// - The one exception is GnuPG's OCB packet (`gnupg_aead`): rPGP checks
///   its cipher against the one inside the public-key-encrypted session key
///   before decrypting, so an AEAD cipher rPGP has no implementation for
///   (Camellia, Twofish) is what the sender used: `unsupported`.
/// - A typed `Unsupported`/`Unimplemented` error from rPGP is `unsupported`;
///   anything else is `malformed`. Neither verdict is authenticated.
fn content_error(error: &PgpError, gnupg_aead: bool) -> EngineError {
    use pgp::crypto::aead::Error as Aead;
    match cause(error) {
        Cause::Mdc => EngineError::NotIntegrityProtected,
        Cause::Aead(Aead::UnsupporedAlgorithm { .. }) if gnupg_aead => EngineError::Unsupported,
        Cause::Aead(_) => EngineError::NotIntegrityProtected,
        Cause::Unsupported => EngineError::Unsupported,
        Cause::Other => EngineError::Malformed,
    }
}

enum Cause<'a> {
    Mdc,
    Aead(&'a pgp::crypto::aead::Error),
    Unsupported,
    Other,
}

/// What an rPGP error is about, also when rPGP wraps it in an I/O error (it
/// does when a check happens while reading the decrypted stream).
fn cause(error: &PgpError) -> Cause<'_> {
    match error {
        PgpError::MdcError => Cause::Mdc,
        PgpError::Aead { source } => Cause::Aead(source),
        PgpError::Unsupported { .. } | PgpError::Unimplemented { .. } => Cause::Unsupported,
        PgpError::IO { source, .. } => {
            let Some(inner) = source.get_ref() else { return Cause::Other };
            if let Some(e) = inner.downcast_ref::<PgpError>() {
                cause(e)
            } else if let Some(e) = inner.downcast_ref::<pgp::crypto::aead::Error>() {
                Cause::Aead(e)
            } else {
                Cause::Other
            }
        }
        _ => Cause::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    #[test]
    fn distinct_signature_limit_stops_comparisons_at_the_first_excess_item() {
        struct Item(usize, Arc<AtomicUsize>);
        impl PartialEq for Item {
            fn eq(&self, other: &Self) -> bool {
                self.1.fetch_add(1, Ordering::Relaxed);
                self.0 == other.0
            }
        }
        let comparisons = Arc::new(AtomicUsize::new(0));
        let items = (0..100).map(|i| Item(i, comparisons.clone())).collect();
        assert!(matches!(capped(items), Err(EngineError::Malformed)));
        assert_eq!(
            comparisons.load(Ordering::Relaxed),
            MAX_SIGNATURES * (MAX_SIGNATURES + 1) / 2
        );
        assert_eq!(capped(vec![1; 100]).unwrap(), vec![1]);
    }

    #[test]
    fn multi_certificate_ring_tries_a_wrong_password_once_per_matching_key() {
        use pgp::composed::{
            EncryptionCaps, KeyType, MessageBuilder, SecretKeyParamsBuilder, SubkeyParamsBuilder,
        };
        use pgp::crypto::sym::SymmetricKeyAlgorithm;
        use rand::{rand_core::UnwrapErr, rngs::SysRng};
        let keys: Vec<_> = ["Alice", "Bob"]
            .into_iter()
            .map(|uid| {
                SecretKeyParamsBuilder::default()
                    .key_type(KeyType::Ed25519Legacy)
                    .can_certify(true)
                    .primary_user_id(uid.into())
                    .passphrase(Some("correct".into()))
                    .subkeys(vec![SubkeyParamsBuilder::default()
                        .key_type(KeyType::ECDH(
                            pgp::crypto::ecc_curve::ECCCurve::Curve25519Legacy,
                        ))
                        .can_encrypt(EncryptionCaps::All)
                        .passphrase(Some("correct".into()))
                        .build()
                        .unwrap()])
                    .build()
                    .unwrap()
                    .generate(&mut UnwrapErr(SysRng))
                    .unwrap()
            })
            .collect();
        let public = keys[0].to_public_key();
        let mut builder = MessageBuilder::from_bytes("", &b"secret"[..])
            .seipd_v1(&mut UnwrapErr(SysRng), SymmetricKeyAlgorithm::AES256);
        builder
            .encrypt_to_key(&mut UnwrapErr(SysRng), &public.public_subkeys[0])
            .unwrap();
        let ciphertext = builder.to_vec(&mut UnwrapErr(SysRng)).unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = attempts.clone();
        let password = Password::from(move || {
            counter.fetch_add(1, Ordering::Relaxed);
            Zeroizing::new(b"wrong".to_vec())
        });
        let message = Message::from_bytes(Cursor::new(&ciphertext)).unwrap();
        assert!(message
            .decrypt_the_ring(decryption_ring(&keys, &password), true)
            .is_err());
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        let bundle = keys
            .iter()
            .flat_map(|k| k.to_armored_bytes(ArmorOptions::default()).unwrap())
            .collect::<Vec<_>>();
        for pw in [b"wrong".as_slice(), b""] {
            assert_eq!(
                decrypt(&ciphertext, &bundle, pw, b"", SystemTime::now()),
                Err(EngineError::PassphraseRequired)
            );
        }
        assert_eq!(
            decrypt(&ciphertext, &bundle, b"correct", b"", SystemTime::now())
                .unwrap()
                .plaintext
                .as_slice(),
            b"secret"
        );
    }
}
