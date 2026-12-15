//! Outbound policy and ABI regressions. All keys are generated at runtime.
use dreamail_rpgp::{
    engine::{
        self,
        outbound::{self, *},
        EngineError, SignatureResult, Validity,
    },
    *,
};
use pgp::{
    composed::{
        ArmorOptions, Deserializable, DetachedSignature, Message, SignedPublicKey, SignedSecretKey,
    },
    crypto::{aead::AeadAlgorithm, hash::HashAlgorithm, sym::SymmetricKeyAlgorithm},
    packet::{SignatureType, SubpacketData},
    types::{KeyDetails, Password, S2kParams, SecretParams, StringToKey},
};
use serde_json::{json, Value};
use std::{
    io::Read,
    ptr,
    sync::OnceLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
const PW: &[u8] = b"test-only-long-passphrase";
fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}
fn generated(profile: Profile, uid: &str) -> GeneratedKeyMaterial {
    generate_key(
        &KeyGenerationOptions {
            schema_version: 1,
            profile,
            user_id: uid.into(),
            expires_in_secs: DEFAULT_EXPIRY_SECS,
        },
        PW,
        now(),
    )
    .unwrap()
}

#[test]
#[ignore = "2000 production Argon2id-protected keys; run explicitly for issue #16"]
fn generated_modern_keys_survive_2000_import_roundtrips() {
    for iteration in 0..2000 {
        let key = generated(Profile::Modern, "Roundtrip <roundtrip@example.org>");
        let inspected = engine::inspect_keys(&key.secret_key, now())
            .unwrap_or_else(|error| panic!("inspection {iteration}: {error:?}"));
        assert_eq!(inspected, vec![key.key.clone()], "inspection {iteration}");
        let imported = engine::import_secret(&key.secret_key, now())
            .unwrap_or_else(|error| panic!("import {iteration}: {error:?}"));
        assert_eq!(imported.keys, vec![key.key], "import {iteration}");
    }
}
fn alice() -> &'static GeneratedKeyMaterial {
    static KEY: OnceLock<GeneratedKeyMaterial> = OnceLock::new();
    KEY.get_or_init(|| generated(Profile::Modern, "Alice <alice@example.org>"))
}
fn bob() -> &'static GeneratedKeyMaterial {
    static KEY: OnceLock<GeneratedKeyMaterial> = OnceLock::new();
    KEY.get_or_init(|| generated(Profile::NistCurves, "Bob <bob@example.org>"))
}
fn carol() -> &'static GeneratedKeyMaterial {
    static KEY: OnceLock<GeneratedKeyMaterial> = OnceLock::new();
    KEY.get_or_init(|| generated(Profile::V4Compatible, "Carol <carol@example.org>"))
}
fn enc_options() -> EncryptionOptions {
    EncryptionOptions {
        schema_version: 1,
        recipient_fingerprints: vec![bob().key.fingerprint.clone()],
        sender_fingerprint: alice().key.fingerprint.clone(),
        encryption_keys: Default::default(),
    }
}
fn bundle() -> Vec<u8> {
    [alice().public_key.as_slice(), bob().public_key.as_slice()].concat()
}
fn public(bytes: &[u8]) -> SignedPublicKey {
    SignedPublicKey::from_armor_single(bytes).unwrap().0
}
fn private(bytes: &[u8]) -> SignedSecretKey {
    SignedSecretKey::from_armor_single(bytes).unwrap().0
}
fn unprotected(key: &GeneratedKeyMaterial) -> SignedSecretKey {
    let mut secret = private(&key.secret_key);
    secret
        .primary_key
        .remove_password(&Password::from(PW))
        .unwrap();
    for sub in &mut secret.secret_subkeys {
        sub.key.remove_password(&Password::from(PW)).unwrap();
    }
    secret
}
fn cfb_protected(key: &GeneratedKeyMaterial) -> SignedSecretKey {
    let mut secret = unprotected(key);
    secret
        .primary_key
        .set_password_with_s2k(
            &Password::from(PW),
            S2kParams::new_default(rand::thread_rng(), pgp::types::KeyVersion::V4),
        )
        .unwrap();
    for sub in &mut secret.secret_subkeys {
        sub.key
            .set_password_with_s2k(
                &Password::from(PW),
                S2kParams::new_default(rand::thread_rng(), pgp::types::KeyVersion::V4),
            )
            .unwrap();
    }
    secret
}

#[test]
fn reprotection_preserves_keys_and_enables_signing_for_every_profile() {
    use pgp::ser::Serialize;
    let new_pw: &[u8] = b"new-test-only-passphrase";
    // The signing component: a subkey for v6 profiles, the primary for v4.
    let signing = |summary: &engine::KeySummary| {
        if summary.version == 4 {
            summary.signing_usability
        } else {
            summary.subkeys[0].signing_usability
        }
    };
    for generated in [alice(), bob(), carol()] {
        for (source, old_pw) in [
            (unprotected(generated), b"".as_slice()),
            (cfb_protected(generated), PW),
        ] {
            let public_bytes = source.to_public_key().to_bytes().unwrap();
            let input = source.to_armored_bytes(ArmorOptions::default()).unwrap();
            assert_eq!(
                signing(&engine::inspect_keys(&input, now()).unwrap()[0]),
                SigningUsability::NeedsReprotection
            );
            let result = reprotect_secret(&input, old_pw, new_pw, now()).unwrap();
            assert_eq!(result.keys[0].fingerprint, generated.key.fingerprint);
            assert_eq!(signing(&result.keys[0]), SigningUsability::Usable);
            assert_eq!(
                engine::import_secret(&result.armored, now()).unwrap().keys,
                result.keys
            );
            let mut key = private(&result.armored);
            assert_eq!(key.to_public_key().to_bytes().unwrap(), public_bytes);
            for params in std::iter::once(key.primary_key.secret_params())
                .chain(key.secret_subkeys.iter().map(|s| s.key.secret_params()))
            {
                let SecretParams::Encrypted(e) = params else {
                    panic!("unprotected output")
                };
                assert!(matches!(
                    e.string_to_key_params(),
                    S2kParams::Aead {
                        sym_alg: SymmetricKeyAlgorithm::AES256,
                        aead_mode: AeadAlgorithm::Gcm,
                        s2k: StringToKey::Argon2 {
                            t: 3,
                            p: 1,
                            m_enc: 16,
                            ..
                        },
                        ..
                    }
                ));
            }
            key.primary_key
                .remove_password(&Password::from(new_pw))
                .unwrap();
            for sub in &mut key.secret_subkeys {
                sub.key.remove_password(&Password::from(new_pw)).unwrap();
            }
            let signature = sign_detached(
                b"reprotected",
                &generated.public_key,
                &result.armored,
                new_pw,
                &SigningOptions::default(),
                now(),
            )
            .unwrap();
            assert!(matches!(
                engine::verify_detached(b"reprotected", &signature, &generated.public_key, now())
                    .unwrap()
                    .as_slice(),
                [SignatureResult::Good { .. }]
            ));
            let options = EncryptionOptions {
                schema_version: 1,
                recipient_fingerprints: vec![generated.key.fingerprint.clone()],
                sender_fingerprint: generated.key.fingerprint.clone(),
                encryption_keys: Default::default(),
            };
            let (_, encrypted) =
                encrypt(b"still decrypts", &generated.public_key, &options, now()).unwrap();
            assert_eq!(
                engine::decrypt(
                    &encrypted,
                    &result.armored,
                    new_pw,
                    &generated.public_key,
                    now()
                )
                .unwrap()
                .plaintext
                .as_slice(),
                b"still decrypts"
            );
        }
    }
}

#[test]
fn reprotection_upgrades_bounded_argon_with_an_empty_old_passphrase() {
    let mut source = unprotected(alice());
    let weak = S2kParams::Aead {
        sym_alg: SymmetricKeyAlgorithm::AES128, aead_mode: AeadAlgorithm::Ocb,
        s2k: StringToKey::Argon2 { salt: [0; 16], t: 1, p: 1, m_enc: 3 },
        nonce: vec![0; 15].into(),
    };
    source.primary_key.set_password_with_s2k(&Password::empty(), weak.clone()).unwrap();
    for sub in &mut source.secret_subkeys {
        sub.key.set_password_with_s2k(&Password::empty(), weak.clone()).unwrap();
    }
    let encoded = source.to_armored_bytes(ArmorOptions::default()).unwrap();
    let result = reprotect_secret(&encoded, b"", PW, now()).unwrap();
    assert_eq!(result.keys[0], alice().key);
    assert!(sign_detached(b"upgraded", &alice().public_key, &result.armored, PW,
        &SigningOptions::default(), now()).is_ok());
}

#[test]
fn reprotection_preserves_legacy_v4_and_revocation_and_keeps_the_protection_rule() {
    use pgp::ser::Serialize;
    let mut legacy = gnupg_shaped(false);
    legacy
        .primary_key
        .set_password_with_s2k(
            &Password::from(PW),
            S2kParams::Cfb {
                sym_alg: SymmetricKeyAlgorithm::CAST5,
                s2k: StringToKey::IteratedAndSalted {
                    hash_alg: HashAlgorithm::Sha256,
                    salt: [0; 8],
                    count: 96,
                },
                iv: vec![0; 8].into(),
            },
        )
        .unwrap();
    let input = legacy.to_armored_bytes(ArmorOptions::default()).unwrap();
    let public = legacy
        .to_public_key()
        .to_armored_bytes(ArmorOptions::default())
        .unwrap();
    let sign = |secret: &[u8]| {
        sign_detached(b"legacy", &public, secret, PW, &SigningOptions::default(), now())
    };
    // The CAST5-protected input does not sign: protection is still checked.
    assert_eq!(sign(&input).err(), Some(EngineError::PolicyViolation));
    let result = reprotect_secret(&input, PW, PW, now()).unwrap();
    let key = private(&result.armored);
    assert_eq!(
        key.to_public_key().to_bytes().unwrap(),
        legacy.to_public_key().to_bytes().unwrap()
    );
    assert_eq!(result.keys[0].version, 4);
    assert_eq!(
        result.keys[0].fingerprint,
        hex_fingerprint(&legacy.primary_key)
    );
    assert_eq!(result.keys[0].signing_usability, SigningUsability::Usable);
    let signature = sign(&result.armored).unwrap();
    assert!(matches!(
        engine::verify_detached(b"legacy", &signature, &public, now())
            .unwrap()
            .as_slice(),
        [SignatureResult::Good { .. }]
    ));

    let mut revoked = private(&alice().secret_key);
    revoked.details = SignedPublicKey::from_armor_single(alice().revocation.as_slice())
        .unwrap()
        .0
        .details;
    let input = revoked.to_armored_bytes(ArmorOptions::default()).unwrap();
    let result = reprotect_secret(&input, PW, PW, now()).unwrap();
    assert_eq!(result.keys[0].validity, Validity::Revoked);
    assert_eq!(
        private(&result.armored).to_public_key().to_bytes().unwrap(),
        revoked.to_public_key().to_bytes().unwrap()
    );
}

/// A v4 key shaped as GnuPG makes it, by rPGP: an EdDSALegacy (alg 22)
/// [SC] primary and a Cv25519 encryption subkey, optionally followed by an
/// alg-22 signing subkey. Unprotected, as GnuPG exports a key without a
/// passphrase. It advertises SEIPD v1 only and GnuPG's AES preferences.
fn gnupg_shaped(signing_subkey: bool) -> SignedSecretKey {
    gnupg_shaped_with(true, signing_subkey)
}
fn gnupg_shaped_with(primary_signs: bool, signing_subkey: bool) -> SignedSecretKey {
    gnupg_key(
        primary_signs,
        signing_subkey,
        &[SymmetricKeyAlgorithm::AES256, SymmetricKeyAlgorithm::AES192, SymmetricKeyAlgorithm::AES128],
    )
}
fn gnupg_key(
    primary_signs: bool,
    signing_subkey: bool,
    ciphers: &[SymmetricKeyAlgorithm],
) -> SignedSecretKey {
    use pgp::{
        composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder},
        crypto::ecc_curve::ECCCurve,
    };
    let mut subkeys = vec![SubkeyParamsBuilder::default()
        .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
        .can_encrypt(EncryptionCaps::All)
        .build()
        .unwrap()];
    if signing_subkey {
        subkeys.push(
            SubkeyParamsBuilder::default()
                .key_type(KeyType::Ed25519Legacy)
                .can_sign(true)
                .build()
                .unwrap(),
        );
    }
    SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(primary_signs)
        .primary_user_id("GnuPG <gnupg@example.org>".into())
        .preferred_symmetric_algorithms(ciphers.iter().copied().collect())
        .subkeys(subkeys)
        .build()
        .unwrap()
        .generate(rand::thread_rng())
        .unwrap()
}
fn issuer(signature: &[u8]) -> String {
    let sig = DetachedSignature::from_armor_single(signature).unwrap().0;
    let issuers = sig.signature.issuer_fingerprint();
    assert_eq!(issuers.len(), 1);
    issuers[0]
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}
fn select_key(fingerprint: &str) -> SigningOptions {
    SigningOptions {
        signing_key_fingerprint: Some(fingerprint.into()),
        ..Default::default()
    }
}

#[test]
fn gnupg_shaped_v4_keys_sign_after_reprotection() {
    for signing_subkey in [false, true] {
        let key = gnupg_shaped(signing_subkey);
        let primary = hex_fingerprint(&key.primary_key);
        let cert = key.to_public_key();
        let public = cert.to_armored_bytes(ArmorOptions::default()).unwrap();
        let input = key.to_armored_bytes(ArmorOptions::default()).unwrap();
        let case = format!("signing subkey: {signing_subkey}");

        let imported = engine::import_secret(&input, now()).unwrap().keys;
        let summary = &imported[0];
        assert_eq!((summary.version, summary.algorithm.as_str()), (4, "EdDSALegacy"), "{case}");
        assert_eq!(summary.validity, Validity::Valid, "{case}");
        assert!(summary.can_sign_outbound, "{case}");
        assert_eq!(summary.signing_usability, SigningUsability::NeedsReprotection, "{case}");
        assert!(summary.subkeys[0].can_encrypt_outbound, "{case}");
        assert!(!summary.subkeys[0].can_sign_outbound, "{case}");
        assert_eq!(summary.subkeys[0].signing_usability, SigningUsability::NotEligible, "{case}");
        if signing_subkey {
            assert!(summary.subkeys[1].can_sign_outbound, "{case}");
            assert_eq!(summary.subkeys[1].signing_usability, SigningUsability::NeedsReprotection);
        }
        let public_only = &engine::import_public(&public, now()).unwrap().keys[0];
        assert!(public_only.can_sign_outbound, "{case}");
        assert_eq!(public_only.signing_usability, SigningUsability::NoSecretKey, "{case}");

        // Refused before re-protection: unprotected keys never sign.
        for options in [SigningOptions::default(), select_key(&primary)] {
            assert_eq!(
                sign_detached(b"data", &public, &input, PW, &options, now()),
                Err(EngineError::PolicyViolation),
                "{case}"
            );
        }
        let result = reprotect_secret(&input, b"", PW, now()).unwrap();
        assert_eq!(result.keys[0].signing_usability, SigningUsability::Usable, "{case}");
        assert_eq!(result.keys[0].subkeys.len(), cert.public_subkeys.len());

        let data = b"Content-Type: text/plain\r\n\r\nfrom a GnuPG-shaped key\r\n";
        // A valid signing subkey is preferred; otherwise the primary signs.
        let expected = if signing_subkey {
            hex_fingerprint(&cert.public_subkeys[1].key)
        } else {
            primary.clone()
        };
        let lowercase = primary.to_ascii_lowercase();
        for (options, issued_by) in [
            (SigningOptions::default(), &expected),
            (select_key(&primary), &primary),
            (select_key(&lowercase), &primary),
        ] {
            let signature = sign_detached(data, &public, &result.armored, PW, &options, now()).unwrap();
            assert_eq!(&issuer(&signature), issued_by, "{case}");
            assert!(matches!(
                engine::verify_detached(data, &signature, &public, now()).unwrap().as_slice(),
                [SignatureResult::Good { .. }]
            ), "{case}");
            let sig = DetachedSignature::from_armor_single(signature.as_slice()).unwrap().0;
            assert_eq!(sig.signature.hash_alg(), Some(HashAlgorithm::Sha256));
            if issued_by == &primary {
                sig.verify(&cert.primary_key, data).unwrap();
            } else {
                sig.verify(&cert.public_subkeys[1].key, data).unwrap();
            }
        }

        // A GnuPG-shaped key is a recipient (DEC-234): SEIPD v1 with an MDC
        // for every recipient, its Cv25519 subkey, AES-256.
        let to_self = EncryptionOptions {
            schema_version: 1,
            recipient_fingerprints: vec![primary.clone()],
            sender_fingerprint: primary.clone(),
            encryption_keys: Default::default(),
        };
        let to_bob = EncryptionOptions {
            schema_version: 1,
            recipient_fingerprints: vec![bob().key.fingerprint.clone()],
            sender_fingerprint: primary.clone(),
            encryption_keys: Default::default(),
        };
        let bob_to_gnupg = EncryptionOptions {
            schema_version: 1,
            recipient_fingerprints: vec![primary.clone()],
            sender_fingerprint: bob().key.fingerprint.clone(),
            encryption_keys: Default::default(),
        };
        let certs = [public.as_slice(), bob().public_key.as_slice()].concat();
        let encryption_subkey = hex_fingerprint(&cert.public_subkeys[0].key);
        for (options, signed) in [(&to_self, false), (&to_self, true), (&to_bob, false), (&to_bob, true),
            (&bob_to_gnupg, false)]
        {
            let (plan, encrypted) = if signed {
                sign_encrypt(b"data", &certs, options, &result.armored, PW, &SigningOptions::default(), now())
            } else {
                encrypt(b"data", &certs, options, now())
            }
            .unwrap_or_else(|e| panic!("{case}: {e:?}"));
            assert_eq!((plan.seipd_version, plan.aead, plan.cipher), (1, "none", "aes256"), "{case}");
            assert_eq!(plan_encryption(&certs, options, now()).unwrap(), plan, "{case}");
            let gnupg = plan.recipients.iter().find(|r| r.fingerprint == primary).unwrap();
            assert_eq!(gnupg.encryption_key_fingerprint, encryption_subkey, "{case}");
            let mut readers = vec![result.armored.as_slice()];
            if options.recipient_fingerprints[0] == bob().key.fingerprint
                || options.sender_fingerprint == bob().key.fingerprint
            {
                readers.push(bob().secret_key.as_slice());
            }
            for secret in readers {
                let decoded = engine::decrypt(&encrypted, secret, PW, &certs, now()).unwrap();
                assert_eq!(decoded.plaintext.as_slice(), b"data", "{case}");
                if signed {
                    assert!(matches!(decoded.signatures.as_slice(), [SignatureResult::Good { .. }]), "{case}");
                } else {
                    assert!(decoded.signatures.is_empty(), "{case}");
                }
            }
        }
    }
}

#[test]
fn a_v4_primary_key_signs_only_with_the_sign_flag() {
    for primary_signs in [false, true] {
        let key = gnupg_shaped_with(primary_signs, false);
        let primary = hex_fingerprint(&key.primary_key);
        let public = key.to_public_key().to_armored_bytes(ArmorOptions::default()).unwrap();
        let input = key.to_armored_bytes(ArmorOptions::default()).unwrap();
        let result = reprotect_secret(&input, b"", PW, now()).unwrap();
        assert_eq!(result.keys[0].validity, Validity::Valid);
        assert_eq!(result.keys[0].can_sign_outbound, primary_signs);
        assert_eq!(
            result.keys[0].signing_usability,
            if primary_signs { SigningUsability::Usable } else { SigningUsability::NotEligible }
        );
        for options in [SigningOptions::default(), select_key(&primary)] {
            let signed = sign_detached(b"data", &public, &result.armored, PW, &options, now());
            if primary_signs {
                assert_eq!(issuer(&signed.unwrap()), primary);
            } else {
                assert_eq!(signed, Err(EngineError::NoSigningKey));
            }
        }
    }
    // A v6 certification-only primary (as generated) does not sign either.
    let summary = &alice().key;
    assert!(!summary.can_sign_outbound);
    assert_eq!(summary.signing_usability, SigningUsability::NotEligible);
}

/// Outbound follows incoming verification: a newer direct-key signature
/// that drops the sign flag stops the primary, even though its user-ID
/// self-signature still grants signing.
#[test]
fn a_v4_primary_key_follows_its_newest_direct_key_signature() {
    use pgp::packet::{KeyFlags, SignatureConfig, Subpacket};
    let mut key = gnupg_shaped(false);
    let mut flags = KeyFlags::default();
    flags.set_certify(true);
    let mut config = SignatureConfig::v4(SignatureType::Key, key.primary_key.algorithm(), HashAlgorithm::Sha256);
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::IssuerFingerprint(key.primary_key.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::SignatureCreationTime(
            pgp::types::Timestamp::from_secs(1_799_999_000),
        ))
        .unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    let direct = config
        .sign_key(&key.primary_key, &Password::empty(), key.primary_key.public_key())
        .unwrap();
    key.details.direct_signatures.push(direct);
    let public = key.to_public_key().to_armored_bytes(ArmorOptions::default()).unwrap();
    let input = key.to_armored_bytes(ArmorOptions::default()).unwrap();
    let result = reprotect_secret(&input, b"", PW, now()).unwrap();
    assert_eq!(result.keys[0].validity, Validity::Valid);
    assert!(!result.keys[0].can_sign_outbound);
    assert_eq!(result.keys[0].signing_usability, SigningUsability::NotEligible);
    assert_eq!(
        sign_detached(b"data", &public, &result.armored, PW, &SigningOptions::default(), now()),
        Err(EngineError::NoSigningKey)
    );
}

/// An EdDSALegacy primary no longer refuses its certificate as such: a v4
/// certificate that advertises SEIPD v2 and AES-GCM and has a native X25519
/// subkey is a recipient. Encryption policy itself is unchanged.
#[test]
fn a_legacy_primary_with_a_native_x25519_subkey_is_an_encryption_recipient() {
    use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
    let key = SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Mixed <mixed@example.org>".into())
        .feature_seipd_v2(true)
        .preferred_symmetric_algorithms([SymmetricKeyAlgorithm::AES256].into_iter().collect())
        .preferred_aead_algorithms(
            [(SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Gcm)].into_iter().collect(),
        )
        .subkeys(vec![SubkeyParamsBuilder::default()
            .key_type(KeyType::X25519)
            .can_encrypt(EncryptionCaps::All)
            .build()
            .unwrap()])
        .build()
        .unwrap()
        .generate(rand::thread_rng())
        .unwrap();
    let primary = hex_fingerprint(&key.primary_key);
    let certs = [
        key.to_public_key().to_armored_bytes(ArmorOptions::default()).unwrap(),
        bob().public_key.clone(),
    ]
    .concat();
    let options = EncryptionOptions {
        schema_version: 1,
        recipient_fingerprints: vec![primary.clone()],
        sender_fingerprint: bob().key.fingerprint.clone(),
        encryption_keys: Default::default(),
    };
    let (plan, _) = encrypt(b"data", &certs, &options, now()).unwrap();
    assert_eq!(plan.seipd_version, 2);
    let selected = plan.recipients.iter().find(|r| r.fingerprint == primary).unwrap();
    assert_eq!(selected.encryption_key_fingerprint, hex_fingerprint(&key.secret_subkeys[0].key));
}

/// Every public-key ESK of an armored message, as (is v3, key ID).
fn pkesks(armored: &[u8]) -> Vec<bool> {
    use pgp::{composed::Esk, packet::PublicKeyEncryptedSessionKey};
    let Message::Encrypted { esk, .. } = Message::from_armor(armored).unwrap().0 else {
        panic!("not an encrypted message")
    };
    esk.iter()
        .map(|e| match e {
            Esk::PublicKeyEncryptedSessionKey(p) => matches!(p, PublicKeyEncryptedSessionKey::V3 { .. }),
            Esk::SymKeyEncryptedSessionKey(_) => panic!("unexpected SKESK"),
        })
        .collect()
}
fn to(recipients: &[&GeneratedKeyMaterial], sender: &GeneratedKeyMaterial) -> EncryptionOptions {
    EncryptionOptions {
        schema_version: 1,
        recipient_fingerprints: recipients.iter().map(|k| k.key.fingerprint.clone()).collect(),
        sender_fingerprint: sender.key.fingerprint.clone(),
        encryption_keys: Default::default(),
    }
}

/// SEIPD v1 uses the strongest cipher every key lists, AES-256 then
/// AES-128; nothing else, and no AEAD.
#[test]
fn a_v4_recipient_gets_the_strongest_cipher_every_key_lists() {
    for (ciphers, expected) in [
        (vec![SymmetricKeyAlgorithm::AES256, SymmetricKeyAlgorithm::AES128], Ok("aes256")),
        (vec![SymmetricKeyAlgorithm::AES192, SymmetricKeyAlgorithm::AES128], Ok("aes128")),
        (vec![SymmetricKeyAlgorithm::AES128], Ok("aes128")),
        (vec![SymmetricKeyAlgorithm::AES192], Err(EngineError::NoCommonAlgorithm)),
        (vec![SymmetricKeyAlgorithm::AES256], Ok("aes256")),
        (vec![], Err(EngineError::NoCommonAlgorithm)),
    ] {
        let key = gnupg_key(true, false, &ciphers);
        let primary = hex_fingerprint(&key.primary_key);
        let certs = [
            key.to_public_key().to_armored_bytes(ArmorOptions::default()).unwrap(),
            bob().public_key.clone(),
        ]
        .concat();
        let options = EncryptionOptions {
            schema_version: 1,
            recipient_fingerprints: vec![primary],
            sender_fingerprint: bob().key.fingerprint.clone(),
            encryption_keys: Default::default(),
        };
        let planned = plan_encryption(&certs, &options, now());
        assert_eq!(planned.as_ref().map(|p| p.cipher), expected.as_ref().copied(), "{ciphers:?}");
        if let Ok(plan) = planned {
            assert_eq!((plan.seipd_version, plan.aead), (1, "none"));
            let (_, encrypted) = encrypt(b"data", &certs, &options, now()).unwrap();
            let secret = key.to_armored_bytes(ArmorOptions::default()).unwrap();
            assert_eq!(engine::decrypt(&encrypted, &secret, b"", &certs, now()).unwrap().plaintext.as_slice(), b"data");
        } else {
            assert_eq!(encrypt(b"data", &certs, &options, now()).map(|_| ()), Err(EngineError::NoCommonAlgorithm));
        }
    }
}

/// v4 and v6 recipients together: one SEIPD v1 message with v3 PKESKs
/// for every key, the v6 X25519 and P-256 subkeys included. All-v6 stays
/// SEIPD v2 with AES-256-GCM.
#[test]
fn mixed_v4_and_v6_recipients_share_one_seipd_v1_message() {
    let everyone = [alice(), bob(), carol()];
    let certs: Vec<u8> = everyone.iter().flat_map(|k| k.public_key.clone()).collect();
    let data = b"Content-Type: text/plain\r\n\r\nto everyone\r\n";
    for (sender, recipients) in [(alice(), [bob(), carol()]), (carol(), [alice(), bob()])] {
        let options = to(&recipients, sender);
        let (plan, encrypted) = encrypt(data, &certs, &options, now()).unwrap();
        assert_eq!((plan.seipd_version, plan.aead, plan.cipher), (1, "none", "aes256"));
        assert_eq!(plan.recipients.len(), 3);
        assert_eq!(pkesks(&encrypted), vec![true; 3]);
        let (_, signed) = sign_encrypt(data, &certs, &options, &sender.secret_key, PW,
            &SigningOptions::default(), now()).unwrap();
        assert_eq!(pkesks(&signed), vec![true; 3]);
        for key in everyone {
            let decoded = engine::decrypt(&encrypted, &key.secret_key, PW, &certs, now()).unwrap();
            assert_eq!(decoded.plaintext.as_slice(), data);
            assert!(decoded.signatures.is_empty());
            let decoded = engine::decrypt(&signed, &key.secret_key, PW, &certs, now()).unwrap();
            assert_eq!(decoded.plaintext.as_slice(), data);
            assert!(matches!(decoded.signatures.as_slice(), [SignatureResult::Good { .. }]));
        }
    }
    let (plan, encrypted) = encrypt(data, &certs, &to(&[bob()], alice()), now()).unwrap();
    assert_eq!((plan.seipd_version, plan.aead, plan.cipher), (2, "gcm", "aes256"));
    assert_eq!(pkesks(&encrypted), vec![false; 2]);
}

/// GnuPG's RSA layout: an RSA [SC] primary and an RSA encryption subkey.
fn rsa_key(primary_bits: u32, subkey_bits: u32) -> SignedSecretKey {
    use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
    SecretKeyParamsBuilder::default()
        .key_type(KeyType::Rsa(primary_bits))
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("RSA <rsa@example.org>".into())
        .preferred_symmetric_algorithms(
            [SymmetricKeyAlgorithm::AES256, SymmetricKeyAlgorithm::AES128].into_iter().collect(),
        )
        .subkeys(vec![SubkeyParamsBuilder::default()
            .key_type(KeyType::Rsa(subkey_bits))
            .can_encrypt(EncryptionCaps::All)
            .build()
            .unwrap()])
        .build()
        .unwrap()
        .generate(rand::thread_rng())
        .unwrap()
}

/// RSA recipients need a modulus of 3072 bits or more, primary key
/// included; outbound policy never signs with RSA.
#[test]
fn rsa_recipients_need_3072_bits_and_never_sign() {
    for (primary_bits, subkey_bits, expected) in [
        (3072, 3072, Ok(())),
        (4096, 3072, Ok(())),
        (2048, 2048, Err(EngineError::PolicyViolation)),
        (2048, 3072, Err(EngineError::PolicyViolation)),
        (3072, 2048, Err(EngineError::NoEncryptionKey)),
    ] {
        let case = format!("RSA {primary_bits}/{subkey_bits}");
        let key = rsa_key(primary_bits, subkey_bits);
        let primary = hex_fingerprint(&key.primary_key);
        let public = key.to_public_key().to_armored_bytes(ArmorOptions::default()).unwrap();
        let certs = [public.as_slice(), bob().public_key.as_slice()].concat();
        let options = EncryptionOptions {
            schema_version: 1,
            recipient_fingerprints: vec![primary.clone()],
            sender_fingerprint: bob().key.fingerprint.clone(),
            encryption_keys: Default::default(),
        };
        let planned = plan_encryption(&certs, &options, now());
        assert_eq!(planned.as_ref().map(|_| ()).map_err(|e| *e), expected, "{case}");
        let summary = &engine::import_public(&public, now()).unwrap().keys[0];
        assert!(!summary.can_sign_outbound, "{case}");
        assert_eq!(summary.subkeys[0].can_encrypt_outbound, expected.is_ok(), "{case}");
        if expected.is_err() {
            continue;
        }
        let plan = planned.unwrap();
        assert_eq!((plan.seipd_version, plan.aead, plan.cipher), (1, "none", "aes256"), "{case}");
        let gnupg = plan.recipients.iter().find(|r| r.fingerprint == primary).unwrap();
        assert_eq!(gnupg.encryption_key_fingerprint, hex_fingerprint(&key.secret_subkeys[0].key));
        let (_, encrypted) = encrypt(b"data", &certs, &options, now()).unwrap();
        let secret = key.to_armored_bytes(ArmorOptions::default()).unwrap();
        assert_eq!(engine::decrypt(&encrypted, &secret, b"", &certs, now()).unwrap().plaintext.as_slice(), b"data");
        // The [SC] RSA primary does not sign outbound, even re-protected.
        let reprotected = reprotect_secret(&secret, b"", PW, now()).unwrap();
        assert_eq!(reprotected.keys[0].signing_usability, SigningUsability::NotEligible);
        for signing in [SigningOptions::default(), select_key(&primary)] {
            assert_eq!(
                sign_detached(b"data", &public, &reprotected.armored, PW, &signing, now()),
                Err(EngineError::NoSigningKey),
                "{case}"
            );
        }
        let to_bob = EncryptionOptions {
            schema_version: 1,
            recipient_fingerprints: vec![bob().key.fingerprint.clone()],
            sender_fingerprint: primary.clone(),
            encryption_keys: Default::default(),
        };
        assert_eq!(
            sign_encrypt(b"data", &certs, &to_bob, &reprotected.armored, PW, &SigningOptions::default(), now()).err(),
            Some(EngineError::NoSigningKey),
            "{case}"
        );
    }
}

#[test]
fn a_revoked_signing_subkey_falls_back_to_the_primary_only_by_default() {
    use pgp::packet::{SignatureConfig, Subpacket};
    let key = gnupg_shaped(true);
    let primary = hex_fingerprint(&key.primary_key);
    let subkey = hex_fingerprint(&key.secret_subkeys[1].key);
    let input = key.to_armored_bytes(ArmorOptions::default()).unwrap();
    let secret = reprotect_secret(&input, b"", PW, now()).unwrap().armored;
    let revoked = |cert: &mut SignedPublicKey| {
        let mut config = SignatureConfig::v4(
            SignatureType::SubkeyRevocation,
            key.primary_key.algorithm(),
            HashAlgorithm::Sha256,
        );
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::IssuerFingerprint(key.primary_key.fingerprint())).unwrap(),
            Subpacket::regular(SubpacketData::SignatureCreationTime(
                pgp::types::Timestamp::from_secs(1_799_999_000),
            ))
            .unwrap(),
        ];
        let revocation = config
            .sign_subkey_binding(
                &key.primary_key,
                key.primary_key.public_key(),
                &Password::empty(),
                key.secret_subkeys[1].key.public_key(),
            )
            .unwrap();
        cert.public_subkeys[1].signatures.push(revocation);
    };
    let mut stored = key.to_public_key();
    revoked(&mut stored);
    let stored = stored.to_armored_bytes(ArmorOptions::default()).unwrap();
    let summary = &engine::inspect_keys(&stored, now()).unwrap()[0];
    assert!(!summary.subkeys[1].can_sign_outbound);
    assert!(summary.can_sign_outbound);

    // By default the primary signs instead of the revoked subkey.
    let signature = sign_detached(b"data", &stored, &secret, PW, &SigningOptions::default(), now()).unwrap();
    assert_eq!(issuer(&signature), primary);
    assert!(matches!(
        engine::verify_detached(b"data", &signature, &stored, now()).unwrap().as_slice(),
        [SignatureResult::Good { .. }]
    ));
    // The revoked subkey, chosen explicitly, never falls back.
    assert_eq!(
        sign_detached(b"data", &stored, &secret, PW, &select_key(&subkey), now()),
        Err(EngineError::KeyRevoked)
    );
    // A revocation kept only in the secret key's own copy stops the subkey
    // the stored certificate selects; it is not silently replaced.
    let mut own = private(&secret);
    let mut own_public = own.to_public_key();
    revoked(&mut own_public);
    own.secret_subkeys[1].signatures = own_public.public_subkeys[1].signatures.clone();
    let own = own.to_armored_bytes(ArmorOptions::default()).unwrap();
    let public = key.to_public_key().to_armored_bytes(ArmorOptions::default()).unwrap();
    assert_eq!(
        sign_detached(b"data", &public, &own, PW, &SigningOptions::default(), now()),
        Err(EngineError::KeyRevoked)
    );
}

#[test]
fn reprotection_checks_every_component_before_unlock_and_returns_no_partial_key() {
    use pgp::types::EncryptedSecretParams;
    let mut key = private(&alice().secret_key);
    let sub = &mut key.secret_subkeys[1].key;
    *sub = pgp::packet::SecretSubkey::new(
        sub.public_key().clone(),
        SecretParams::Encrypted(EncryptedSecretParams::new(
            vec![0; 32].into(),
            S2kParams::Aead {
                sym_alg: SymmetricKeyAlgorithm::AES256,
                aead_mode: AeadAlgorithm::Gcm,
                s2k: StringToKey::Argon2 {
                    salt: [0; 16],
                    t: 4,
                    p: 1,
                    m_enc: 16,
                },
                nonce: vec![0; 12].into(),
            },
        )),
    )
    .unwrap();
    let invalid = key.to_armored_bytes(ArmorOptions::default()).unwrap();
    assert_eq!(
        reprotect_secret(&invalid, b"wrong", PW, now()).err(),
        Some(EngineError::PolicyViolation)
    );

    let mut mixed = private(&alice().secret_key);
    mixed.secret_subkeys[1]
        .key
        .remove_password(&Password::from(PW))
        .unwrap();
    mixed.secret_subkeys[1]
        .key
        .set_password_with_s2k(
            &Password::from("different"),
            S2kParams::new_default(rand::thread_rng(), pgp::types::KeyVersion::V6),
        )
        .unwrap();
    let mixed = mixed.to_armored_bytes(ArmorOptions::default()).unwrap();
    unsafe {
        let result = dm_pgp_reprotect_secret(input(&mixed), input(PW), input(PW), 1_800_000_000);
        assert_eq!(ffi_json(&result.json)["error"], "bad_passphrase");
        assert_eq!(result.data.len, 0);
        dm_pgp_free(result);
    }
    private(&mixed)
        .primary_key
        .remove_password(&Password::from(PW))
        .unwrap();
}

#[test]
fn reprotection_abi_and_limits_are_fail_closed() {
    assert_eq!(
        reprotect_secret(&alice().secret_key, PW, b"", now()).err(),
        Some(EngineError::PassphraseRequired)
    );
    for (old, new) in [
        (vec![0; MAX_PASSPHRASE + 1], PW.to_vec()),
        (PW.to_vec(), vec![0; MAX_PASSPHRASE + 1]),
    ] {
        assert_eq!(
            reprotect_secret(&alice().secret_key, &old, &new, now()).err(),
            Some(EngineError::TooLarge)
        );
    }
    assert_eq!(
        reprotect_secret(&alice().public_key, PW, PW, now()).err(),
        Some(EngineError::NoSecretKey)
    );
    let multiple = [alice().secret_key.as_slice(), bob().secret_key.as_slice()].concat();
    assert_eq!(
        reprotect_secret(&multiple, PW, PW, now()).err(),
        Some(EngineError::NoSecretKey)
    );
    let mut many = private(&alice().secret_key);
    many.secret_subkeys = vec![many.secret_subkeys[0].clone(); MAX_REPROTECT_COMPONENTS];
    let many = many.to_armored_bytes(ArmorOptions::default()).unwrap();
    assert_eq!(
        reprotect_secret(&many, b"wrong", PW, now()).err(),
        Some(EngineError::TooLarge)
    );
    unsafe {
        for (secret, old, new, time, error) in [
            (
                input(&alice().secret_key),
                input(b"wrong"),
                input(PW),
                1_800_000_000,
                "bad_passphrase",
            ),
            (
                input(&alice().secret_key),
                input(PW),
                input(b""),
                1_800_000_000,
                "passphrase_required",
            ),
            (
                input(b"garbage"),
                input(PW),
                input(PW),
                1_800_000_000,
                "malformed",
            ),
            (
                input(&alice().secret_key),
                input(PW),
                input(PW),
                0,
                "internal",
            ),
            (
                DMInput {
                    ptr: ptr::null(),
                    len: 1,
                },
                input(PW),
                input(PW),
                1_800_000_000,
                "invalid_options",
            ),
            (
                DMInput {
                    ptr: ptr::null(),
                    len: MAX_KEY_INPUT + 1,
                },
                input(PW),
                input(PW),
                1_800_000_000,
                "too_large",
            ),
        ] {
            let result = dm_pgp_reprotect_secret(secret, old, new, time);
            assert_eq!(ffi_json(&result.json)["error"], error);
            assert_eq!(result.data.len, 0);
            dm_pgp_free(result);
        }
        let plain = unprotected(alice())
            .to_armored_bytes(ArmorOptions::default())
            .unwrap();
        let result = dm_pgp_reprotect_secret(input(&plain), input(b""), input(PW), 1_800_000_000);
        assert_eq!(
            ffi_json(&result.json)["keys"][0]["subkeys"][0]["signing_usability"],
            "usable"
        );
        let bytes = std::slice::from_raw_parts(result.data.ptr, result.data.len);
        assert_eq!(engine::inspect_keys(bytes, now()).unwrap()[0], alice().key);
        dm_pgp_free(result);
    }
    assert!(capabilities()["operations"]
        .as_array()
        .unwrap()
        .contains(&json!("reprotect_secret")));
}

fn metadata(cert: &mut SignedPublicKey, change: impl FnOnce(&mut pgp::packet::SignatureConfig)) {
    let mut config = cert.details.direct_signatures[0].config().unwrap().clone();
    change(&mut config);
    config.hashed_subpackets = config
        .hashed_subpackets
        .into_iter()
        .map(|p| pgp::packet::Subpacket::regular(p.data).unwrap())
        .collect();
    let key = private(&bob().secret_key);
    cert.details.direct_signatures[0] = config
        .sign_key(
            &key.primary_key,
            &Password::from(PW),
            key.primary_key.public_key(),
        )
        .unwrap();
}

#[test]
fn generated_profiles_have_valid_expiring_separate_protected_keys_and_revocation() {
    for key in [alice(), bob(), carol()] {
        assert_eq!(key.key.created, 1_800_000_000);
        let expiry = 1_800_000_000 + u64::from(DEFAULT_EXPIRY_SECS);
        assert_eq!(key.key.expires, Some(expiry));
        assert_eq!(key.key.validity, Validity::Valid);
        let public = public(&key.public_key);
        public.verify_bindings().unwrap();
        if key.profile == Profile::V4Compatible {
            v4_compatible_layout(key, &public, expiry);
        } else {
            assert_eq!(key.key.version, 6);
            assert_eq!(key.key.fingerprint.len(), 64);
            assert_eq!(public.public_subkeys.len(), 2);
            assert!(!public.details.direct_signatures[0].key_flags().sign());
        }
        let secret = private(&key.secret_key);
        for params in std::iter::once(secret.primary_key.secret_params())
            .chain(secret.secret_subkeys.iter().map(|s| s.key.secret_params()))
        {
            let SecretParams::Encrypted(e) = params else {
                panic!("secret material is unprotected")
            };
            assert!(matches!(
                e.string_to_key_params(),
                S2kParams::Aead {
                    sym_alg: SymmetricKeyAlgorithm::AES256,
                    aead_mode: AeadAlgorithm::Gcm,
                    s2k: StringToKey::Argon2 {
                        t: 3,
                        p: 1,
                        m_enc: 16,
                        ..
                    },
                    ..
                }
            ));
        }
        let revoked = engine::inspect_keys(&key.revocation, now()).unwrap();
        assert_eq!(revoked[0].validity, Validity::Revoked);
        let revocation = &SignedPublicKey::from_armor_single(key.revocation.as_slice()).unwrap().0.details.revocation_signatures;
        assert_eq!(revocation.len(), 1);
        assert_eq!(revocation[0].hash_alg(), Some(HashAlgorithm::Sha256));
        let expired = now() + Duration::from_secs(u64::from(DEFAULT_EXPIRY_SECS));
        assert_eq!(
            engine::inspect_keys(&key.public_key, expired).unwrap()[0].validity,
            Validity::Expired
        );
        assert!(engine::import_secret(&key.secret_key, now()).is_ok());
    }
    let cap = capabilities();
    assert_eq!(cap["default_profile"], "modern");
    assert_eq!(cap["profiles"], json!(["modern", "nist_curves", "v4_compatible"]));
    assert_eq!(cap["aead"], "gcm");
    assert_eq!((&cap["key_version"], &cap["seipd_version"]), (&json!(6), &json!(2)));
    assert_eq!(cap["key_versions"], json!([6, 4]));
    assert_eq!(cap["seipd_versions"], json!([2, 1]));
    assert_eq!(cap["v4_encryption"], true);
    assert_eq!(cap["rsa_min_bits"], 3072);
    assert_eq!(cap["policy_version"], 1);
}

/// The `v4_compatible` layout: GnuPG's v4 Ed25519 [SC] primary and one
/// Cv25519 encryption subkey (KDF SHA-256, AES-128), SEIPD v1 only, no AEAD
/// preferences, SHA-256 self-signatures that expire with the key.
fn v4_compatible_layout(key: &GeneratedKeyMaterial, public: &SignedPublicKey, expiry: u64) {
    use pgp::types::{EcdhPublicParams, PublicParams};
    let summary = &key.key;
    assert_eq!((summary.version, summary.algorithm.as_str()), (4, "EdDSALegacy"));
    assert_eq!(summary.fingerprint.len(), 40);
    assert!(summary.can_sign_outbound);
    assert_eq!(summary.signing_usability, SigningUsability::Usable);
    assert_eq!(summary.subkeys.len(), 1);
    let sub = &summary.subkeys[0];
    assert_eq!((sub.version, sub.algorithm.as_str()), (4, "ECDH"));
    assert!(sub.can_encrypt_outbound && !sub.can_sign_outbound);
    assert_eq!(sub.expires, Some(expiry));
    assert!(matches!(
        public.public_subkeys[0].key.public_params(),
        PublicParams::ECDH(EcdhPublicParams::Curve25519Legacy {
            hash: HashAlgorithm::Sha256,
            alg_sym: SymmetricKeyAlgorithm::AES128,
            ..
        })
    ));
    assert!(public.details.direct_signatures.is_empty());
    let certifications = &public.details.users[0].signatures;
    assert_eq!(certifications.len(), 1);
    let sig = &certifications[0];
    assert_eq!(sig.hash_alg(), Some(HashAlgorithm::Sha256));
    assert!(sig.key_flags().certify() && sig.key_flags().sign());
    assert_eq!(sig.features().map(Vec::<u8>::from), Some(vec![0x01]));
    assert!(sig.preferred_aead_algs().is_empty());
    assert_eq!(
        sig.preferred_symmetric_algs(),
        &[SymmetricKeyAlgorithm::AES256, SymmetricKeyAlgorithm::AES128]
    );
    assert_eq!(
        sig.preferred_hash_algs(),
        &[HashAlgorithm::Sha256, HashAlgorithm::Sha384, HashAlgorithm::Sha512]
    );
    let binding = &public.public_subkeys[0].signatures;
    assert_eq!(binding.len(), 1);
    assert_eq!(binding[0].hash_alg(), Some(HashAlgorithm::Sha256));
}

#[test]
fn signing_inspection_distinguishes_public_missing_secret_and_usable_keys() {
    let signing = |summary: &engine::KeySummary| {
        summary.subkeys.iter().find(|s| s.can_sign_outbound).unwrap().signing_usability
    };
    for key in [alice(), bob()] {
        assert_eq!(signing(&key.key), SigningUsability::Usable);
        let inspected = engine::inspect_keys(&key.secret_key, now()).unwrap();
        assert_eq!(inspected, vec![key.key.clone()]);
        assert_eq!(engine::import_secret(&key.secret_key, now()).unwrap().keys, inspected);
        assert_eq!(signing(&engine::inspect_keys(&key.public_key, now()).unwrap()[0]), SigningUsability::NoSecretKey);
        let public_import = engine::import_public(&key.secret_key, now()).unwrap();
        assert!(!public_import.keys[0].has_secret);
        assert_eq!(signing(&public_import.keys[0]), SigningUsability::NoSecretKey);
        let bundle = [key.public_key.as_slice(), key.secret_key.as_slice()].concat();
        let bundled = engine::inspect_keys(&bundle, now()).unwrap();
        assert_eq!(bundled.len(), 2);
        assert_eq!(signing(&bundled[0]), SigningUsability::NoSecretKey);
        assert_eq!(signing(&bundled[1]), SigningUsability::Usable);
        assert!(inspected[0].subkeys.iter().filter(|s| !s.can_sign_outbound)
            .all(|s| s.signing_usability == SigningUsability::NotEligible));

        let mut partial = private(&key.secret_key);
        let public_signer = partial.to_public_key().public_subkeys[0].clone();
        partial.secret_subkeys.remove(0);
        partial.public_subkeys.push(public_signer);
        let armored = partial.to_armored_bytes(ArmorOptions::default()).unwrap();
        let missing = engine::inspect_keys(&armored, now()).unwrap();
        assert!(missing[0].has_secret);
        assert_eq!(signing(&missing[0]), SigningUsability::NoSecretKey);

        let expired = now() + Duration::from_secs(u64::from(DEFAULT_EXPIRY_SECS));
        assert!(engine::inspect_keys(&key.secret_key, expired).unwrap()[0].subkeys.iter()
            .all(|s| s.signing_usability == SigningUsability::NotEligible));
        assert!(engine::inspect_keys(&key.revocation, now()).unwrap()[0].subkeys.iter()
            .all(|s| s.signing_usability == SigningUsability::NotEligible));
    }
}

#[test]
fn signing_inspection_serializes_usability_through_the_c_abi() {
    let mut unprotected = private(&alice().secret_key);
    unprotected.secret_subkeys[0].key.remove_password(&Password::from(PW)).unwrap();
    let unprotected = unprotected.to_armored_bytes(ArmorOptions::default()).unwrap();
    for (bytes, expected) in [
        (alice().public_key.as_slice(), "no_secret_key"),
        (alice().secret_key.as_slice(), "usable"),
        (unprotected.as_slice(), "needs_reprotection"),
    ] {
        unsafe {
            let reply = dm_pgp_inspect_keys(bytes.as_ptr(), bytes.len(), 1_800_000_000);
            let json = ffi_json(&reply.json);
            dm_pgp_free(reply);
            assert_eq!(json["ok"], true);
            assert_eq!(json["keys"][0]["subkeys"][0]["can_sign_outbound"], true);
            assert_eq!(json["keys"][0]["subkeys"][0]["signing_usability"], expected);
            assert_eq!(json["keys"][0]["subkeys"][1]["signing_usability"], "not_eligible");
        }
    }
}

#[test]
fn detached_signatures_verify_with_the_actual_subkey_and_detect_changes() {
    for key in [alice(), bob()] {
        let data = b"Content-Type: text/plain\r\n\r\nHello\r\n";
        let signature =
            sign_detached(data, &key.public_key, &key.secret_key, PW, &SigningOptions::default(), now()).unwrap();
        let results = engine::verify_detached(data, &signature, &key.public_key, now()).unwrap();
        assert!(matches!(results.as_slice(), [SignatureResult::Good { .. }]));
        assert!(matches!(
            engine::verify_detached(b"changed", &signature, &key.public_key, now())
                .unwrap()
                .as_slice(),
            [SignatureResult::Bad]
        ));
        let sig = DetachedSignature::from_armor_single(signature.as_slice())
            .unwrap()
            .0;
        assert_eq!(sig.signature.hash_alg(), Some(HashAlgorithm::Sha256));
        assert_eq!(sig.signature.typ(), Some(SignatureType::Binary));
        assert_eq!(sig.signature.created().unwrap().as_secs(), 1_800_000_000);
        sig.verify(&public(&key.public_key).public_subkeys[0].key, data)
            .unwrap();
        assert_eq!(
            sign_detached(
                data,
                &key.public_key,
                &key.secret_key,
                b"wrong",
                &SigningOptions::default(),
                now()
            ),
            Err(EngineError::BadPassphrase)
        );
        assert_eq!(
            sign_detached(
                data,
                &key.public_key,
                &key.secret_key,
                b"",
                &SigningOptions::default(),
                now()
            ),
            Err(EngineError::PassphraseRequired)
        );
        let explicit_primary = SigningOptions {
            signing_key_fingerprint: Some(key.key.fingerprint.clone()),
            ..Default::default()
        };
        assert_eq!(
            sign_detached(data, &key.public_key, &key.secret_key, PW, &explicit_primary, now()),
            Err(EngineError::NoSigningKey)
        );
        let expired = now() + Duration::from_secs(u64::from(DEFAULT_EXPIRY_SECS));
        assert_eq!(
            sign_detached(
                data,
                &key.public_key,
                &key.secret_key,
                PW,
                &SigningOptions::default(),
                expired
            ),
            Err(EngineError::KeyExpired)
        );
    }
}

#[test]
fn encrypt_and_sign_encrypt_roundtrip_for_every_recipient_and_the_sender() {
    let data = b"Content-Type: multipart/mixed\r\n\r\nbody and attachments\0\xff";
    let options = enc_options();
    let (plan, encrypted) = encrypt(data, &bundle(), &options, now()).unwrap();
    assert_eq!(plan.cipher, "aes256");
    assert_eq!(plan.aead, "gcm");
    assert_eq!(plan.seipd_version, 2);
    assert_eq!(plan.recipients.len(), 2);
    let (_, another) = encrypt(data, &bundle(), &options, now()).unwrap();
    assert_ne!(
        encrypted, another,
        "a fresh session key and nonce are required"
    );
    // Upstream decrypt + verify, independently of our receiver's policy.
    for key in [alice(), bob()] {
        let secret = private(&key.secret_key);
        let mut message = Message::from_armor(encrypted.as_slice())
            .unwrap()
            .0
            .decrypt(&Password::from(PW), &secret)
            .unwrap();
        assert_eq!(message.as_data_vec().unwrap(), data);
        let decoded = engine::decrypt(&encrypted, &key.secret_key, PW, &bundle(), now()).unwrap();
        assert_eq!(decoded.plaintext.as_slice(), data);
        assert!(decoded.signatures.is_empty());
    }
    let (_, signed) = sign_encrypt(
        data,
        &bundle(),
        &options,
        &alice().secret_key,
        PW,
        &SigningOptions::default(),
        now(),
    )
    .unwrap();
    for key in [alice(), bob()] {
        let decoded = engine::decrypt(&signed, &key.secret_key, PW, &bundle(), now()).unwrap();
        assert_eq!(decoded.plaintext.as_slice(), data);
        assert!(matches!(
            decoded.signatures.as_slice(),
            [SignatureResult::Good { .. }]
        ));
    }
    let mut dearmor = pgp::armor::Dearmor::new(std::io::Cursor::new(&encrypted));
    let mut raw = Vec::new();
    dearmor.read_to_end(&mut raw).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 1;
    assert!(engine::decrypt(&raw, &alice().secret_key, PW, &bundle(), now()).is_err());
}

#[test]
fn negotiation_requires_authenticated_common_gcm_and_no_legacy_fallback() {
    let mut cert = public(&bob().public_key);
    metadata(&mut cert, |config| {
        for p in &mut config.hashed_subpackets {
            if let SubpacketData::PreferredSymmetricAlgorithms(ref mut c) = p.data {
                *c = [SymmetricKeyAlgorithm::AES128].into_iter().collect();
            }
            if let SubpacketData::PreferredAeadAlgorithms(ref mut c) = p.data {
                *c = [(SymmetricKeyAlgorithm::AES128, AeadAlgorithm::Gcm)]
                    .into_iter()
                    .collect();
            }
        }
    });
    let certs = [
        alice().public_key.as_slice(),
        cert.to_armored_bytes(ArmorOptions::default())
            .unwrap()
            .as_slice(),
    ]
    .concat();
    assert_eq!(
        plan_encryption(&certs, &enc_options(), now())
            .unwrap()
            .cipher,
        "aes128"
    );
    metadata(&mut cert, |config| {
        config
            .hashed_subpackets
            .retain(|p| !matches!(p.data, SubpacketData::PreferredAeadAlgorithms(_)));
    });
    let certs = [
        alice().public_key.as_slice(),
        cert.to_armored_bytes(ArmorOptions::default())
            .unwrap()
            .as_slice(),
    ]
    .concat();
    assert_eq!(
        plan_encryption(&certs, &enc_options(), now()),
        Err(EngineError::NoCommonAlgorithm)
    );
    // A v6 key without SEIPD v2 is read as one without it: SEIPD v1 for
    // everyone, AES-256 (DEC-234: any key without the feature).
    let mut no_v2 = public(&bob().public_key);
    metadata(&mut no_v2, |config| {
        for p in &mut config.hashed_subpackets {
            if let SubpacketData::Features(ref mut f) = p.data {
                *f = pgp::packet::Features::from(&[0x01u8][..]);
            }
        }
    });
    let certs = [
        alice().public_key.as_slice(),
        no_v2.to_armored_bytes(ArmorOptions::default()).unwrap().as_slice(),
    ]
    .concat();
    let plan = plan_encryption(&certs, &enc_options(), now()).unwrap();
    assert_eq!((plan.seipd_version, plan.aead, plan.cipher), (1, "none", "aes256"));
    let mut tampered = public(&bob().public_key);
    let mut config = tampered.details.direct_signatures[0]
        .config()
        .unwrap()
        .clone();
    config
        .hashed_subpackets
        .retain(|p| !matches!(p.data, SubpacketData::PreferredAeadAlgorithms(_)));
    // Preserve the original signature bytes with altered signed metadata.
    let original = &tampered.details.direct_signatures[0];
    tampered.details.direct_signatures[0] = pgp::packet::Signature::from_config(
        config,
        original.signed_hash_value().unwrap(),
        original.signature().unwrap().clone(),
    )
    .unwrap();
    let certs = [
        alice().public_key.as_slice(),
        tampered
            .to_armored_bytes(ArmorOptions::default())
            .unwrap()
            .as_slice(),
    ]
    .concat();
    assert_eq!(
        plan_encryption(&certs, &enc_options(), now()),
        Err(EngineError::PolicyViolation)
    );
    let certs = [alice().public_key.as_slice(), bob().revocation.as_slice()].concat();
    assert_eq!(
        plan_encryption(&certs, &enc_options(), now()),
        Err(EngineError::KeyRevoked)
    );
    assert_eq!(
        plan_encryption(&bob().public_key, &enc_options(), now()),
        Err(EngineError::RecipientKeyNotAccepted)
    );
    let mut options = enc_options();
    options.recipient_fingerprints.clear();
    assert_eq!(
        plan_encryption(&bundle(), &options, now()),
        Err(EngineError::InvalidOptions)
    );
    options.recipient_fingerprints =
        vec![bob().key.fingerprint.clone(); engine::MAX_SESSION_KEYS + 1];
    assert_eq!(
        plan_encryption(&bundle(), &options, now()),
        Err(EngineError::TooLarge)
    );
    options = enc_options();
    options.sender_fingerprint = bob().key.fingerprint.clone();
    assert_eq!(
        sign_encrypt(
            b"x",
            &bundle(),
            &options,
            &alice().secret_key,
            PW,
            &SigningOptions::default(),
            now()
        ),
        Err(EngineError::PolicyViolation)
    );
    options = enc_options();
    options.encryption_keys.insert(
        bob().key.fingerprint.clone(),
        alice().key.fingerprint.clone(),
    );
    assert_eq!(
        plan_encryption(&bundle(), &options, now()),
        Err(EngineError::NoEncryptionKey)
    );
}

#[test]
fn strict_options_limits_and_abi_errors_are_fail_closed() {
    assert_eq!(
        outbound::options::<SigningOptions>(br#"{}"#)
            .unwrap()
            .schema_version,
        1
    );
    assert!(outbound::options::<SigningOptions>(br#"{"hash":"sha1"}"#).is_err());
    assert!(
        outbound::options::<SigningOptions>(br#"{"schema_version":1,"schema_version":2}"#).is_err()
    );
    let opts = KeyGenerationOptions {
        schema_version: 2,
        profile: Profile::Modern,
        user_id: "Alice".into(),
        expires_in_secs: 1,
    };
    assert_eq!(
        generate_key(&opts, PW, now()).err(),
        Some(EngineError::InvalidOptions)
    );
    let opts = KeyGenerationOptions {
        schema_version: 1,
        expires_in_secs: 0,
        ..opts
    };
    assert_eq!(
        generate_key(&opts, PW, now()).err(),
        Some(EngineError::InvalidOptions)
    );
    let opts = KeyGenerationOptions {
        expires_in_secs: 1,
        user_id: "Alice\nInjected".into(),
        ..opts
    };
    assert_eq!(
        generate_key(&opts, PW, now()).err(),
        Some(EngineError::InvalidOptions)
    );
    unsafe {
        let result = dm_pgp_capabilities();
        assert!(ffi_json(&result.json)["ok"].as_bool().unwrap());
        dm_pgp_free(result);
        let invalid = DMInput {
            ptr: ptr::null(),
            len: 1,
        };
        let empty = DMInput {
            ptr: ptr::null(),
            len: 0,
        };
        let result = dm_pgp_generate_key(invalid, empty, 1_800_000_000);
        assert_eq!(ffi_json(&result.json)["error"], "invalid_options");
        assert_eq!(result.secret_key.len, 0);
        assert_eq!(result.revocation.len, 0);
        dm_pgp_free_key_material(result);
        let options = serde_json::to_vec(&json!({"user_id":"Alice <alice@example.org>"})).unwrap();
        let result = dm_pgp_generate_key(input(&options), input(PW), 0);
        assert_eq!(ffi_json(&result.json)["error"], "internal");
        dm_pgp_free_key_material(result);
        let result = dm_pgp_sign_detached(
            input(b"hello"),
            input(&alice().public_key),
            input(&alice().secret_key),
            input(PW),
            input(br#"{"schema_version":2}"#),
            1_800_000_000,
        );
        assert_eq!(ffi_json(&result.json)["error"], "invalid_options");
        assert_eq!(result.data.len, 0);
        dm_pgp_free(result);
        let too_big = DMInput {
            ptr: b"x".as_ptr(),
            len: engine::MAX_INPUT + 1,
        };
        let valid = serde_json::to_vec(&json!({"recipient_fingerprints": [alice().key.fingerprint], "sender_fingerprint": alice().key.fingerprint})).unwrap();
        let result = dm_pgp_encrypt(too_big, empty, input(&valid), 1_800_000_000);
        assert_eq!(ffi_json(&result.json)["error"], "too_large");
        assert!(!ffi_json(&result.json)["ok"].as_bool().unwrap());
        assert_eq!(result.data.len, 0);
        dm_pgp_free(result);
    }
}
fn input(bytes: &[u8]) -> DMInput {
    DMInput {
        ptr: bytes.as_ptr(),
        len: bytes.len(),
    }
}
unsafe fn ffi_json(buffer: &DMBuffer) -> Value {
    serde_json::from_slice(std::slice::from_raw_parts(buffer.ptr, buffer.len)).unwrap()
}

#[test]
fn every_outbound_abi_success_path_owns_and_releases_its_buffers() {
    unsafe {
        let options = serde_json::to_vec(&json!({"user_id":"ABI <abi@example.org>"})).unwrap();
        let key = dm_pgp_generate_key(input(&options), input(PW), 1_800_000_000);
        let meta = ffi_json(&key.json);
        assert_eq!(meta["ok"], true);
        assert!(key.public_key.len > 0 && key.secret_key.len > 0 && key.revocation.len > 0);
        assert!(
            !String::from_utf8_lossy(std::slice::from_raw_parts(key.json.ptr, key.json.len))
                .contains("BEGIN PGP")
        );
        let public = std::slice::from_raw_parts(key.public_key.ptr, key.public_key.len);
        let secret = std::slice::from_raw_parts(key.secret_key.ptr, key.secret_key.len);
        let fingerprint = meta["key"]["fingerprint"].as_str().unwrap();
        let options = serde_json::to_vec(
            &json!({"recipient_fingerprints":[fingerprint],"sender_fingerprint":fingerprint}),
        )
        .unwrap();
        let plan = dm_pgp_plan_encryption(input(public), input(&options), 1_800_000_000);
        assert_eq!(
            ffi_json(&plan.json)["plan"]["recipients"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        dm_pgp_free(plan);
        let signature = dm_pgp_sign_detached(
            input(b"ABI test"),
            input(public),
            input(secret),
            input(PW),
            input(b"{}"),
            1_800_000_000,
        );
        assert_eq!(ffi_json(&signature.json)["ok"], true);
        let verified = dm_pgp_verify_detached(
            b"ABI test".as_ptr(),
            8,
            signature.data.ptr,
            signature.data.len,
            public.as_ptr(),
            public.len(),
            1_800_000_000,
        );
        assert_eq!(ffi_json(&verified.json)["signatures"][0]["status"], "good");
        dm_pgp_free(verified);
        dm_pgp_free(signature);
        for sign in [false, true] {
            let result = if sign {
                dm_pgp_sign_encrypt(
                    input(b"ABI test"),
                    input(public),
                    input(&options),
                    input(secret),
                    input(PW),
                    input(b"{}"),
                    1_800_000_000,
                )
            } else {
                dm_pgp_encrypt(
                    input(b"ABI test"),
                    input(public),
                    input(&options),
                    1_800_000_000,
                )
            };
            assert_eq!(ffi_json(&result.json)["ok"], true);
            let decoded = dm_pgp_decrypt(
                result.data.ptr,
                result.data.len,
                secret.as_ptr(),
                secret.len(),
                PW.as_ptr(),
                PW.len(),
                public.as_ptr(),
                public.len(),
                1_800_000_000,
            );
            assert_eq!(ffi_json(&decoded.json)["ok"], true);
            assert_eq!(
                std::slice::from_raw_parts(decoded.data.ptr, decoded.data.len),
                b"ABI test"
            );
            dm_pgp_free(decoded);
            dm_pgp_free(result);
        }
        dm_pgp_free_key_material(key);
    }
}

#[test]
fn invalid_signing_subkey_bindings_fail_before_using_secret_material() {
    for (case, expected) in [
        ("back_signature", EngineError::PolicyViolation),
        ("flags", EngineError::NoSigningKey),
        ("expiry", EngineError::KeyExpired),
        ("revocation", EngineError::KeyRevoked),
    ] {
        let mut key = private(&alice().secret_key);
        let sub = &mut key.secret_subkeys[0];
        let fingerprint = hex_fingerprint(&sub.key);
        let mut config = sub.signatures[0].config().unwrap().clone();
        match case {
            "back_signature" => {
                config
                    .hashed_subpackets
                    .retain(|p| !matches!(p.data, SubpacketData::EmbeddedSignature(_)));
                config
                    .unhashed_subpackets
                    .retain(|p| !matches!(p.data, SubpacketData::EmbeddedSignature(_)));
            }
            "flags" => {
                for packet in &mut config.hashed_subpackets {
                    if let SubpacketData::KeyFlags(flags) = &mut packet.data {
                        flags.set_sign(false);
                    }
                }
            }
            "expiry" => {
                config
                    .hashed_subpackets
                    .retain(|p| !matches!(p.data, SubpacketData::KeyExpirationTime(_)));
                config.hashed_subpackets.push(
                    pgp::packet::Subpacket::regular(SubpacketData::KeyExpirationTime(
                        pgp::types::ExpirationDuration::from_secs(std::num::NonZero::new(1).unwrap()),
                    ))
                    .unwrap(),
                );
            }
            "revocation" => {
                config.typ = SignatureType::SubkeyRevocation;
            }
            _ => unreachable!(),
        }
        config.hashed_subpackets = config
            .hashed_subpackets
            .into_iter()
            .map(|p| pgp::packet::Subpacket::regular(p.data).unwrap())
            .collect();
        sub.signatures = vec![config
            .sign_subkey_binding(
                &key.primary_key,
                key.primary_key.public_key(),
                &Password::from(PW),
                sub.key.public_key(),
            )
            .unwrap()];
        let signing = SigningOptions {
            schema_version: 1,
            signing_key_fingerprint: Some(fingerprint),
        };
        let secret = key.to_armored_bytes(ArmorOptions::default()).unwrap();
        let public = key
            .to_public_key()
            .to_armored_bytes(ArmorOptions::default())
            .unwrap();
        let inspected = engine::inspect_keys(&secret, now() + Duration::from_secs(2)).unwrap();
        assert_eq!(inspected[0].subkeys[0].signing_usability, SigningUsability::NotEligible, "{case}");
        assert_eq!(
            sign_detached(
                b"data",
                &public,
                &secret,
                PW,
                &signing,
                now() + Duration::from_secs(2)
            ),
            Err(expected),
            "{case}"
        );
    }
}
fn hex_fingerprint(key: &impl pgp::types::KeyDetails) -> String {
    key.fingerprint()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

#[test]
fn unselected_certificates_do_not_receive_a_session_key_and_self_is_deduplicated() {
    let mut options = enc_options();
    options.recipient_fingerprints = vec![
        alice().key.fingerprint.clone(),
        alice().key.fingerprint.clone(),
    ];
    let (plan, encrypted) = encrypt(b"only Alice", &bundle(), &options, now()).unwrap();
    assert_eq!(plan.recipients.len(), 1);
    assert_eq!(plan.recipients[0].fingerprint, alice().key.fingerprint);
    assert_eq!(
        engine::decrypt(&encrypted, &bob().secret_key, PW, &bundle(), now()),
        Err(EngineError::NoSecretKey)
    );
    assert_eq!(
        sign_detached(
            b"data",
            &alice().public_key,
            &alice().secret_key,
            PW,
            &SigningOptions::default(),
            now() - Duration::from_secs(1)
        ),
        Err(EngineError::PolicyViolation)
    );
}

#[test]
fn nested_duplicate_subkey_pins_keep_the_last_value_but_duplicate_fields_fail() {
    let json = br#"{"recipient_fingerprints":[],"sender_fingerprint":"A","encryption_keys":{"A":"first","A":"last"}}"#;
    let parsed: EncryptionOptions = options(json).unwrap();
    assert_eq!(parsed.encryption_keys["A"], "last");
    assert!(matches!(
        options::<SigningOptions>(br#"{"schema_version":1,"schema_version":1}"#),
        Err(EngineError::InvalidOptions)
    ));
    let json = format!(
        r#"{{"recipient_fingerprints":[],"sender_fingerprint":"{0}","encryption_keys":{{"{0}":"{1}","{0}":"invalid"}}}}"#,
        alice().key.fingerprint,
        hex_fingerprint(&public(&alice().public_key).public_subkeys[1].key)
    );
    assert_eq!(
        plan_encryption(
            &alice().public_key,
            &options(json.as_bytes()).unwrap(),
            now()
        ),
        Err(EngineError::InvalidOptions)
    );
}

#[test]
fn recipient_selection_rejects_duplicate_certificates_and_honors_valid_pins() {
    let options = enc_options();
    let duplicated = [bundle(), bob().public_key.clone()].concat();
    assert_eq!(
        plan_encryption(&duplicated, &options, now()),
        Err(EngineError::InvalidOptions)
    );
    assert_eq!(
        encrypt(b"data", &duplicated, &options, now()),
        Err(EngineError::InvalidOptions)
    );
    let mut options = options;
    let pin = hex_fingerprint(&public(&bob().public_key).public_subkeys[1].key);
    options
        .encryption_keys
        .insert(bob().key.fingerprint.clone(), pin.clone());
    let planned = plan_encryption(&bundle(), &options, now()).unwrap();
    assert_eq!(
        planned
            .recipients
            .iter()
            .find(|r| r.fingerprint == bob().key.fingerprint)
            .unwrap()
            .encryption_key_fingerprint,
        pin
    );
    let (executed, encrypted) = encrypt(b"pinned", &bundle(), &options, now()).unwrap();
    assert_eq!(planned, executed);
    assert_eq!(
        engine::decrypt(&encrypted, &bob().secret_key, PW, &bundle(), now())
            .unwrap()
            .plaintext
            .as_slice(),
        b"pinned"
    );
}

#[test]
fn equal_time_subkeys_select_the_same_actual_recipient_in_any_order() {
    let mut cert = public(&bob().public_key);
    let additional = public(&alice().public_key).public_subkeys[1].key.clone();
    let key = private(&bob().secret_key);
    let binding = cert.public_subkeys[1].signatures[0]
        .config()
        .unwrap()
        .clone()
        .sign_subkey_binding(
            &key.primary_key,
            key.primary_key.public_key(),
            &Password::from(PW),
            &additional,
        )
        .unwrap();
    assert_eq!(
        additional.created_at(),
        cert.public_subkeys[1].key.created_at()
    );
    cert.public_subkeys
        .push(pgp::composed::SignedPublicSubKey::new(
            additional,
            vec![binding],
        ));
    let mut fingerprints: Vec<_> = cert
        .public_subkeys
        .iter()
        .skip(1)
        .map(|s| hex_fingerprint(&s.key))
        .collect();
    fingerprints.sort();
    for reverse in [false, true] {
        if reverse {
            cert.public_subkeys.reverse();
        }
        let bytes = [
            alice().public_key.clone(),
            cert.to_armored_bytes(ArmorOptions::default()).unwrap(),
        ]
        .concat();
        for pin in [None, Some(fingerprints[0].clone())] {
            let expected = pin.as_ref().unwrap_or(&fingerprints[1]);
            let mut options = enc_options();
            if let Some(pin) = &pin {
                options
                    .encryption_keys
                    .insert(bob().key.fingerprint.clone(), pin.clone());
            }
            let planned = plan_encryption(&bytes, &options, now()).unwrap();
            let (executed, encrypted) = encrypt(b"stable", &bytes, &options, now()).unwrap();
            assert_eq!(planned, executed);
            assert_eq!(
                &planned
                    .recipients
                    .iter()
                    .find(|r| r.fingerprint == bob().key.fingerprint)
                    .unwrap()
                    .encryption_key_fingerprint,
                expected
            );
            let message = Message::from_armor(encrypted.as_slice()).unwrap().0;
            let Message::Encrypted { esk, .. } = message else {
                panic!("not encrypted")
            };
            let mut actual: Vec<_> = esk
                .iter()
                .map(|e| match e {
                    pgp::composed::Esk::PublicKeyEncryptedSessionKey(k) => {
                        k.fingerprint().unwrap().unwrap().to_string().to_uppercase()
                    }
                    _ => panic!("unexpected password recipient"),
                })
                .collect();
            let mut selected: Vec<_> = planned
                .recipients
                .iter()
                .map(|r| r.encryption_key_fingerprint.clone())
                .collect();
            actual.sort();
            selected.sort();
            assert_eq!(actual, selected);
        }
    }
}

// Review findings of 29 November 2026.

#[test]
fn the_advertised_payload_limit_is_the_one_encryption_honours() {
    assert_eq!(
        capabilities()["max_payload"],
        json!(outbound::MAX_ENCRYPT_PAYLOAD)
    );
    let options = enc_options();
    let largest = vec![b'a'; outbound::MAX_ENCRYPT_PAYLOAD];
    let (_, message) = encrypt(&largest, &bundle(), &options, now()).unwrap();
    assert!(message.len() <= engine::MAX_INPUT);
    let over = vec![b'a'; outbound::MAX_ENCRYPT_PAYLOAD + 1];
    assert_eq!(
        encrypt(&over, &bundle(), &options, now()).map(|_| ()),
        Err(EngineError::TooLarge)
    );
    // Refused before the passphrase is tried.
    assert_eq!(
        sign_encrypt(
            &over,
            &bundle(),
            &options,
            &alice().secret_key,
            b"wrong",
            &SigningOptions::default(),
            now()
        )
        .map(|_| ()),
        Err(EngineError::TooLarge)
    );
}

#[test]
fn algorithm_names_are_stable() {
    let names = |key: &GeneratedKeyMaterial| {
        let summary = &engine::inspect_keys(&key.public_key, now()).unwrap()[0];
        let mut names = vec![summary.algorithm.clone()];
        names.extend(summary.subkeys.iter().map(|s| s.algorithm.clone()));
        names
    };
    assert_eq!(names(alice()), ["Ed25519", "Ed25519", "X25519"]);
    assert_eq!(names(bob()), ["ECDSA", "ECDSA", "ECDH"]);
}

#[test]
fn unselected_certificates_do_not_count_towards_the_recipient_limit() {
    let many: Vec<u8> = std::iter::once(alice().public_key.as_slice())
        .chain(std::iter::repeat_n(bob().public_key.as_slice(), 40))
        .flatten()
        .copied()
        .collect();
    let mut options = enc_options();
    options.recipient_fingerprints = vec![alice().key.fingerprint.clone()];
    assert!(encrypt(b"hi", &many, &options, now()).is_ok());
    // A selected certificate given twice is still ambiguous.
    options.recipient_fingerprints = vec![bob().key.fingerprint.clone()];
    assert_eq!(
        encrypt(b"hi", &many, &options, now()).map(|_| ()),
        Err(EngineError::InvalidOptions)
    );
}

#[test]
fn signing_follows_the_senders_current_certificate() {
    let sign = |certs: &[u8]| {
        sign_detached(
            b"data",
            certs,
            &alice().secret_key,
            PW,
            &SigningOptions::default(),
            now(),
        )
        .map(|_| ())
    };
    assert_eq!(sign(&alice().public_key), Ok(()));
    // The revocation certificate, imported after the key was made.
    assert_eq!(sign(&alice().revocation), Err(EngineError::KeyRevoked));
    let revoked = [alice().revocation.as_slice(), bob().public_key.as_slice()].concat();
    assert_eq!(sign(&revoked), Err(EngineError::KeyRevoked));
    // A revocation kept only in the secret key's own copy applies too.
    let mut key = private(&alice().secret_key);
    key.details
        .revocation_signatures
        .extend(public(&alice().revocation).details.revocation_signatures);
    let revoked_secret = key.to_armored_bytes(ArmorOptions::default()).unwrap();
    assert_eq!(
        sign_detached(
            b"data",
            &alice().public_key,
            &revoked_secret,
            PW,
            &SigningOptions::default(),
            now()
        )
        .map(|_| ()),
        Err(EngineError::KeyRevoked)
    );
    // A certificate listing a subkey twice is refused outbound.
    let mut doubled = public(&alice().public_key);
    let listing = doubled.public_subkeys[0].clone();
    doubled.public_subkeys.push(listing);
    let doubled = doubled.to_armored_bytes(ArmorOptions::default()).unwrap();
    assert_eq!(sign(&doubled), Err(EngineError::PolicyViolation));
    // The sender's own certificate is required, once.
    assert_eq!(sign(&bob().public_key), Err(EngineError::InvalidOptions));
    assert_eq!(sign(b""), Err(EngineError::InvalidOptions));
    let twice = [alice().public_key.as_slice(), alice().public_key.as_slice()].concat();
    assert_eq!(sign(&twice), Err(EngineError::InvalidOptions));
    assert_eq!(
        sign_encrypt(
            b"data",
            &[alice().revocation.as_slice(), bob().public_key.as_slice()].concat(),
            &enc_options(),
            &alice().secret_key,
            PW,
            &SigningOptions::default(),
            now()
        )
        .map(|_| ()),
        Err(EngineError::KeyRevoked)
    );
}

/// A binding made on a clock running ahead does not block signing while
/// the current one is in force.
#[test]
fn a_future_binding_beside_the_current_one_does_not_block_signing() {
    let key = private(&alice().secret_key);
    let mut cert = public(&alice().public_key);
    let sub = &mut cert.public_subkeys[0];
    let mut config = sub.signatures[0].config().unwrap().clone();
    let ahead = pgp::types::Timestamp::from_secs(1_800_003_600);
    config.hashed_subpackets = config
        .hashed_subpackets
        .into_iter()
        .map(|mut p| {
            if let SubpacketData::SignatureCreationTime(t) = &mut p.data {
                *t = ahead;
            }
            pgp::packet::Subpacket::regular(p.data).unwrap()
        })
        .collect();
    let binding = config
        .sign_subkey_binding(
            &key.primary_key,
            key.primary_key.public_key(),
            &Password::from(PW),
            &sub.key,
        )
        .unwrap();
    sub.signatures.push(binding);
    let certs = cert.to_armored_bytes(ArmorOptions::default()).unwrap();
    assert!(sign_detached(
        b"data",
        &certs,
        &alice().secret_key,
        PW,
        &SigningOptions::default(),
        now()
    )
    .is_ok());
}

// Certificate refresh uses real owner signatures, including revocation-only updates.
fn armor(cert: &SignedPublicKey) -> Vec<u8> {
    cert.to_armored_bytes(ArmorOptions::default()).unwrap()
}
fn refresh(stored: &SignedPublicKey, update: &SignedPublicKey, at: SystemTime) -> engine::Import {
    engine::certificates::merge_certificates(&armor(stored), &armor(update), at).unwrap()
}
fn changed_config(
    sig: &pgp::packet::Signature,
    created: u32,
    expiry: Option<u32>,
) -> pgp::packet::SignatureConfig {
    let mut config = sig.config().unwrap().clone();
    config.hashed_subpackets.retain(|p| {
        !matches!(
            p.data,
            SubpacketData::SignatureCreationTime(_) | SubpacketData::KeyExpirationTime(_)
        )
    });
    config.hashed_subpackets.push(
        pgp::packet::Subpacket::regular(SubpacketData::SignatureCreationTime(
            pgp::types::Timestamp::from_secs(created),
        ))
        .unwrap(),
    );
    if let Some(expiry) = expiry {
        config.hashed_subpackets.push(
            pgp::packet::Subpacket::regular(SubpacketData::KeyExpirationTime(
                pgp::types::ExpirationDuration::from_secs(std::num::NonZero::new(expiry).unwrap()),
            ))
            .unwrap(),
        );
    }
    config.hashed_subpackets = config
        .hashed_subpackets
        .into_iter()
        .map(|p| pgp::packet::Subpacket::regular(p.data).unwrap())
        .collect();
    config
}
fn renewed(cert: &SignedPublicKey, created: u32, expiry: Option<u32>) -> SignedPublicKey {
    let mut cert = cert.clone();
    let key = private(&bob().secret_key);
    let config = changed_config(&cert.details.direct_signatures[0], created, expiry);
    cert.details.direct_signatures = vec![config
        .sign_key(&key.primary_key, &Password::from(PW), &cert.primary_key)
        .unwrap()];
    for sub in &mut cert.public_subkeys {
        let config = changed_config(&sub.signatures[0], created, expiry);
        sub.signatures = vec![config
            .sign_subkey_binding(
                &key.primary_key,
                &cert.primary_key,
                &Password::from(PW),
                &sub.key,
            )
            .unwrap()];
    }
    cert
}
#[test]
fn certificate_merge_renews_primary_and_subkeys_without_stale_replay_downgrade() {
    let old = public(&bob().public_key);
    let update = renewed(&old, 1_800_000_001, Some(2 * DEFAULT_EXPIRY_SECS));
    let at = now() + Duration::from_secs(u64::from(DEFAULT_EXPIRY_SECS) + 1);
    assert_eq!(
        engine::inspect_keys(&armor(&old), at).unwrap()[0].validity,
        Validity::Expired
    );
    let merged = refresh(&old, &update, at);
    assert_eq!(merged.keys[0].validity, Validity::Valid);
    assert_eq!(
        merged.keys[0].expires,
        Some(1_800_000_000 + u64::from(2 * DEFAULT_EXPIRY_SECS))
    );
    assert!(merged.keys[0]
        .subkeys
        .iter()
        .all(|s| s.can_sign_outbound || s.can_encrypt_outbound));
    assert_eq!(
        refresh(&public(&merged.armored), &old, at).armored,
        merged.armored
    );
    assert_eq!(refresh(&update, &old, at).armored, merged.armored);
    assert_eq!(
        refresh(&public(&merged.armored), &update, at).armored,
        merged.armored
    );
    let signature = sign_detached(
        b"renewed",
        &merged.armored,
        &bob().secret_key,
        PW,
        &SigningOptions::default(),
        at,
    )
    .unwrap();
    assert!(matches!(
        &engine::verify_detached(b"renewed", &signature, &merged.armored, at).unwrap()[..],
        [SignatureResult::Good { .. }]
    ));
    let opts = EncryptionOptions {
        schema_version: 1,
        recipient_fingerprints: vec![bob().key.fingerprint.clone()],
        sender_fingerprint: bob().key.fingerprint.clone(),
        encryption_keys: Default::default(),
    };
    let (_, encrypted) = encrypt(b"renewed", &merged.armored, &opts, at).unwrap();
    assert_eq!(
        &*engine::decrypt(&encrypted, &bob().secret_key, PW, &merged.armored, at)
            .unwrap()
            .plaintext,
        b"renewed"
    );
    assert!(!merged.keys[0].has_secret);
}
#[test]
fn certificate_merge_keeps_future_renewal_inactive_and_can_remove_expiry() {
    let old = public(&bob().public_key);
    let update = renewed(&old, 1_800_003_600, None);
    let before = refresh(&old, &update, now());
    assert_eq!(before.keys[0].expires, bob().key.expires);
    assert!(before.keys[0]
        .subkeys
        .iter()
        .all(|s| s.expires == bob().key.expires));
    let after = refresh(&old, &update, now() + Duration::from_secs(3600));
    assert_eq!(after.keys[0].expires, None);
    assert!(after.keys[0].subkeys.iter().all(|s| s.expires.is_none()));
    let conflict = renewed(&old, 1_800_003_600, Some(60));
    let at = now() + Duration::from_secs(3600);
    let left = refresh(&public(&after.armored), &conflict, at);
    let right = refresh(&conflict, &public(&after.armored), at);
    assert_eq!(left.armored, right.armored);
    assert_eq!(left.keys[0].validity, Validity::Expired);
}
#[test]
fn certificate_merge_preserves_primary_user_and_subkey_revocations() {
    let old = public(&bob().public_key);
    let key = private(&bob().secret_key);
    let mut revoked = old.clone();
    let user = &mut revoked.details.users[0];
    let mut config = changed_config(&user.signatures[0], 1_800_000_001, None);
    config.typ = SignatureType::CertRevocation;
    user.signatures = vec![config
        .sign_certification(
            &key.primary_key,
            &revoked.primary_key,
            &Password::from(PW),
            pgp::types::Tag::UserId,
            &user.id,
        )
        .unwrap()];
    for sub in &mut revoked.public_subkeys {
        let mut config = changed_config(&sub.signatures[0], 1_800_000_001, None);
        config.typ = SignatureType::SubkeyRevocation;
        sub.signatures = vec![config
            .sign_subkey_binding(
                &key.primary_key,
                &revoked.primary_key,
                &Password::from(PW),
                &sub.key,
            )
            .unwrap()];
    }
    let at = now() + Duration::from_secs(1);
    let merged = refresh(&old, &revoked, at);
    assert!(merged.keys[0].user_ids.is_empty());
    assert!(merged.keys[0]
        .subkeys
        .iter()
        .all(|s| !s.can_sign_outbound && !s.can_encrypt_outbound));
    let replay = refresh(&public(&merged.armored), &old, at);
    assert_eq!(replay.armored, merged.armored);
    // A primary-only revocation update must work without a user ID/binding.
    let mut primary_only = public(&bob().revocation);
    primary_only.details.users.clear();
    primary_only.details.direct_signatures.clear();
    primary_only.public_subkeys.clear();
    let merged = refresh(&public(&merged.armored), &primary_only, at);
    assert_eq!(merged.keys[0].validity, Validity::Revoked);
    assert_eq!(
        refresh(&old, &public(&merged.armored), at).armored,
        merged.armored
    );
}
#[test]
fn certificate_merge_adds_subkeys_and_deduplicates_split_listings() {
    let full = public(&bob().public_key);
    let mut old = full.clone();
    old.public_subkeys.truncate(1);
    let merged = refresh(&old, &full, now());
    assert_eq!(merged.keys[0].subkeys.len(), 2);
    let mut split = full.clone();
    split.public_subkeys.push(split.public_subkeys[0].clone());
    split.details.users.push(split.details.users[0].clone());
    assert_eq!(refresh(&split, &old, now()).armored, merged.armored);
    assert_eq!(public(&merged.armored).public_subkeys.len(), 2);
}
#[test]
fn certificate_merge_drops_forgeries_in_either_copy() {
    use engine::certificates::merge_certificates as merge;
    assert!(matches!(
        merge(&bob().public_key, &alice().public_key, now()),
        Err(EngineError::InvalidOptions)
    ));
    for secret in [&bob().secret_key, &alice().secret_key] {
        assert!(matches!(
            merge(&bob().public_key, secret, now()),
            Err(EngineError::InvalidOptions)
        ));
    }
    let old = public(&bob().public_key);
    let mut forged = old.clone();
    forged.details.users[0].id = public(&alice().public_key).details.users[0].id.clone();
    dropped_in_either_copy(&old, &forged);
    let mut forged = old.clone();
    forged.details.revocation_signatures =
        public(&alice().revocation).details.revocation_signatures;
    dropped_in_either_copy(&old, &forged);
    let mut forged = old.clone();
    let key = private(&bob().secret_key);
    let sub = forged
        .public_subkeys
        .iter_mut()
        .find(|s| s.signatures[0].key_flags().sign())
        .unwrap();
    let mut config = changed_config(&sub.signatures[0], 1_800_000_001, None);
    config
        .hashed_subpackets
        .retain(|p| !matches!(p.data, SubpacketData::EmbeddedSignature(_)));
    config
        .unhashed_subpackets
        .retain(|p| !matches!(p.data, SubpacketData::EmbeddedSignature(_)));
    sub.signatures = vec![config
        .sign_subkey_binding(
            &key.primary_key,
            &forged.primary_key,
            &Password::from(PW),
            &sub.key,
        )
        .unwrap()];
    dropped_in_either_copy(&old, &forged);
}
/// A forgery is dropped wherever it is: `import_public` stores certificates
/// as downloaded, so the stored copy may carry one too.
fn dropped_in_either_copy(old: &SignedPublicKey, forged: &SignedPublicKey) {
    let clean = refresh(old, old, now()).armored;
    assert_eq!(refresh(old, forged, now()).armored, clean);
    assert_eq!(refresh(forged, old, now()).armored, clean);
    let revoked = refresh(forged, &public(&bob().revocation), now());
    assert_eq!(revoked.keys[0].validity, Validity::Revoked);
}
#[test]
fn certificate_merge_limits_and_c_abi_are_atomic() {
    use engine::certificates::*;
    let old = public(&bob().public_key);
    let mut many = old.clone();
    let key = unprotected(bob());
    // Identical copies count once; distinct owner signatures count each.
    many.details.direct_signatures =
        vec![many.details.direct_signatures[0].clone(); MAX_MERGE_SIGNATURES];
    assert!(merge_certificates(&armor(&old), &armor(&many), now()).is_ok());
    many.details.direct_signatures = (0..MAX_MERGE_SIGNATURES as u32)
        .map(|i| {
            changed_config(&old.details.direct_signatures[0], 1_800_000_000 - i, None)
                .sign_key(&key.primary_key, &Password::empty(), &old.primary_key)
                .unwrap()
        })
        .collect();
    assert!(matches!(
        merge_certificates(&armor(&old), &armor(&many), now()),
        Err(EngineError::TooLarge)
    ));
    many = old.clone();
    many.details.users = vec![many.details.users[0].clone(); MAX_MERGE_COMPONENTS];
    assert!(matches!(
        merge_certificates(&armor(&old), &armor(&many), now()),
        Err(EngineError::TooLarge)
    ));
    assert!(matches!(
        merge_certificates(&vec![0; MAX_KEY_INPUT + 1], &armor(&old), now()),
        Err(EngineError::TooLarge)
    ));
    assert!(merge_certificates(&[], &armor(&old), now()).is_err());
    let two = [bob().public_key.as_slice(), bob().public_key.as_slice()].concat();
    assert!(matches!(
        merge_certificates(&two, &armor(&old), now()),
        Err(EngineError::InvalidOptions)
    ));
    unsafe {
        let input = |b: &[u8]| DMInput {
            ptr: b.as_ptr(),
            len: b.len(),
        };
        let result = dm_pgp_merge_certificates(
            input(&bob().public_key),
            input(&bob().public_key),
            1_800_000_000,
        );
        let json: Value =
            serde_json::from_slice(std::slice::from_raw_parts(result.json.ptr, result.json.len))
                .unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["keys"][0]["has_secret"], false);
        assert_eq!(
            engine::inspect_keys(
                std::slice::from_raw_parts(result.data.ptr, result.data.len),
                now()
            )
            .unwrap()[0]
                .fingerprint,
            bob().key.fingerprint
        );
        dm_pgp_free(result);
        for bad in [
            input(&alice().public_key),
            DMInput {
                ptr: ptr::null(),
                len: 1,
            },
            DMInput {
                ptr: ptr::null(),
                len: MAX_KEY_INPUT + 1,
            },
        ] {
            let result = dm_pgp_merge_certificates(input(&bob().public_key), bad, 1_800_000_000);
            let json: Value = serde_json::from_slice(std::slice::from_raw_parts(
                result.json.ptr,
                result.json.len,
            ))
            .unwrap();
            assert_eq!(json["ok"], false);
            assert_eq!(result.data.len, 0);
            dm_pgp_free(result);
        }
    }
    assert!(capabilities()["operations"]
        .as_array()
        .unwrap()
        .contains(&json!("merge_certificates")));
}

#[test]
fn certificate_merge_keeps_new_user_ids_and_issuerless_owner_revocations() {
    let mut old = public(&bob().public_key);
    let mut update = old.clone();
    let key = unprotected(bob());
    let mut new_user = public(&alice().public_key).details.users.remove(0);
    let config = changed_config(&old.details.users[0].signatures[0], 1_800_000_001, None);
    new_user.signatures = vec![config
        .sign_certification(
            &key.primary_key,
            &old.primary_key,
            &Password::empty(),
            pgp::types::Tag::UserId,
            &new_user.id,
        )
        .unwrap()];
    update.details.users = vec![new_user.clone()];
    update.public_subkeys.clear();
    let merged = refresh(&old, &update, now() + Duration::from_secs(1));
    assert_eq!(merged.keys[0].user_ids.len(), 2);
    assert_eq!(merged.keys[0].subkeys.len(), 2);
    old = public(&merged.armored);
    let mut config = changed_config(&new_user.signatures[0], 1_800_000_002, None);
    config.typ = SignatureType::CertRevocation;
    config.hashed_subpackets.retain(|p| {
        !matches!(
            p.data,
            SubpacketData::IssuerFingerprint(_) | SubpacketData::IssuerKeyId(_)
        )
    });
    config.unhashed_subpackets.clear();
    new_user.signatures = vec![config
        .sign_certification(
            &key.primary_key,
            &old.primary_key,
            &Password::empty(),
            pgp::types::Tag::UserId,
            &new_user.id,
        )
        .unwrap()];
    update.details.users = vec![new_user];
    let revoked = refresh(&old, &update, now() + Duration::from_secs(2));
    assert_eq!(
        revoked.keys[0].user_ids,
        vec!["Bob <bob@example.org>".to_string()]
    );
    assert_eq!(
        refresh(
            &public(&revoked.armored),
            &old,
            now() + Duration::from_secs(2)
        )
        .keys,
        revoked.keys
    );
}

#[test]
fn certificate_merge_preserves_attributes_and_bounds_union_output() {
    use engine::certificates::merge_certificates as merge;
    let key = unprotected(bob());
    let mut old = public(&bob().public_key);
    let mut update = old.clone();
    let attribute = |byte, size| {
        let attr = pgp::packet::UserAttribute::new_image(vec![byte; size].into()).unwrap();
        let config = changed_config(&old.details.users[0].signatures[0], 1_800_000_000, None);
        let sig = config
            .sign_certification(
                &key.primary_key,
                &old.primary_key,
                &Password::empty(),
                pgp::types::Tag::UserAttribute,
                &attr,
            )
            .unwrap();
        pgp::types::SignedUserAttribute {
            attr,
            signatures: vec![sig],
        }
    };
    let a = attribute(1, 600_000);
    let b = attribute(2, 600_000);
    old.details.user_attributes = vec![a.clone()];
    update.details.user_attributes = vec![a];
    let merged = refresh(&old, &update, now());
    assert_eq!(public(&merged.armored).details.user_attributes.len(), 1);
    assert_eq!(
        refresh(&public(&merged.armored), &update, now()).armored,
        merged.armored
    );
    update.details.user_attributes = vec![b];
    assert!(armor(&old).len() < MAX_KEY_INPUT && armor(&update).len() < MAX_KEY_INPUT);
    assert!(matches!(
        merge(&armor(&old), &armor(&update), now()),
        Err(EngineError::TooLarge)
    ));
    // Two individually allowed signature histories may exceed the union budget.
    old = public(&bob().public_key);
    update = old.clone();
    for index in 0..130 {
        let config = changed_config(
            &old.details.direct_signatures[0],
            1_800_000_001 + index,
            None,
        );
        let sig = config
            .sign_key(&key.primary_key, &Password::empty(), &old.primary_key)
            .unwrap();
        if index % 2 == 0 {
            old.details.direct_signatures.push(sig);
        } else {
            update.details.direct_signatures.push(sig);
        }
    }
    // 130 new signatures fit; extending both histories beyond 256 does not.
    assert!(merge(&armor(&old), &armor(&update), now()).is_ok());
    for index in 130..260 {
        let config = changed_config(
            &old.details.direct_signatures[0],
            1_800_000_001 + index,
            None,
        );
        let sig = config
            .sign_key(&key.primary_key, &Password::empty(), &old.primary_key)
            .unwrap();
        if index % 2 == 0 {
            old.details.direct_signatures.push(sig);
        } else {
            update.details.direct_signatures.push(sig);
        }
    }
    assert!(matches!(
        merge(&armor(&old), &armor(&update), now()),
        Err(EngineError::TooLarge)
    ));
}

// Third-party certifications are dropped before the union and the bound.
fn foreign_certifications(cert: &SignedPublicKey, count: usize) -> Vec<pgp::packet::Signature> {
    let alice = unprotected(alice());
    (0..count)
        .flat_map(|_| {
            cert.details.users[0]
                .id
                .clone()
                .sign_third_party(
                    rand::thread_rng(),
                    &alice.primary_key,
                    &Password::empty(),
                    &cert.primary_key,
                    SignatureType::CertGeneric,
                )
                .unwrap()
                .signatures
        })
        .collect()
}
fn owner_signatures(cert: &SignedPublicKey) -> usize {
    cert.details.revocation_signatures.len()
        + cert.details.direct_signatures.len()
        + cert.details.users.iter().map(|u| u.signatures.len()).sum::<usize>()
        + cert.public_subkeys.iter().map(|s| s.signatures.len()).sum::<usize>()
}
#[test]
fn certificate_merge_saturated_with_foreign_certifications_accepts_genuine_revocation() {
    use engine::certificates::MAX_MERGE_SIGNATURES;
    let mut stored = public(&bob().public_key);
    assert_eq!(owner_signatures(&stored), 4);
    let foreign = foreign_certifications(&stored, MAX_MERGE_SIGNATURES - 4);
    stored.details.users[0].signatures.extend(foreign.clone());
    assert_eq!(owner_signatures(&stored), MAX_MERGE_SIGNATURES);
    // A keyserver-style update carries the same foreign signatures too.
    let mut update = public(&bob().revocation);
    assert_eq!(update.details.revocation_signatures.len(), 1);
    update.details.users = stored.details.users.clone();
    for update in [public(&bob().revocation), update] {
        let merged = refresh(&stored, &update, now());
        assert_eq!(merged.keys[0].validity, Validity::Revoked);
        let cert = public(&merged.armored);
        assert_eq!(cert.details.revocation_signatures.len(), 1);
        assert_eq!(owner_signatures(&cert), 5);
        assert!(cert.details.users[0]
            .signatures
            .iter()
            .all(|s| !foreign.contains(s)));
    }
}
#[test]
fn certificate_merge_drops_foreign_signatures_and_foreign_only_components() {
    let clean = public(&bob().public_key);
    let mut stored = clean.clone();
    let foreign = foreign_certifications(&stored, 2);
    stored.details.users[0].signatures.extend(foreign);
    // A user ID certified only by a third party is not the owner's.
    let mut stranger = public(&alice().public_key).details.users.remove(0);
    stranger.signatures = stranger
        .id
        .sign_third_party(
            rand::thread_rng(),
            &unprotected(alice()).primary_key,
            &Password::empty(),
            &stored.primary_key,
            SignatureType::CertGeneric,
        )
        .unwrap()
        .signatures;
    stored.details.users.push(stranger.clone());
    let mut update = clean.clone();
    update.details.users.push(stranger);
    let expected = refresh(&clean, &clean, now()).armored;
    for (a, b) in [(&stored, &clean), (&clean, &stored), (&stored, &update)] {
        let merged = refresh(a, b, now());
        assert_eq!(merged.keys[0].user_ids, vec!["Bob <bob@example.org>".to_string()]);
        assert_eq!(merged.armored, expected);
    }
}
/// `count` distinct issuerless signatures by someone else, hashed with
/// SHA3-512: certifications of `cert`'s first user ID, or revocations.
fn issuerless_garbage(
    cert: &SignedPublicKey,
    count: usize,
    typ: SignatureType,
) -> Vec<pgp::packet::Signature> {
    garbage(cert, count, typ, false)
}
/// The same, naming their real issuer (another key) when `issuer` is set.
fn garbage(
    cert: &SignedPublicKey,
    count: usize,
    typ: SignatureType,
    issuer: bool,
) -> Vec<pgp::packet::Signature> {
    let signer = unprotected(alice());
    let alice_cert = public(&alice().public_key);
    let mut config = alice_cert.details.users[0].signatures[0].config().unwrap().clone();
    config.typ = typ;
    config.hash_alg = HashAlgorithm::Sha3_512;
    for list in [&mut config.hashed_subpackets, &mut config.unhashed_subpackets] {
        list.retain(|p| {
            issuer
                || !matches!(
                    p.data,
                    SubpacketData::IssuerFingerprint(_) | SubpacketData::IssuerKeyId(_)
                )
        });
    }
    (0..count as u64)
        .map(|i| {
            let mut config = config.clone();
            let mut salt = vec![0; 32];
            salt[..8].copy_from_slice(&i.to_le_bytes());
            config.version_specific = pgp::packet::SignatureVersionSpecific::V6 { salt };
            let sig = if typ == SignatureType::KeyRevocation {
                config.sign_key(&signer.primary_key, &Password::empty(), &cert.primary_key)
            } else {
                config.sign_certification(
                    &signer.primary_key,
                    &cert.primary_key,
                    &Password::empty(),
                    pgp::types::Tag::UserId,
                    &cert.details.users[0].id,
                )
            }
            .unwrap();
            assert_eq!(sig.issuer_fingerprint().is_empty(), !issuer);
            sig
        })
        .collect()
}
#[test]
fn certificate_merge_work_is_bounded_before_verification() {
    use pgp::ser::Serialize;
    let stored = public(&bob().public_key);
    let mut update = public(&bob().revocation);
    // A large user ID with thousands of issuerless signatures: each one would
    // hash the whole user ID if it were verified.
    let mut big = stored.details.users[0].clone();
    big.id = pgp::packet::UserId::from_str(Default::default(), "x".repeat(512 * 1024)).unwrap();
    big.signatures = issuerless_garbage(&stored, 2500, SignatureType::CertGeneric);
    // A genuine issuerless owner certification of it, listed last: past the
    // budget, so it is never verified and the user ID is dropped.
    let key = unprotected(bob());
    let mut config = changed_config(&stored.details.users[0].signatures[0], 1_800_000_001, None);
    for list in [&mut config.hashed_subpackets, &mut config.unhashed_subpackets] {
        list.retain(|p| {
            !matches!(
                p.data,
                SubpacketData::IssuerFingerprint(_) | SubpacketData::IssuerKeyId(_)
            )
        });
    }
    let genuine = config
        .sign_certification(
            &key.primary_key,
            &stored.primary_key,
            &Password::empty(),
            pgp::types::Tag::UserId,
            &big.id,
        )
        .unwrap();
    let mut alone = big.clone();
    alone.signatures = vec![genuine.clone()];
    big.signatures.push(genuine);
    let mut accepted = public(&bob().revocation);
    accepted.details.users.push(alone);
    assert_eq!(
        public(&engine::certificates::merge_certificates(&armor(&stored), &accepted.to_bytes().unwrap(), now())
            .unwrap()
            .armored)
        .details
        .users
        .len(),
        2
    );
    update.details.users.push(big);
    let bytes = update.to_bytes().unwrap();
    assert!(bytes.len() <= MAX_KEY_INPUT);
    let started = std::time::Instant::now();
    let merged =
        engine::certificates::merge_certificates(&armor(&stored), &bytes, now()).unwrap();
    // Unbounded, this hashes about 1.2 GiB with SHA3-512 (seconds); bounded,
    // well under 100 ms. The margin is for slow CI machines.
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    assert_eq!(merged.keys[0].validity, Validity::Revoked);
    assert_eq!(public(&merged.armored).details.users.len(), 1);
}
#[test]
fn certificate_merge_added_packets_cannot_block_a_genuine_revocation() {
    let stored = public(&bob().public_key);
    let genuine = public(&bob().revocation).details.revocation_signatures;
    // A user ID signature naming the owner that does not verify.
    let mut forged_user = stored.details.users[0].clone();
    forged_user.id = public(&alice().public_key).details.users[0].id.clone();
    // A revocation that does not verify, listed before the genuine one.
    let fake = public(&alice().revocation).details.revocation_signatures;
    // A subkey binding without its back-signature, and more issuerless noise
    // than the verification budget.
    let mut forged_sub = stored.clone();
    let key = unprotected(bob());
    let sub = forged_sub
        .public_subkeys
        .iter_mut()
        .find(|s| s.signatures[0].key_flags().sign())
        .unwrap();
    let mut config = changed_config(&sub.signatures[0], 1_800_000_001, None);
    for list in [&mut config.hashed_subpackets, &mut config.unhashed_subpackets] {
        list.retain(|p| !matches!(p.data, SubpacketData::EmbeddedSignature(_)));
    }
    sub.signatures = vec![config
        .sign_subkey_binding(&key.primary_key, &stored.primary_key, &Password::empty(), &sub.key)
        .unwrap()];
    let mut noise = stored.details.users[0].clone();
    noise.signatures = issuerless_garbage(
        &stored,
        engine::certificates::MAX_MERGE_VERIFICATIONS + 1,
        SignatureType::CertGeneric,
    );
    let mut update = stored.clone();
    update.details.revocation_signatures = [fake, genuine.clone()].concat();
    update.details.users = vec![noise, forged_user];
    update.public_subkeys = forged_sub.public_subkeys;
    let merged = refresh(&stored, &update, now());
    assert_eq!(merged.keys[0].validity, Validity::Revoked);
    let cert = public(&merged.armored);
    assert_eq!(cert.details.revocation_signatures, genuine);
    // Everything else added to the update was dropped.
    assert_eq!(merged.armored, refresh(&stored, &public(&bob().revocation), now()).armored);
}
#[test]
fn certificate_merge_verifies_primary_revocations_first() {
    use engine::certificates::MAX_MERGE_VERIFICATIONS;
    let stored = public(&bob().public_key);
    let genuine = public(&bob().revocation).details.revocation_signatures;
    // Revocations naming another issuer, listed first: verified only after the
    // genuine one, which the budget would not reach in listed order.
    let fake = garbage(&stored, MAX_MERGE_VERIFICATIONS + 1, SignatureType::KeyRevocation, true);
    let mut update = stored.clone();
    update.details.revocation_signatures = [fake, genuine.clone()].concat();
    let merged = refresh(&stored, &update, now());
    assert_eq!(merged.keys[0].validity, Validity::Revoked);
    assert_eq!(public(&merged.armored).details.revocation_signatures, genuine);
}
#[test]
fn import_and_merge_agree_on_a_flooded_revocation() {
    let clean = public(&bob().public_key);
    let genuine = public(&bob().revocation).details.revocation_signatures;
    let budget = engine::certificates::MAX_MERGE_VERIFICATIONS / 4;
    for (fakes, expected) in [(budget - 1, Validity::Revoked), (budget + 72, Validity::Valid)] {
        // Issuerless fake revocations listed before the genuine one. Past the
        // revocation budget the genuine one is crowded out (the accepted
        // residual risk), but the same way at import and in every merge, so a
        // key never turns valid again after being shown revoked.
        let mut flooded = clean.clone();
        flooded.details.revocation_signatures = [
            garbage(&clean, fakes, SignatureType::KeyRevocation, false),
            genuine.clone(),
        ]
        .concat();
        let imported = engine::import_public(&armor(&flooded), now()).unwrap();
        assert_eq!(imported.keys[0].validity, expected, "{fakes} fakes");
        let stored = public(&imported.armored);
        for update in [&clean, &flooded, &stored] {
            assert_eq!(refresh(&stored, update, now()).keys[0].validity, expected);
        }
    }
}
#[test]
fn certificate_merge_ignores_a_poisoned_stored_copy() {
    // `import_public` keeps certificates as downloaded: foreign revocations
    // and issuerless noise in the stored copy must not block the owner's
    // revocation.
    let clean = public(&bob().public_key);
    let mut stored = clean.clone();
    stored.details.revocation_signatures = [
        public(&alice().revocation).details.revocation_signatures,
        // More issuerless fakes than the revocation budget: they must not
        // starve the verification of the stored bindings.
        garbage(&clean, engine::certificates::MAX_MERGE_VERIFICATIONS, SignatureType::KeyRevocation, false),
    ]
    .concat();
    stored.details.users[0].signatures.extend(garbage(
        &clean,
        engine::certificates::MAX_MERGE_VERIFICATIONS + 1,
        SignatureType::CertGeneric,
        false,
    ));
    let imported = engine::import_public(&armor(&stored), now()).unwrap();
    assert_eq!(imported.keys[0].validity, Validity::Valid);
    let merged = refresh(&public(&imported.armored), &public(&bob().revocation), now());
    assert_eq!(merged.keys[0].validity, Validity::Revoked);
    assert_eq!(merged.armored, refresh(&clean, &public(&bob().revocation), now()).armored);
}
#[test]
fn certificate_merge_results_always_fit_the_work_budget() {
    use engine::certificates::merge_certificates as merge;
    // 22 + 22 owner certifications of a 400 KiB user ID: each copy fits the
    // hashing budget, their union does not.
    let key = unprotected(bob());
    let mut stored = public(&bob().public_key);
    let mut big = stored.details.users[0].clone();
    big.id = pgp::packet::UserId::from_str(Default::default(), "y".repeat(400 * 1024)).unwrap();
    big.signatures.clear();
    let mut update = stored.clone();
    let mut theirs = big.clone();
    for index in 0..44 {
        let sig = changed_config(&stored.details.users[0].signatures[0], 1_700_000_000 + index, None)
            .sign_certification(&key.primary_key, &stored.primary_key, &Password::empty(),
                pgp::types::Tag::UserId, &big.id)
            .unwrap();
        if index % 2 == 0 { big.signatures.push(sig) } else { theirs.signatures.push(sig) }
    }
    stored.details.users.push(big);
    update.details.users.push(theirs);
    assert_eq!(refresh(&stored, &stored, now()).keys[0].user_ids.len(), 2);
    assert!(matches!(
        merge(&armor(&stored), &armor(&update), now()),
        Err(EngineError::TooLarge)
    ));
    // With a revocation the stored copy is revoked, and the result merges again.
    update.details.revocation_signatures = public(&bob().revocation).details.revocation_signatures;
    let revoked = refresh(&stored, &update, now());
    assert_eq!(revoked.keys[0].validity, Validity::Revoked);
    let again = public(&revoked.armored);
    assert_eq!(refresh(&again, &again, now()).armored, revoked.armored);
}
#[test]
fn certificate_merge_overflow_still_saves_a_genuine_revocation() {
    use engine::certificates::MAX_MERGE_SIGNATURES;
    let key = unprotected(bob());
    let mut stored = public(&bob().public_key);
    let mut update = stored.clone();
    for index in 0..2 * (MAX_MERGE_SIGNATURES as u32 - 4) {
        let config = changed_config(&stored.details.direct_signatures[0], 1_700_000_000 + index, None);
        let sig = config
            .sign_key(&key.primary_key, &Password::empty(), &stored.primary_key)
            .unwrap();
        if index % 2 == 0 {
            stored.details.direct_signatures.push(sig);
        } else {
            update.details.direct_signatures.push(sig);
        }
    }
    let genuine = public(&bob().revocation).details.revocation_signatures;
    update.details.revocation_signatures = genuine.clone();
    let merged = refresh(&stored, &update, now());
    assert_eq!(merged.keys[0].validity, Validity::Revoked);
    let cert = public(&merged.armored);
    assert_eq!(cert.details.revocation_signatures, genuine);
    // The stored copy plus the revocation; the oversized rest is not applied.
    assert_eq!(merged.armored, refresh(&stored, &public(&bob().revocation), now()).armored);
    // More owner revocations than reserved: the newest that fit are kept and
    // the result can be merged again.
    let mut many = public(&bob().revocation);
    let config = many.details.revocation_signatures[0].config().unwrap().clone();
    many.details.revocation_signatures = (0..2 * engine::certificates::MAX_MERGE_REVOCATIONS as u32)
        .map(|i| {
            let mut config = config.clone();
            config.hashed_subpackets.retain(|p| !matches!(p.data, SubpacketData::SignatureCreationTime(_)));
            config.hashed_subpackets.push(
                pgp::packet::Subpacket::regular(SubpacketData::SignatureCreationTime(
                    pgp::types::Timestamp::from_secs(1_799_000_000 + i),
                ))
                .unwrap(),
            );
            config.sign_key(&key.primary_key, &Password::empty(), &stored.primary_key).unwrap()
        })
        .collect();
    let trimmed = refresh(&stored, &many, now());
    let kept = public(&trimmed.armored).details.revocation_signatures;
    assert_eq!(kept.len(), engine::certificates::MAX_MERGE_REVOCATIONS);
    assert!(kept.iter().all(|r| r.created().unwrap().as_secs() >= 1_799_000_000 + 16));
    assert_eq!(refresh(&public(&trimmed.armored), &many, now()).armored, trimmed.armored);
    // Without a new revocation the overflow is still an error.
    update.details.revocation_signatures.clear();
    assert!(matches!(
        engine::certificates::merge_certificates(&armor(&stored), &armor(&update), now()),
        Err(EngineError::TooLarge)
    ));
}
#[test]
fn certificate_merge_bound_still_rejects_oversized_owner_history() {
    use engine::certificates::{merge_certificates as merge, MAX_MERGE_SIGNATURES};
    let key = unprotected(bob());
    let old = public(&bob().public_key);
    let mut many = old.clone();
    // 4 owner signatures plus these exceed the bound in a single input.
    for index in 0..(MAX_MERGE_SIGNATURES - 3) as u32 {
        let config = changed_config(&old.details.direct_signatures[0], 1_800_000_001 + index, None);
        many.details
            .direct_signatures
            .push(config.sign_key(&key.primary_key, &Password::empty(), &old.primary_key).unwrap());
    }
    assert!(matches!(
        merge(&armor(&old), &armor(&many), now()),
        Err(EngineError::TooLarge)
    ));
    many.details.direct_signatures.pop();
    assert!(merge(&armor(&old), &armor(&many), now()).is_ok());
}

#[test]
fn v6_direct_signature_stripping_cannot_remove_primary_expiry() {
    use engine::certificates::merge_certificates as merge;
    for material in [alice(), bob()] {
        let key = unprotected(material);
        let mut cert = public(&material.public_key);
        let config = changed_config(&cert.details.direct_signatures[0], 1_800_000_000, Some(60));
        cert.details.direct_signatures = vec![config
            .sign_key(&key.primary_key, &Password::empty(), &cert.primary_key)
            .unwrap()];
        let early = now() + Duration::from_secs(1);
        let late = now() + Duration::from_secs(61);
        let signature = sign_detached(
            b"expiry",
            &armor(&cert),
            &material.secret_key,
            PW,
            &SigningOptions::default(),
            early,
        )
        .unwrap();
        assert!(matches!(
            &engine::verify_detached(b"expiry", &signature, &armor(&cert), early).unwrap()[..],
            [SignatureResult::Good { .. }]
        ));
        assert!(
            matches!(&engine::verify_detached(b"expiry", &signature, &armor(&cert), late).unwrap()[..],
            [SignatureResult::KeyNotValid { signer }] if signer.validity == Validity::Expired)
        );

        let mut stripped = cert.clone();
        stripped.details.direct_signatures.clear();
        let mut future = cert.clone();
        let config = changed_config(&cert.details.direct_signatures[0], 1_800_001_000, None);
        future.details.direct_signatures = vec![config
            .sign_key(&key.primary_key, &Password::empty(), &cert.primary_key)
            .unwrap()];
        let mut expired = cert.clone();
        let mut config = changed_config(&cert.details.direct_signatures[0], 1_800_000_000, None);
        config.hashed_subpackets.push(
            pgp::packet::Subpacket::regular(SubpacketData::SignatureExpirationTime(
                pgp::types::ExpirationDuration::from_secs(std::num::NonZero::new(30).unwrap()),
            ))
            .unwrap(),
        );
        expired.details.direct_signatures = vec![config
            .sign_key(&key.primary_key, &Password::empty(), &cert.primary_key)
            .unwrap()];
        for bad in [&stripped, &future, &expired] {
            let bytes = armor(bad);
            assert_eq!(
                engine::inspect_keys(&bytes, late).unwrap()[0].validity,
                Validity::Broken
            );
            assert!(engine::import_public(&bytes, late).is_err());
            assert!(matches!(
                &engine::verify_detached(b"expiry", &signature, &bytes, late).unwrap()[..],
                [SignatureResult::Bad]
            ));
            assert!(matches!(
                merge(&bytes, &bytes, late),
                Err(EngineError::PolicyViolation)
            ));
        }
        // A partial update may omit direct signatures when the stored copy has them.
        let restored = merge(&armor(&stripped), &armor(&cert), late).unwrap();
        assert_eq!(restored.keys[0].validity, Validity::Expired);
        let mut revoked = public(&material.revocation);
        revoked.details.direct_signatures.clear();
        assert_eq!(
            engine::inspect_keys(&armor(&revoked), late).unwrap()[0].validity,
            Validity::Revoked
        );
    }
}

