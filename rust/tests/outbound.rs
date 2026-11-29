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
fn reprotection_preserves_keys_and_enables_signing_for_both_profiles() {
    use pgp::ser::Serialize;
    let new_pw: &[u8] = b"new-test-only-passphrase";
    for generated in [alice(), bob()] {
        for (source, old_pw) in [
            (unprotected(generated), b"".as_slice()),
            (cfb_protected(generated), PW),
        ] {
            let public_bytes = source.to_public_key().to_bytes().unwrap();
            let input = source.to_armored_bytes(ArmorOptions::default()).unwrap();
            assert_eq!(
                engine::inspect_keys(&input, now()).unwrap()[0].subkeys[0].signing_usability,
                SigningUsability::NeedsReprotection
            );
            let result = reprotect_secret(&input, old_pw, new_pw, now()).unwrap();
            assert_eq!(result.keys[0].fingerprint, generated.key.fingerprint);
            assert_eq!(
                result.keys[0].subkeys[0].signing_usability,
                SigningUsability::Usable
            );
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
fn reprotection_preserves_legacy_v4_and_revocation_without_relaxing_policy() {
    use pgp::{
        composed::{KeyType, SecretKeyParamsBuilder},
        ser::Serialize,
    };
    let mut legacy = SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Legacy <legacy@example.org>".into())
        .passphrase(Some(String::from_utf8(PW.to_vec()).unwrap()))
        .build()
        .unwrap()
        .generate(rand::thread_rng())
        .unwrap();
    legacy
        .primary_key
        .remove_password(&Password::from(PW))
        .unwrap();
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
    let public = legacy
        .to_public_key()
        .to_armored_bytes(ArmorOptions::default())
        .unwrap();
    assert_eq!(
        sign_detached(
            b"legacy",
            &public,
            &result.armored,
            PW,
            &SigningOptions::default(),
            now()
        )
        .err(),
        Some(EngineError::PolicyViolation)
    );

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
    for key in [alice(), bob()] {
        assert_eq!(key.key.created, 1_800_000_000);
        assert_eq!(
            key.key.expires,
            Some(1_800_000_000 + u64::from(DEFAULT_EXPIRY_SECS))
        );
        assert_eq!(key.key.validity, Validity::Valid);
        assert_eq!(key.key.fingerprint.len(), 64);
        let public = public(&key.public_key);
        public.verify_bindings().unwrap();
        assert_eq!(public.public_subkeys.len(), 2);
        assert!(!public.details.direct_signatures[0].key_flags().sign());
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
        let expired = now() + Duration::from_secs(u64::from(DEFAULT_EXPIRY_SECS));
        assert_eq!(
            engine::inspect_keys(&key.public_key, expired).unwrap()[0].validity,
            Validity::Expired
        );
        assert!(engine::import_secret(&key.secret_key, now()).is_ok());
        let cap = capabilities();
        assert_eq!(cap["default_profile"], "modern");
        assert_eq!(cap["aead"], "gcm");
    }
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
                        pgp::types::Duration::from_secs(1),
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
                pgp::types::Duration::from_secs(expiry),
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
fn certificate_merge_refuses_foreign_primary_forgery_and_missing_back_signature() {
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
    assert!(matches!(
        merge(&armor(&old), &armor(&forged), now()),
        Err(EngineError::PolicyViolation)
    ));
    let mut forged = old.clone();
    forged.details.revocation_signatures =
        public(&alice().revocation).details.revocation_signatures;
    assert!(matches!(
        merge(&armor(&old), &armor(&forged), now()),
        Err(EngineError::PolicyViolation)
    ));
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
    assert!(matches!(
        merge(&armor(&old), &armor(&forged), now()),
        Err(EngineError::PolicyViolation)
    ));
}
#[test]
fn certificate_merge_limits_and_c_abi_are_atomic() {
    use engine::certificates::*;
    let old = public(&bob().public_key);
    let mut many = old.clone();
    many.details.direct_signatures =
        vec![many.details.direct_signatures[0].clone(); MAX_MERGE_SIGNATURES];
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
                pgp::types::Duration::from_secs(30),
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
