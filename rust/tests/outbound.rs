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
