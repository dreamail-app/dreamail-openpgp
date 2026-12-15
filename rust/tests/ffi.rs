//! Every test that calls the FFI functions, in a test binary of its own: the
//! first `dm_pgp_*` call installs the library's silent panic hook for the
//! whole process, which would hide the assertion message of any later
//! failing test in the same binary. Keep `dm_pgp_*` calls out of the other
//! test files.

use std::time::SystemTime;

mod common;

use pgp::composed::{ArmorOptions, DetachedSignature, KeyType, SecretKeyParamsBuilder,
                    SignedSecretKey, SubkeyParamsBuilder, EncryptionCaps};
use pgp::crypto::{ecc_curve::ECCCurve, hash::HashAlgorithm};
use pgp::types::Password;
use rand::thread_rng;

fn generate(uid: &str) -> SignedSecretKey {
    let subkey = SubkeyParamsBuilder::default()
        .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
        .can_encrypt(EncryptionCaps::All)
        .build()
        .unwrap();
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(uid.into())
        .subkeys(vec![subkey]);
    params.build().unwrap().generate(thread_rng()).unwrap()
}

fn public_armor(key: &SignedSecretKey) -> Vec<u8> {
    key.to_public_key().to_armored_bytes(ArmorOptions::default()).unwrap()
}

fn secret_armor(key: &SignedSecretKey) -> Vec<u8> {
    key.to_armored_bytes(ArmorOptions::default()).unwrap()
}

fn detached(key: &SignedSecretKey, data: &[u8]) -> Vec<u8> {
    DetachedSignature::sign_binary_data(thread_rng(), &key.primary_key, &Password::from(""),
                                        HashAlgorithm::Sha256, data)
        .unwrap()
        .to_armored_bytes(ArmorOptions::default())
        .unwrap()
}


#[test]
fn ffi_round_trip_clock_and_garbage() {
    use dreamail_rpgp::{dm_pgp_free, dm_pgp_import_public, dm_pgp_inspect_keys, dm_pgp_verify_detached};
    let alice = generate("Alice <alice@example.org>");
    let certs = public_armor(&alice);
    let data = b"payload";
    let sig = detached(&alice, data);
    let unix = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() as i64;
    let json = |r: &dreamail_rpgp::DMResult| unsafe {
        std::str::from_utf8(std::slice::from_raw_parts(r.json.ptr, r.json.len)).unwrap().to_owned()
    };
    unsafe {
        let r = dm_pgp_verify_detached(data.as_ptr(), data.len(), sig.as_ptr(), sig.len(),
                                       certs.as_ptr(), certs.len(), unix);
        assert!(json(&r).contains("\"ok\":true") && json(&r).contains("\"status\":\"good\""), "{}", json(&r));
        assert!(r.data.ptr.is_null());
        dm_pgp_free(r);

        // No clock: refused, not read as 1970 (which would hide every expiry).
        for bad in [0, -1] {
            let r = dm_pgp_verify_detached(data.as_ptr(), data.len(), sig.as_ptr(), sig.len(),
                                           certs.as_ptr(), certs.len(), bad);
            assert_eq!(json(&r), r#"{"error":"internal","ok":false}"#);
            dm_pgp_free(r);
        }

        let r = dm_pgp_inspect_keys(b"\xff\xfe".as_ptr(), 2, unix);
        assert_eq!(json(&r), r#"{"error":"malformed","ok":false}"#);
        dm_pgp_free(r);

        let secret = secret_armor(&alice);
        let r = dm_pgp_import_public(secret.as_ptr(), secret.len(), unix);
        assert!(json(&r).contains("\"validity\":\"valid\""), "{}", json(&r));
        let stored = std::slice::from_raw_parts(r.data.ptr, r.data.len);
        assert!(!String::from_utf8_lossy(stored).contains("PRIVATE"));
        dm_pgp_free(r);

        let r = dm_pgp_verify_detached(std::ptr::null(), 0, std::ptr::null(), 0, std::ptr::null(), 0, unix);
        dm_pgp_free(r);
    }
}

// MARK: - Outbound C ABI

mod outbound {
    use super::common::*;
    use dreamail_rpgp::{
        engine::{
            self,
            outbound::{self, *},
            EngineError,
        },
        *,
    };
    use pgp::{
        composed::ArmorOptions,
        crypto::{aead::AeadAlgorithm, sym::SymmetricKeyAlgorithm},
        types::{Password, S2kParams, SecretParams, StringToKey},
    };
    use serde_json::{json, Value};
    use std::ptr;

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

    fn input(bytes: &[u8]) -> DMInput {
        DMInput {
            ptr: bytes.as_ptr(),
            len: bytes.len(),
        }
    }

    unsafe fn ffi_json(buffer: &DMBuffer) -> Value {
        serde_json::from_slice(std::slice::from_raw_parts(buffer.ptr, buffer.len)).unwrap()
    }
}
