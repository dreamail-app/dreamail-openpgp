//! The FFI functions, in a test binary of their own: the first `dm_pgp_*`
//! call installs the library's silent panic hook for the whole process,
//! which would hide the assertion message of any later failing test in the
//! same binary.

use std::time::SystemTime;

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
