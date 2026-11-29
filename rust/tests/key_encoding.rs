//! Issue #16: distinguish native Ed25519 from GnuPG's legacy MPI encoding.
//! All key material is constructed at runtime and is test-only.
use pgp::{
    crypto::{
        aead::AeadAlgorithm, ed25519, eddsa_legacy, public_key::PublicKeyAlgorithm,
        sym::SymmetricKeyAlgorithm,
    },
    packet::{PacketHeader, PubKeyInner, PublicKey, SecretKey},
    ser::Serialize,
    types::{
        KeyVersion, Password, PlainSecretParams, PublicParams, S2kParams, SecretParams,
        StringToKey, Tag, Timestamp,
    },
};

fn read_back(key: &SecretKey) -> SecretKey {
    let bytes = key.to_bytes().unwrap();
    SecretKey::try_from_reader(
        PacketHeader::new_fixed(Tag::SecretKey, bytes.len().try_into().unwrap()),
        bytes.as_slice(),
    )
    .unwrap()
}

#[test]
fn native_ed25519_leading_zero_seeds_roundtrip_plain_and_protected() {
    for leading_zeros in [1, 2, 31, 32] {
        let mut seed = [0x42; 32];
        seed[..leading_zeros].fill(0);
        let secret = ed25519::SecretKey::try_from_bytes(seed, ed25519::Mode::Ed25519).unwrap();
        let public = PublicKey::from_inner(
            PubKeyInner::new(
                KeyVersion::V6,
                PublicKeyAlgorithm::Ed25519,
                Timestamp::from_secs(1_800_000_000),
                None,
                PublicParams::Ed25519((&secret).into()),
            )
            .unwrap(),
        )
        .unwrap();
        let mut key = SecretKey::new(
            public,
            SecretParams::Plain(PlainSecretParams::Ed25519(secret)),
        )
        .unwrap();
        assert_eq!(read_back(&key).secret_params(), key.secret_params());
        let pw = Password::from("test-only-password");
        key.set_password_with_s2k(
            &pw,
            S2kParams::Aead {
                sym_alg: SymmetricKeyAlgorithm::AES256,
                aead_mode: AeadAlgorithm::Gcm,
                s2k: StringToKey::Argon2 {
                    salt: [0x42; 16],
                    t: 3,
                    p: 1,
                    m_enc: 16,
                },
                nonce: vec![0x42; 12].into(),
            },
        )
        .unwrap();
        let mut parsed = read_back(&key);
        parsed.remove_password(&pw).unwrap();
        let SecretParams::Plain(PlainSecretParams::Ed25519(secret)) = parsed.secret_params() else {
            panic!("expected native Ed25519 secret parameters");
        };
        assert_eq!(secret.as_bytes(), &seed);
    }
}

#[test]
fn legacy_ed25519_distinguishes_canonical_and_gnupg_padded_mpis() {
    let mut seed = [0x42; 32];
    seed[0] = 0;
    let secret = ed25519::SecretKey::try_from_bytes(seed, ed25519::Mode::EdDSALegacy).unwrap();
    let public = PublicParams::EdDSALegacy((&secret).into());
    let params = SecretParams::Plain(PlainSecretParams::EdDSALegacy(
        eddsa_legacy::SecretKey::Ed25519(secret),
    ));
    let mut canonical = Vec::new();
    params.to_writer(&mut canonical, KeyVersion::V4).unwrap();
    assert!(SecretParams::from_slice(
        &canonical,
        KeyVersion::V4,
        PublicKeyAlgorithm::EdDSALegacy,
        &public
    )
    .is_ok());

    // GnuPG's padded encoding declares 256 bits and keeps the leading zero.
    let mut padded = vec![0, 1, 0]; // unprotected S2K usage, then MPI bit length
    padded.extend_from_slice(&seed);
    let checksum = padded[1..]
        .iter()
        .fold(0u16, |sum, byte| sum.wrapping_add(u16::from(*byte)));
    padded.extend_from_slice(&checksum.to_be_bytes());
    let error = SecretParams::from_slice(
        &padded,
        KeyVersion::V4,
        PublicKeyAlgorithm::EdDSALegacy,
        &public,
    )
    .unwrap_err();
    assert!(format!("{error:?}").contains("Invalid checksum"));
}
