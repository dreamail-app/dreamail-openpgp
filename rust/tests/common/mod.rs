//! Keys and helpers shared by the outbound and FFI test binaries. Each
//! binary uses only some of them.
#![allow(dead_code)]

use dreamail_rpgp::engine::outbound::*;
use pgp::composed::{ArmorOptions, Deserializable, SignedPublicKey, SignedSecretKey};
use pgp::packet::SubpacketData;
use pgp::types::Password;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const PW: &[u8] = b"test-only-long-passphrase";
pub fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}
pub fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}
pub fn generated(profile: Profile, uid: &str) -> GeneratedKeyMaterial {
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
pub fn alice() -> &'static GeneratedKeyMaterial {
    static KEY: OnceLock<GeneratedKeyMaterial> = OnceLock::new();
    KEY.get_or_init(|| generated(Profile::Modern, "Alice <alice@example.org>"))
}
pub fn bob() -> &'static GeneratedKeyMaterial {
    static KEY: OnceLock<GeneratedKeyMaterial> = OnceLock::new();
    KEY.get_or_init(|| generated(Profile::NistCurves, "Bob <bob@example.org>"))
}
pub fn public(bytes: &[u8]) -> SignedPublicKey {
    SignedPublicKey::from_armor_single(bytes).unwrap().0
}
pub fn private(bytes: &[u8]) -> SignedSecretKey {
    SignedSecretKey::from_armor_single(bytes).unwrap().0
}
pub fn unprotected(key: &GeneratedKeyMaterial) -> SignedSecretKey {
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
pub fn armor(cert: &SignedPublicKey) -> Vec<u8> {
    cert.to_armored_bytes(ArmorOptions::default()).unwrap()
}
pub fn changed_config(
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
