//! Round trips through rPGP with keys generated at test time. No key
//! material is stored in the repository.

use std::time::{Duration, SystemTime};

use dreamail_rpgp::engine::{self, EngineError, SignatureResult, Validity};
use pgp::composed::{
    ArmorOptions, CleartextSignedMessage, DetachedSignature, EncryptionCaps, KeyType,
    MessageBuilder, SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::{ecc_curve::ECCCurve, hash::HashAlgorithm, sym::SymmetricKeyAlgorithm};
use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::types::{CompressionAlgorithm, KeyDetails, Password, Tag, Timestamp};
use rand::{rand_core::UnwrapErr, rngs::SysRng, Rng};
use smallvec::smallvec;

// MARK: - Helpers

fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

struct Spec<'a> {
    uid: &'a str,
    more_uids: &'a [&'a str],
    passphrase: Option<&'a str>,
    primary: KeyType,
    primary_signs: bool,
    signing_subkey: bool,
    encryption: KeyType,
    hash: HashAlgorithm,
}

impl Default for Spec<'_> {
    fn default() -> Self {
        Spec { uid: "Alice <alice@example.org>", more_uids: &[], passphrase: None,
               primary: KeyType::Ed25519Legacy, primary_signs: true, signing_subkey: false,
               encryption: KeyType::ECDH(ECCCurve::Curve25519Legacy), hash: HashAlgorithm::Sha256 }
    }
}

fn make(spec: Spec<'_>) -> SignedSecretKey {
    let mut subkeys = vec![SubkeyParamsBuilder::default()
        .key_type(spec.encryption)
        .passphrase(spec.passphrase.map(str::to_owned))
        .can_encrypt(EncryptionCaps::All)
        .build()
        .unwrap()];
    if spec.signing_subkey {
        subkeys.push(SubkeyParamsBuilder::default()
            .key_type(KeyType::Ed25519Legacy)
            .passphrase(spec.passphrase.map(str::to_owned))
            .can_sign(true)
            .build()
            .unwrap());
    }
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(spec.primary)
        .can_certify(true)
        .can_sign(spec.primary_signs)
        .primary_user_id(spec.uid.into())
        .user_ids(spec.more_uids.iter().map(|s| (*s).to_owned()).collect())
        .passphrase(spec.passphrase.map(str::to_owned))
        .preferred_symmetric_algorithms(smallvec![SymmetricKeyAlgorithm::AES256])
        .preferred_hash_algorithms(smallvec![spec.hash])
        .preferred_compression_algorithms(smallvec![])
        .subkeys(subkeys);
    params.build().unwrap().generate(&mut rng()).unwrap()
}

fn generate(uid: &str, passphrase: Option<&str>) -> SignedSecretKey {
    make(Spec { uid, passphrase, ..Default::default() })
}

fn armor_public(cert: &SignedPublicKey) -> Vec<u8> {
    cert.to_armored_bytes(ArmorOptions::default()).unwrap()
}

fn public_armor(key: &SignedSecretKey) -> Vec<u8> {
    armor_public(&key.to_public_key())
}

fn secret_armor(key: &SignedSecretKey) -> Vec<u8> {
    key.to_armored_bytes(ArmorOptions::default()).unwrap()
}

fn armor_sig(sig: pgp::packet::Signature) -> Vec<u8> {
    DetachedSignature::new(sig).to_armored_bytes(ArmorOptions::default()).unwrap()
}

fn detached(key: &SignedSecretKey, pw: &str, data: &[u8]) -> Vec<u8> {
    detached_with(key, pw, data, HashAlgorithm::Sha256)
}

fn detached_with(key: &SignedSecretKey, pw: &str, data: &[u8], hash: HashAlgorithm) -> Vec<u8> {
    DetachedSignature::sign_binary_data(&mut rng(), &key.primary_key, &Password::from(pw),
                                        hash, data)
        .unwrap()
        .to_armored_bytes(ArmorOptions::default())
        .unwrap()
}

fn now() -> SystemTime {
    SystemTime::now()
}

fn later(days: u64) -> SystemTime {
    SystemTime::now() + Duration::from_secs(days * 86_400)
}

fn ts(offset_secs: i64) -> Timestamp {
    let base = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() as i64;
    Timestamp::from_secs((base + offset_secs) as u32)
}

/// `config` with its creation time (and expiries) replaced, plus `extra`.
fn retimed(config: &SignatureConfig, created: Timestamp, extra: Vec<SubpacketData>) -> SignatureConfig {
    let mut c = config.clone();
    c.hashed_subpackets.retain(|sp| !matches!(sp.data,
        SubpacketData::SignatureCreationTime(_) | SubpacketData::KeyExpirationTime(_)
        | SubpacketData::SignatureExpirationTime(_)));
    c.hashed_subpackets.insert(0, Subpacket::regular(SubpacketData::SignatureCreationTime(created)).unwrap());
    for data in extra {
        c.hashed_subpackets.push(Subpacket::regular(data).unwrap());
    }
    c
}

fn days(n: u32) -> pgp::types::ExpirationDuration {
    pgp::types::ExpirationDuration::from_secs(std::num::NonZero::new(n * 86_400).unwrap())
}

fn good_signer(result: &[SignatureResult]) -> bool {
    matches!(result, [SignatureResult::Good { .. }])
}

fn key_not_valid(result: &[SignatureResult]) -> bool {
    matches!(result, [SignatureResult::KeyNotValid { .. }])
}

// MARK: - Keys

#[test]
fn inspect_reports_fingerprint_user_ids_secrecy_and_validity() {
    let alice = generate("Alice <alice@example.org>", None);
    let keys = engine::inspect_keys(&public_armor(&alice), now()).unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].user_ids, vec!["Alice <alice@example.org>".to_owned()]);
    assert!(!keys[0].has_secret);
    assert_eq!(keys[0].validity, Validity::Valid);
    assert_eq!(keys[0].expires, None);
    assert_eq!(keys[0].fingerprint.len(), 40);

    let both = [public_armor(&generate("Bob <bob@example.net>", None)), secret_armor(&alice)].concat();
    let keys = engine::inspect_keys(&both, now()).unwrap();
    assert_eq!(keys.iter().filter(|k| k.has_secret).count(), 1);

    assert_eq!(engine::inspect_keys(b"not a key", now()), Err(EngineError::Malformed));
    assert_eq!(engine::inspect_keys(b"", now()), Err(EngineError::Malformed));
}

#[test]
fn key_armor_must_begin_at_the_start_of_a_line() {
    use pgp::ser::Serialize;
    let alice = generate("Alice <alice@example.org>", None);
    for binary in [alice.to_bytes().unwrap(), alice.to_public_key().to_bytes().unwrap()] {
        assert_eq!(engine::inspect_keys(&binary, now()).unwrap().len(), 1);
    }
    for armor in [public_armor(&alice), secret_armor(&alice)] {
        for prefix in [":", " ", "\t", "text "] {
            let input = [prefix.as_bytes(), &armor].concat();
            assert_eq!(engine::inspect_keys(&input, now()), Err(EngineError::Malformed), "{prefix:?}");
            assert_eq!(engine::import_public(&input, now()).err(), Some(EngineError::Malformed));
            assert_eq!(engine::import_secret(&input, now()).err(), Some(EngineError::Malformed));
        }
        let preamble = [b"A key follows:\r\n".as_slice(), &armor].concat();
        assert_eq!(engine::inspect_keys(&preamble, now()).unwrap().len(), 1);
        let crlf = String::from_utf8(armor).unwrap().replace('\n', "\r\n");
        assert_eq!(engine::inspect_keys(crlf.as_bytes(), now()).unwrap().len(), 1);
    }
}

/// Armor headers may carry Latin-1 (old GnuPG `Comment:` lines).
#[test]
fn latin1_armor_header_is_accepted() {
    let alice = generate("Alice <alice@example.org>", None);
    let text = public_armor(&alice);
    let split = text.iter().position(|b| *b == b'\n').unwrap() + 1;
    let mut latin1 = text[..split].to_vec();
    latin1.extend_from_slice(b"Comment: caf\xe9\n");
    latin1.extend_from_slice(&text[split..]);
    assert_eq!(engine::inspect_keys(&latin1, now()).unwrap().len(), 1);
}

#[test]
fn import_keeps_only_what_was_checked_and_never_secret_material() {
    let alice = generate("Alice <alice@example.org>", None);
    let imported = engine::import_public(&secret_armor(&alice), now()).unwrap();
    assert_eq!(imported.keys.len(), 1);
    let text = String::from_utf8(imported.armored.to_vec()).unwrap();
    assert!(text.contains("PUBLIC KEY BLOCK"));
    assert!(!text.contains("PRIVATE"), "secret material must not be stored as a certificate");

    let secret = engine::import_secret(&secret_armor(&alice), now()).unwrap();
    assert!(String::from_utf8(secret.armored.to_vec()).unwrap().contains("PRIVATE KEY BLOCK"));
    assert!(secret.keys[0].has_secret);
    assert_eq!(engine::import_secret(&public_armor(&alice), now()).map(|_| ()),
               Err(EngineError::NoSecretKey));
}

#[test]
fn a_broken_key_is_not_imported() {
    let alice = generate("Alice <alice@example.org>", None);
    let mut cert = alice.to_public_key();
    let sig = cert.details.users[0].signatures[0].clone();
    cert.details.users[0].id =
        pgp::packet::UserId::from_str(Default::default(), "Mallory <mallory@example.net>").unwrap();
    cert.details.users[0].signatures = vec![sig];
    let armored = armor_public(&cert);
    assert_eq!(engine::inspect_keys(&armored, now()).unwrap()[0].validity, Validity::Broken);
    assert_eq!(engine::import_public(&armored, now()).map(|_| ()), Err(EngineError::Malformed));
    let data = b"payload";
    let result = engine::verify_detached(data, &detached(&alice, "", data), &armored, now()).unwrap();
    let fingerprint = engine::inspect_keys(&armored, now()).unwrap()[0].fingerprint.clone();
    assert_eq!(result, vec![SignatureResult::KeyUnusable { key_id: fingerprint.clone() }]);
    // The key reported is the one that verified, not another the signature
    // names first (issuer subpackets may be unauthenticated).
    let bob = generate("Bob <bob@example.org>", None);
    let mut config = DetachedSignature::sign_binary_data(&mut rng(), &alice.primary_key, &Password::empty(),
        HashAlgorithm::Sha256, &data[..]).unwrap().signature.config().unwrap().clone();
    config.hashed_subpackets.retain(|s| !matches!(s.data, SubpacketData::IssuerFingerprint(_)));
    config.unhashed_subpackets = [&bob, &alice].iter().map(|k| Subpacket::regular(
        SubpacketData::IssuerFingerprint(k.primary_key.fingerprint())).unwrap()).collect();
    let named = armor_sig(config.sign(&alice.primary_key, &Password::empty(), &data[..]).unwrap());
    assert_eq!(engine::verify_detached(data, &named, &armored, now()).unwrap(),
               vec![SignatureResult::KeyUnusable { key_id: fingerprint.clone() }]);
    // Nor does the other key's sound certificate, tried first, hide it.
    let with_bob = [public_armor(&bob), armored.clone()].concat();
    assert_eq!(engine::verify_detached(data, &named, &with_bob, now()).unwrap(),
               vec![SignatureResult::KeyUnusable { key_id: fingerprint }]);
    assert_eq!(engine::verify_detached(b"altered", &named, &with_bob, now()).unwrap(), vec![SignatureResult::Bad]);
    // Altered data is still an invalid signature, and a sound copy given
    // after the broken one still names no one.
    let sig = detached(&alice, "", data);
    assert_eq!(engine::verify_detached(b"altered", &sig, &armored, now()).unwrap(), vec![SignatureResult::Bad]);
    let both = [armored, public_armor(&alice)].concat();
    assert!(matches!(&engine::verify_detached(data, &sig, &both, now()).unwrap()[..],
                     [SignatureResult::KeyUnusable { .. }]));
    assert_eq!(engine::verify_detached(b"altered", &sig, &both, now()).unwrap(), vec![SignatureResult::Bad]);
}

/// A third-party certification on a user ID (common in GnuPG exports) must
/// not make a valid key look broken.
#[test]
fn third_party_certifications_do_not_break_a_key() {
    let alice = generate("Alice <alice@example.org>", None);
    let bob = generate("Bob <bob@example.net>", None);
    let mut cert = alice.to_public_key();
    let certified = cert.details.users[0]
        .id
        .sign_third_party(&mut rng(), &bob.primary_key, &Password::empty(), &cert.primary_key,
                          SignatureType::CertGeneric)
        .unwrap();
    cert.details.users[0].signatures.extend(certified.signatures);
    assert!(cert.verify_bindings().is_err(), "rPGP alone would call this key broken");

    let data = b"payload";
    let result = engine::verify_detached(data, &detached(&alice, "", data), &armor_public(&cert), now()).unwrap();
    assert!(good_signer(&result), "{result:?}");
}

#[test]
fn revoked_user_ids_are_left_out() {
    let alice = make(Spec { more_uids: &["Old <old@example.org>"], ..Default::default() });
    let mut cert = alice.to_public_key();
    let index = cert.details.users.iter().position(|u| u.id.as_str() == Some("Old <old@example.org>")).unwrap();
    let mut config = SignatureConfig::from_key(&mut rng(), &alice.primary_key,
                                               SignatureType::CertRevocation).unwrap();
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(alice.primary_key.fingerprint())).unwrap(),
    ];
    let revocation = config
        .sign_certification(&alice.primary_key, &cert.primary_key, &Password::empty(), Tag::UserId,
                            &cert.details.users[index].id)
        .unwrap();
    cert.details.users[index].signatures.push(revocation);
    let keys = engine::inspect_keys(&armor_public(&cert), now()).unwrap();
    assert_eq!(keys[0].user_ids, vec!["Alice <alice@example.org>".to_owned()]);
    assert_eq!(keys[0].validity, Validity::Valid, "a revoked user ID is not a revoked key");
}

/// A key revocation counts even with no issuer subpacket (the issuer is not
/// authenticated, so it is not used to pick which revocations to check).
#[test]
fn a_revoked_key_signs_nothing_valid() {
    let alice = generate("Alice <alice@example.org>", None);
    let mut cert = alice.to_public_key();
    let mut config = SignatureConfig::from_key(&mut rng(), &alice.primary_key,
                                               SignatureType::KeyRevocation).unwrap();
    config.hashed_subpackets =
        vec![Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap()];
    config.unhashed_subpackets = vec![];
    let revocation = config.sign_key(&alice.primary_key, &Password::empty(), &cert.primary_key).unwrap();
    cert.details.revocation_signatures.push(revocation);
    let armored = armor_public(&cert);
    assert_eq!(engine::inspect_keys(&armored, now()).unwrap()[0].validity, Validity::Revoked);
    let neutralized = [b"Revocation certificate:\n:".as_slice(), &armored].concat();
    assert_eq!(engine::inspect_keys(&neutralized, now()), Err(EngineError::Malformed));
    assert_eq!(engine::import_public(&neutralized, now()).err(), Some(EngineError::Malformed));
    let mixed = [public_armor(&alice), neutralized].concat();
    let imported = engine::import_public(&mixed, now()).unwrap();
    assert_eq!(imported.keys.len(), 1);
    assert_eq!(imported.keys[0].validity, Validity::Valid);
    let data = b"payload";
    let result = engine::verify_detached(data, &detached(&alice, "", data), &armored, now()).unwrap();
    assert!(key_not_valid(&result), "{result:?}");

    // The first copy of a key decides: a stale, unrevoked copy after the
    // current one, or the secret key used to decrypt, does not make it Good.
    let sig = detached(&alice, "", data);
    let certs = [armored.clone(), public_armor(&alice)].concat();
    let result = engine::verify_detached(data, &sig, &certs, now()).unwrap();
    assert!(key_not_valid(&result), "{result:?}");
    let msg = encrypt(&alice, Some(&alice), true, b"from the thief");
    let out = engine::decrypt(&msg, &secret_armor(&alice), b"", &armored, now()).unwrap();
    assert!(key_not_valid(&out.signatures), "{:?}", out.signatures);

    // The revoked copy also broken (a self-signature copied onto another
    // user ID): it still decides over the stale copy, never Good.
    let mut broken = cert.clone();
    let mut extra = broken.details.users[0].clone();
    extra.id = pgp::packet::UserId::from_str(Default::default(), "Mallory <m@example.net>").unwrap();
    broken.details.users.push(extra);
    let broken = armor_public(&broken);
    let certs = [broken.clone(), public_armor(&alice)].concat();
    let result = engine::verify_detached(data, &sig, &certs, now()).unwrap();
    assert!(matches!(&result[..], [SignatureResult::KeyUnusable { .. }]), "{result:?}");
    let out = engine::decrypt(&msg, &secret_armor(&alice), b"", &broken, now()).unwrap();
    assert!(matches!(&out.signatures[..], [SignatureResult::KeyUnusable { .. }]), "{:?}", out.signatures);
}

/// Expiry comes from the newest applicable self-signature.
#[test]
fn an_expired_key_signs_nothing_valid() {
    let alice = generate("Alice <alice@example.org>", None);
    let mut cert = alice.to_public_key();
    let original = cert.details.users[0].signatures[0].config().unwrap().clone();
    let binding = retimed(&original, ts(1), vec![SubpacketData::KeyExpirationTime(days(1))])
        .sign_certification(&alice.primary_key, &cert.primary_key, &Password::empty(), Tag::UserId,
                            &cert.details.users[0].id)
        .unwrap();
    cert.details.users[0].signatures.push(binding);
    let armored = armor_public(&cert);
    let data = b"payload";
    let sig = detached(&alice, "", data);
    assert!(good_signer(&engine::verify_detached(data, &sig, &armored, now()).unwrap()));
    assert_eq!(engine::inspect_keys(&armored, later(2)).unwrap()[0].validity, Validity::Expired);
    assert!(key_not_valid(&engine::verify_detached(data, &sig, &armored, later(2)).unwrap()));
}

// MARK: - Signatures

#[test]
fn detached_good_bad_and_unknown() {
    let alice = generate("Alice <alice@example.org>", None);
    let data = b"Content-Type: text/plain\r\n\r\nHello\r\n";
    let sig = detached(&alice, "", data);
    let certs = public_armor(&alice);

    let good = engine::verify_detached(data, &sig, &certs, now()).unwrap();
    assert!(matches!(&good[..], [SignatureResult::Good { signer }]
        if signer.user_ids == ["Alice <alice@example.org>"]));

    let bad = engine::verify_detached(b"Content-Type: text/plain\r\n\r\nHellO\r\n", &sig, &certs, now()).unwrap();
    assert_eq!(bad, vec![SignatureResult::Bad]);

    let other = public_armor(&generate("Mallory <mallory@example.net>", None));
    let unknown = engine::verify_detached(data, &sig, &other, now()).unwrap();
    assert!(matches!(&unknown[..], [SignatureResult::UnknownKey { key_id }] if !key_id.is_empty()));

    let none = engine::verify_detached(data, &sig, b"", now()).unwrap();
    assert!(matches!(&none[..], [SignatureResult::UnknownKey { .. }]));
}

/// A text-mode signature hashes the text with CRLF line endings.
#[test]
fn text_signature_over_canonical_text() {
    let alice = generate("Alice <alice@example.org>", None);
    let sig = DetachedSignature::sign_text_data(&mut rng(), &alice.primary_key, &Password::empty(),
                                                HashAlgorithm::Sha256, &b"line one\nline two\n"[..])
        .unwrap()
        .to_armored_bytes(ArmorOptions::default())
        .unwrap();
    let result = engine::verify_detached(b"line one\r\nline two\r\n", &sig, &public_armor(&alice), now()).unwrap();
    assert!(good_signer(&result), "{result:?}");
}

/// SHA-1 data signatures read as unsupported, not good. rPGP itself refuses
/// SHA-1 with EdDSA and ECDSA, so the case to cover is RSA.
#[test]
fn weak_hashes_are_unsupported() {
    let dave = make(Spec { uid: "Dave <dave@example.net>", primary: KeyType::Rsa(2048),
                           encryption: KeyType::Rsa(2048), ..Default::default() });
    let data = b"payload";
    let certs = public_armor(&dave);
    let sha1 = detached_with(&dave, "", data, HashAlgorithm::Sha1);
    assert_eq!(engine::verify_detached(data, &sha1, &certs, now()).unwrap(),
               vec![SignatureResult::Unsupported]);
    let sha256 = detached_with(&dave, "", data, HashAlgorithm::Sha256);
    assert!(good_signer(&engine::verify_detached(data, &sha256, &certs, now()).unwrap()));
}

/// Signs like the wrapped ECDSA key but accepts a digest shorter than the
/// curve, which rPGP refuses: leading zeros leave the signed integer as is.
#[derive(Debug)]
struct ShortHash<'a>(&'a pgp::packet::SecretKey);

impl KeyDetails for ShortHash<'_> {
    fn version(&self) -> pgp::types::KeyVersion { self.0.version() }
    fn legacy_key_id(&self) -> pgp::types::KeyId { self.0.legacy_key_id() }
    fn fingerprint(&self) -> pgp::types::Fingerprint { self.0.fingerprint() }
    fn algorithm(&self) -> pgp::crypto::public_key::PublicKeyAlgorithm { self.0.algorithm() }
    fn created_at(&self) -> Timestamp { self.0.created_at() }
    fn legacy_v3_expiration_days(&self) -> Option<u16> { None }
    fn public_params(&self) -> &pgp::types::PublicParams { self.0.public_params() }
}

impl pgp::types::SigningKey for ShortHash<'_> {
    fn hash_alg(&self) -> HashAlgorithm { HashAlgorithm::Sha256 }
    fn sign(&self, pw: &Password, _: HashAlgorithm, digest: &[u8])
            -> pgp::errors::Result<pgp::types::SignatureBytes> {
        let padded = [vec![0; 48 - digest.len()], digest.to_vec()].concat();
        self.0.sign(pw, HashAlgorithm::Sha384, &padded)
    }
}

/// An ECDSA hash shorter than the curve is refused (rPGP since 0.23,
/// RFC 9580 §5.2.3.2): the data signature is unsupported, like one with
/// SHA-1, and the certificate broken. Altered data with a hash that is long
/// enough stays bad.
#[test]
fn an_ecdsa_hash_shorter_than_the_curve_is_refused() {
    let key = make(Spec { primary: KeyType::ECDSA(ECCCurve::P384), hash: HashAlgorithm::Sha384,
                          ..Default::default() });
    let data = b"payload";
    let base = DetachedSignature::sign_binary_data(&mut rng(), &key.primary_key, &Password::empty(),
                                                   HashAlgorithm::Sha384, &data[..]).unwrap();
    for (hash, good) in [(HashAlgorithm::Sha384, true), (HashAlgorithm::Sha256, false)] {
        let mut config = base.signature.config().unwrap().clone();
        config.hash_alg = hash;
        let sig = armor_sig(config.sign(&ShortHash(&key.primary_key), &Password::empty(), &data[..]).unwrap());
        let result = engine::verify_detached(data, &sig, &public_armor(&key), now()).unwrap();
        assert_eq!(good_signer(&result), good, "{hash:?}");
        assert_eq!(result == [SignatureResult::Unsupported], !good, "{hash:?}");
        let altered = engine::verify_detached(b"altered", &sig, &public_armor(&key), now()).unwrap();
        assert_eq!(altered, [if good { SignatureResult::Bad } else { SignatureResult::Unsupported }], "{hash:?}");

        // A revocation counts only if it verifies.
        let mut revoked = key.to_public_key();
        let mut config = SignatureConfig::from_key(&mut rng(), &key.primary_key, SignatureType::KeyRevocation).unwrap();
        config.hash_alg = hash;
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(ts(0))).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(key.primary_key.fingerprint())).unwrap()];
        revoked.details.revocation_signatures.push(
            config.sign_key(&ShortHash(&key.primary_key), &Password::empty(), &revoked.primary_key).unwrap());
        assert_eq!(engine::inspect_keys(&armor_public(&revoked), now()).unwrap()[0].validity,
                   if good { Validity::Revoked } else { Validity::Valid }, "{hash:?}");

        let mut cert = key.to_public_key();
        let user = &mut cert.details.users[0];
        let mut config = user.signatures[0].config().unwrap().clone();
        config.hash_alg = hash;
        user.signatures = vec![config.sign_certification(&ShortHash(&key.primary_key), &cert.primary_key,
            &Password::empty(), Tag::UserId, &user.id).unwrap()];
        assert_eq!(engine::inspect_keys(&armor_public(&cert), now()).unwrap()[0].validity,
                   if good { Validity::Valid } else { Validity::Broken }, "{hash:?}");
        if !good {
            assert_eq!(engine::verify_detached(data, &sig, &armor_public(&cert), now()).unwrap(),
                       [SignatureResult::Unsupported], "short hash, broken key");
        }
        // A sound data signature by that key: not invalid, only unattributed.
        let sig = detached_with(&key, "", data, HashAlgorithm::Sha384);
        let result = engine::verify_detached(data, &sig, &armor_public(&cert), now()).unwrap();
        assert!(if good { good_signer(&result) }
                else { matches!(&result[..], [SignatureResult::KeyUnusable { .. }]) }, "{hash:?}: {result:?}");
    }
}

/// Naming a second key, unauthenticated, whose curve needs a longer hash
/// does not soften the verdict on altered data.
#[test]
fn a_failed_signature_naming_a_longer_curve_stays_bad() {
    let alice = generate("Alice <alice@example.org>", None);
    let bob = make(Spec { uid: "Bob <bob@example.net>", primary: KeyType::ECDSA(ECCCurve::P384),
                          hash: HashAlgorithm::Sha384, ..Default::default() });
    let certs = [public_armor(&alice), public_armor(&bob)].concat();
    let data = b"payload";
    let base = DetachedSignature::sign_binary_data(&mut rng(), &alice.primary_key, &Password::empty(),
                                                   HashAlgorithm::Sha256, &data[..]).unwrap();
    let mut config = base.signature.config().unwrap().clone();
    config.unhashed_subpackets.push(
        Subpacket::regular(SubpacketData::IssuerFingerprint(bob.primary_key.fingerprint())).unwrap());
    let sig = armor_sig(config.sign(&alice.primary_key, &Password::empty(), &data[..]).unwrap());
    assert!(good_signer(&engine::verify_detached(data, &sig, &certs, now()).unwrap()));
    assert_eq!(engine::verify_detached(b"altered", &sig, &certs, now()).unwrap(), vec![SignatureResult::Bad]);
}

#[test]
fn signature_times_are_checked() {
    let alice = generate("Alice <alice@example.org>", None);
    let certs = public_armor(&alice);
    let data = b"payload";
    let base = DetachedSignature::sign_binary_data(&mut rng(), &alice.primary_key, &Password::empty(),
                                                   HashAlgorithm::Sha256, &data[..]).unwrap();
    let config = base.signature.config().unwrap().clone();
    let sign = |config: SignatureConfig| armor_sig(config.sign(&alice.primary_key, &Password::empty(), &data[..]).unwrap());

    let future = sign(retimed(&config, ts(86_400), vec![]));
    assert_eq!(engine::verify_detached(data, &future, &certs, now()).unwrap(), vec![SignatureResult::Bad]);

    let within_skew = sign(retimed(&config, ts(60), vec![]));
    assert!(good_signer(&engine::verify_detached(data, &within_skew, &certs, now()).unwrap()));

    let before_key = sign(retimed(&config, ts(-10 * 86_400), vec![]));
    assert_eq!(engine::verify_detached(data, &before_key, &certs, now()).unwrap(), vec![SignatureResult::Bad]);

    let expiring = sign(retimed(&config, ts(0), vec![SubpacketData::SignatureExpirationTime(days(1))]));
    assert!(good_signer(&engine::verify_detached(data, &expiring, &certs, now()).unwrap()));
    assert!(key_not_valid(&engine::verify_detached(data, &expiring, &certs, later(2)).unwrap()));
}

#[test]
fn the_primary_key_signs_data_only_with_the_sign_flag() {
    let alice = make(Spec { primary_signs: false, signing_subkey: true, ..Default::default() });
    let data = b"payload";
    let result = engine::verify_detached(data, &detached(&alice, "", data), &public_armor(&alice), now()).unwrap();
    assert!(key_not_valid(&result), "{result:?}");
}

fn subkey_sig(key: &SignedSecretKey, data: &[u8]) -> Vec<u8> {
    DetachedSignature::sign_binary_data(&mut rng(), &key.secret_subkeys[1].key, &Password::empty(),
                                        HashAlgorithm::Sha256, data)
        .unwrap()
        .to_armored_bytes(ArmorOptions::default())
        .unwrap()
}

#[test]
fn signing_subkey_good_revoked_and_expired() {
    let alice = make(Spec { signing_subkey: true, ..Default::default() });
    let data = b"payload";
    let sig = subkey_sig(&alice, data);
    assert!(good_signer(&engine::verify_detached(data, &sig, &public_armor(&alice), now()).unwrap()));

    // Revoked subkey: key_not_valid, not unknown_key.
    let mut revoked = alice.to_public_key();
    let mut config = SignatureConfig::from_key(&mut rng(), &alice.primary_key,
                                               SignatureType::SubkeyRevocation).unwrap();
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(alice.primary_key.fingerprint())).unwrap(),
    ];
    let revocation = config
        .sign_subkey_binding(&alice.primary_key, &revoked.primary_key, &Password::empty(),
                             &revoked.public_subkeys[1].key)
        .unwrap();
    revoked.public_subkeys[1].signatures.push(revocation.clone());
    let result = engine::verify_detached(data, &sig, &armor_public(&revoked), now()).unwrap();
    assert!(key_not_valid(&result), "{result:?}");
    // The same subkey listed twice, revoked only in the second listing.
    let mut listed_twice = alice.to_public_key();
    let mut second = listed_twice.public_subkeys[1].clone();
    second.signatures.push(revocation);
    listed_twice.public_subkeys.push(second);
    let result = engine::verify_detached(data, &sig, &armor_public(&listed_twice), now()).unwrap();
    assert!(key_not_valid(&result), "{result:?}");

    // Expired subkey: a newer binding with an expiry.
    let mut expiring = alice.to_public_key();
    let original = expiring.public_subkeys[1].signatures[0].config().unwrap().clone();
    let binding = retimed(&original, ts(1), vec![SubpacketData::KeyExpirationTime(days(1))])
        .sign_subkey_binding(&alice.primary_key, &expiring.primary_key, &Password::empty(),
                             &expiring.public_subkeys[1].key)
        .unwrap();
    expiring.public_subkeys[1].signatures.push(binding);
    let armored = armor_public(&expiring);
    assert!(good_signer(&engine::verify_detached(data, &sig, &armored, now()).unwrap()));
    assert!(key_not_valid(&engine::verify_detached(data, &sig, &armored, later(2)).unwrap()));
}

#[test]
fn signature_count_is_capped_and_duplicates_removed() {
    let alice = generate("Alice <alice@example.org>", None);
    let certs = public_armor(&alice);
    let data = b"payload";
    let one = detached(&alice, "", data);
    let twice = [one.clone(), one.clone()].concat();
    assert_eq!(engine::verify_detached(data, &twice, &certs, now()).unwrap().len(), 1);

    let many: Vec<u8> = (0..17u8).flat_map(|i| detached(&alice, "", &[i])).collect();
    assert_eq!(engine::verify_detached(data, &many, &certs, now()), Err(EngineError::Malformed));
}

#[test]
fn malformed_inputs_are_errors_not_panics() {
    let alice = generate("Alice <alice@example.org>", None);
    let certs = public_armor(&alice);
    for garbage in [&b""[..], b"-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n",
                    b"\x89\x01\x02", b"plain text"] {
        assert_eq!(engine::verify_detached(b"data", garbage, &certs, now()), Err(EngineError::Malformed));
        assert!(engine::decrypt(garbage, &secret_armor(&alice), b"", b"", now()).is_err());
        assert!(engine::verify_cleartext(garbage, &certs, now()).is_err());
    }
    assert_eq!(engine::verify_detached(b"data", &detached(&alice, "", b"data"), b"junk", now()),
               Err(EngineError::Malformed));
    let huge = vec![b'a'; engine::MAX_INPUT + 1];
    assert_eq!(engine::verify_detached(&huge, b"x", &certs, now()), Err(EngineError::TooLarge));
}

#[test]
fn cleartext_signed_text_is_what_was_signed() {
    let alice = generate("Alice <alice@example.org>", None);
    let msg = CleartextSignedMessage::sign(&mut rng(), "Hello\n- dashes\n", &alice.primary_key,
                                           &Password::empty())
        .unwrap()
        .to_armored_bytes(ArmorOptions::default())
        .unwrap();
    let result = engine::verify_cleartext(&msg, &public_armor(&alice), now()).unwrap();
    assert!(good_signer(&result.signatures));
    assert_eq!(String::from_utf8(result.signed_text).unwrap(), "Hello\r\n- dashes\r\n");
}

/// Ed448 and X448 rely on unaudited crates (ed448-goldilocks, x448): refused.
#[test]
fn ed448_and_x448_are_unsupported() {
    let carol = make(Spec { uid: "Carol <carol@example.net>", primary: KeyType::Ed448,
                            encryption: KeyType::X448, hash: HashAlgorithm::Sha512,
                            ..Default::default() });
    let armored = public_armor(&carol);
    assert_eq!(engine::inspect_keys(&armored, now()).unwrap()[0].validity, Validity::Unsupported);
    assert_eq!(engine::import_public(&armored, now()).map(|_| ()), Err(EngineError::Malformed));
    assert_eq!(engine::import_secret(&secret_armor(&carol), now()).map(|_| ()), Err(EngineError::NoSecretKey));
    let data = b"payload";
    let result = engine::verify_detached(data, &detached_with(&carol, "", data, HashAlgorithm::Sha512),
                                         &armored, now()).unwrap();
    assert_eq!(result, vec![SignatureResult::Unsupported]);
    let msg = encrypt(&carol, None, true, b"secret");
    assert_eq!(engine::decrypt(&msg, &secret_armor(&carol), b"", b"", now()).map(|_| ()),
               Err(EngineError::Unsupported));

    // A supported primary matches an anonymous recipient; the X448 subkey is
    // still not used, whether the message names it or not.
    let dan = make(Spec { uid: "Dan <dan@example.net>", encryption: KeyType::X448, ..Default::default() });
    let eve = generate("Eve <eve@example.net>", None);
    for msg in [encrypt(&dan, None, true, b"secret"), hidden_for(&dan), named_and_hidden_for(Some(&dan), &eve)] {
        assert_eq!(engine::decrypt(&msg, &secret_armor(&dan), b"", b"", now()).map(|_| ()),
                   Err(EngineError::Unsupported));
    }
    let keys = [secret_armor(&dan), secret_armor(&eve)].concat();
    assert_eq!(engine::decrypt(&hidden_for(&eve), &keys, b"", b"", now()).unwrap().plaintext.as_slice(), b"hidden");
}

// MARK: - Decryption

fn encrypt(to: &SignedSecretKey, signer: Option<&SignedSecretKey>, v2: bool, plaintext: &[u8]) -> Vec<u8> {
    encrypt_with(to, signer, v2, plaintext, None, true)
}

/// SEIPD v2 (AES-256, OCB) to the first subkey of each of `to`.
fn encrypt_to(to: &[&SignedPublicKey], plaintext: &[u8]) -> Vec<u8> {
    let mut rng = rng();
    let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec())
        .seipd_v2(&mut rng, SymmetricKeyAlgorithm::AES256, pgp::crypto::aead::AeadAlgorithm::Ocb,
                  pgp::crypto::aead::ChunkSize::default());
    for key in to {
        builder.encrypt_to_key(&mut rng, &key.public_subkeys[0]).unwrap();
    }
    builder.to_vec(&mut rng).unwrap()
}

fn encrypt_with(to: &SignedSecretKey, signer: Option<&SignedSecretKey>, v2: bool, plaintext: &[u8],
                compression: Option<CompressionAlgorithm>, armored: bool) -> Vec<u8> {
    let mut rng = rng();
    let public = to.to_public_key();
    let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec());
    if let Some(c) = compression {
        builder.compression(c);
    }
    macro_rules! finish {
        ($b:expr) => {{
            let mut b = $b;
            b.encrypt_to_key(&mut rng, &public.public_subkeys[0]).unwrap();
            if let Some(s) = signer {
                b.sign(&s.primary_key, Password::empty(), HashAlgorithm::Sha256);
            }
            if armored {
                b.to_armored_string(&mut rng, ArmorOptions::default()).unwrap().into_bytes()
            } else {
                b.to_vec(&mut rng).unwrap()
            }
        }};
    }
    if v2 {
        finish!(builder.seipd_v2(&mut rng, SymmetricKeyAlgorithm::AES256,
                                 pgp::crypto::aead::AeadAlgorithm::Ocb,
                                 pgp::crypto::aead::ChunkSize::default()))
    } else {
        finish!(builder.seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256))
    }
}

#[test]
fn decrypt_round_trips_with_integrity_and_inner_signature() {
    let alice = generate("Alice <alice@example.org>", None);
    let bob = generate("Bob <bob@example.net>", None);
    for v2 in [false, true] {
        let msg = encrypt(&bob, Some(&alice), v2, b"secret text");
        let out = engine::decrypt(&msg, &secret_armor(&bob), b"", &public_armor(&alice), now()).unwrap();
        assert_eq!(out.plaintext.as_slice(), b"secret text");
        assert!(out.integrity_protected);
        assert!(matches!(&out.signatures[..], [SignatureResult::Good { signer }]
            if signer.user_ids == ["Alice <alice@example.org>"]), "v2={v2}: {:?}", out.signatures);

        let out = engine::decrypt(&msg, &secret_armor(&bob), b"", b"", now()).unwrap();
        assert!(matches!(&out.signatures[..], [SignatureResult::UnknownKey { .. }]));
    }
}

/// Compressed and signed-then-compressed content comes back as the
/// original text, not as compressed bytes.
#[test]
fn compressed_content_is_decompressed() {
    let alice = generate("Alice <alice@example.org>", None);
    let bob = generate("Bob <bob@example.net>", None);
    let text = b"compress me ".repeat(100);
    for signer in [None, Some(&alice)] {
        let msg = encrypt_with(&bob, signer, true, &text, Some(CompressionAlgorithm::ZLIB), true);
        let out = engine::decrypt(&msg, &secret_armor(&bob), b"", &public_armor(&alice), now()).unwrap();
        assert_eq!(out.plaintext.as_slice(), &text[..], "signed: {}", signer.is_some());
    }
}

#[test]
fn a_compression_bomb_stops_at_the_limit() {
    let bob = generate("Bob <bob@example.net>", None);
    let zeros = vec![0u8; engine::MAX_PLAINTEXT as usize + 1024];
    let msg = encrypt_with(&bob, None, true, &zeros, Some(CompressionAlgorithm::ZLIB), false);
    assert!(msg.len() < 1024 * 1024, "the ciphertext is small: {}", msg.len());
    assert_eq!(engine::decrypt(&msg, &secret_armor(&bob), b"", b"", now()).map(|_| ()),
               Err(EngineError::TooLarge));
}

#[test]
fn decrypt_errors() {
    let bob = generate("Bob <bob@example.net>", None);
    let eve = generate("Eve <eve@example.net>", None);
    let msg = encrypt(&bob, None, true, b"secret");
    assert_eq!(engine::decrypt(&msg, &secret_armor(&eve), b"", b"", now()).map(|_| ()),
               Err(EngineError::NoSecretKey));
    assert_eq!(engine::decrypt(&msg, &public_armor(&bob), b"", b"", now()).map(|_| ()),
               Err(EngineError::NoSecretKey), "a public key cannot decrypt");

    let locked = generate("Carol <carol@example.net>", Some("correct horse"));
    let msg = encrypt(&locked, None, true, b"secret");
    for pw in [&b"wrong"[..], b""] {
        assert_eq!(engine::decrypt(&msg, &secret_armor(&locked), pw, b"", now()).map(|_| ()),
                   Err(EngineError::PassphraseRequired));
    }
    let right = engine::decrypt(&msg, &secret_armor(&locked), b"correct horse", b"", now()).unwrap();
    assert_eq!(right.plaintext.as_slice(), b"secret");
}

/// A message to an anonymous recipient (wildcard key ID).
fn hidden_for(to: &SignedSecretKey) -> Vec<u8> {
    named_and_hidden_for(None, to)
}

/// The same, after a recipient named by key ID.
fn named_and_hidden_for(named: Option<&SignedSecretKey>, to: &SignedSecretKey) -> Vec<u8> {
    let mut rng = rng();
    let mut builder = MessageBuilder::from_bytes("", &b"hidden"[..])
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    if let Some(key) = named {
        builder.encrypt_to_key(&mut rng, &key.to_public_key().public_subkeys[0]).unwrap();
    }
    builder.encrypt_to_key_anonymous(&mut rng, &to.to_public_key().public_subkeys[0]).unwrap();
    builder.to_vec(&mut rng).unwrap()
}

/// An anonymous recipient matches every key. If it is somebody else, the
/// message is not for us: neither a wrong passphrase nor a damaged message.
#[test]
fn an_anonymous_recipient_that_is_not_us_is_no_secret_key() {
    let locked = generate("Carol <carol@example.net>", Some("pw"));
    let open = generate("Bob <bob@example.net>", None);
    let ours = hidden_for(&locked);
    assert_eq!(engine::decrypt(&ours, &secret_armor(&locked), b"pw", b"", now()).unwrap().plaintext.as_slice(),
               b"hidden");
    let eve = generate("Eve <eve@example.net>", None);
    let other = hidden_for(&eve);
    for (key, pw, verdict) in [(&locked, "pw", EngineError::NoSecretKey), (&open, "", EngineError::NoSecretKey),
                               (&locked, "wrong", EngineError::PassphraseRequired)] {
        assert_eq!(engine::decrypt(&other, &secret_armor(key), pw.as_bytes(), b"", now()).map(|_| ()),
                   Err(verdict), "passphrase {pw:?}");
    }
    // A message that also names us is for us: a damaged session key (the
    // last octet of the first packet, after a two-octet header) says so.
    let mut both = named_and_hidden_for(Some(&open), &eve);
    let decrypt = |msg: &[u8]| engine::decrypt(msg, &secret_armor(&open), b"", b"", now()).map(|_| ());
    assert_eq!(decrypt(&both), Ok(()));
    let last = 1 + usize::from(both[1]);
    both[last] ^= 0x01;
    assert_eq!(decrypt(&both), Err(EngineError::Malformed));
}

/// Secret keys under S2K usage 255 (malleable CFB) or legacy CFB never
/// unlock for decryption: `policy_violation`, whatever the passphrase, and
/// they do not stop another key from decrypting. rPGP cannot make such
/// keys, so a usage-254 key is relabelled; the refusal comes before unlock.
#[test]
fn malleable_and_legacy_cfb_keys_do_not_decrypt() {
    use pgp::packet::{SecretKey, SecretSubkey};
    use pgp::types::{EncryptedSecretParams, S2kParams, SecretParams, StringToKey};
    let pw = Password::from("correct horse");
    let mut bob = generate("Bob <bob@example.net>", None);
    let cfb = S2kParams::Cfb {
        sym_alg: SymmetricKeyAlgorithm::AES256,
        s2k: StringToKey::IteratedAndSalted { hash_alg: HashAlgorithm::Sha256, salt: [1; 8], count: 96 },
        iv: vec![2; 16].into(),
    };
    bob.primary_key.set_password_with_s2k(&pw, cfb.clone()).unwrap();
    for sub in &mut bob.secret_subkeys {
        sub.key.set_password_with_s2k(&pw, cfb.clone()).unwrap();
    }
    let msg = encrypt(&bob, None, true, b"secret");
    let ok = engine::decrypt(&msg, &secret_armor(&bob), b"correct horse", b"", now()).unwrap();
    assert_eq!(ok.plaintext.as_slice(), b"secret", "usage 254 decrypts");

    let relabel = |params: &SecretParams, malleable: bool| {
        let SecretParams::Encrypted(e) = params else { panic!("protected") };
        let S2kParams::Cfb { sym_alg, s2k, iv } = e.string_to_key_params().clone() else { panic!("CFB") };
        let weak = if malleable { S2kParams::MalleableCfb { sym_alg, s2k, iv } }
                   else { S2kParams::LegacyCfb { sym_alg, iv } };
        SecretParams::Encrypted(EncryptedSecretParams::new(e.data().to_vec().into(), weak))
    };
    let eve = generate("Eve <eve@example.net>", None);
    let to_eve = encrypt(&eve, None, true, b"for eve");
    let carol = generate("Carol <carol@example.net>", Some("carol"));
    for malleable in [true, false] {
        let mut key = bob.clone();
        key.primary_key = SecretKey::new(key.primary_key.public_key().clone(),
                                         relabel(key.primary_key.secret_params(), malleable)).unwrap();
        for sub in &mut key.secret_subkeys {
            sub.key = SecretSubkey::new(sub.key.public_key().clone(),
                                        relabel(sub.key.secret_params(), malleable)).unwrap();
        }
        let armored = secret_armor(&key);
        for pw in [&b"correct horse"[..], b"wrong", b""] {
            assert_eq!(engine::decrypt(&msg, &armored, pw, b"", now()).map(|_| ()),
                       Err(EngineError::PolicyViolation), "malleable={malleable}");
        }
        let both = [armored.clone(), secret_armor(&eve)].concat();
        let ok = engine::decrypt(&to_eve, &both, b"", b"", now()).unwrap();
        assert_eq!(ok.plaintext.as_slice(), b"for eve", "malleable={malleable}");

        // One message for the weak key and a locked good one: the good one
        // decrypts, and a wrong passphrase reads as such, not as a refusal.
        let to_both = encrypt_to(&[&key.to_public_key(), &carol.to_public_key()], b"for both");
        let keys = [armored.clone(), secret_armor(&carol)].concat();
        let ok = engine::decrypt(&to_both, &keys, b"carol", b"", now()).unwrap();
        assert_eq!(ok.plaintext.as_slice(), b"for both", "malleable={malleable}");
        assert_eq!(engine::decrypt(&to_both, &keys, b"wrong", b"", now()).map(|_| ()),
                   Err(EngineError::PassphraseRequired), "malleable={malleable}");

        // An anonymous recipient that may be the weak key: still a refusal.
        assert_eq!(engine::decrypt(&hidden_for(&key), &keys, b"carol", b"", now()).map(|_| ()),
                   Err(EngineError::PolicyViolation), "malleable={malleable}");

        // Only a component the message is for counts: a weak primary (not an
        // encryption key) does not stop a good encryption subkey.
        let mut mixed = bob.clone();
        mixed.primary_key = SecretKey::new(mixed.primary_key.public_key().clone(),
                                           relabel(mixed.primary_key.secret_params(), malleable)).unwrap();
        let ok = engine::decrypt(&msg, &secret_armor(&mixed), b"correct horse", b"", now()).unwrap();
        assert_eq!(ok.plaintext.as_slice(), b"secret", "malleable={malleable}");
    }
}

/// A key exported with `gpg --export-secret-subkeys` (the primary kept
/// offline) carries a gnu-dummy stub, written as S2K usage 255 with a private
/// S2K type: it is no protection and must not stop the subkey decrypting.
#[test]
fn gnupg_subkeys_only_export_decrypts() {
    let gpg = Gpg::new();
    gpg.generate("Bob <bob@example.net>");
    let subkeys_only = gpg.run(&["--armor", "--export-secret-subkeys", "bob@example.net"], b"");
    let text = b"to the laptop\n";
    let msg = gpg.encrypt("bob@example.net", &[], text);
    let out = engine::decrypt(&msg, &subkeys_only, b"", b"", now()).unwrap();
    assert_eq!(out.plaintext.as_slice(), text);

    // No passphrase opens a stub, so none is asked for: neither for an
    // anonymous recipient that is somebody else, nor for a stub subkey.
    let other = hidden_for(&generate("Eve <eve@example.net>", None));
    assert_eq!(engine::decrypt(&other, &subkeys_only, b"", b"", now()).map(|_| ()),
               Err(EngineError::NoSecretKey));
    let (mut key, _) = <SignedSecretKey as pgp::composed::Deserializable>::from_armor_single(&subkeys_only[..]).unwrap();
    let stub = key.primary_key.secret_params().clone();
    for sub in &mut key.secret_subkeys {
        sub.key = pgp::packet::SecretSubkey::new(sub.key.public_key().clone(), stub.clone()).unwrap();
    }
    assert_eq!(engine::decrypt(&msg, &secret_armor(&key), b"", b"", now()).map(|_| ()),
               Err(EngineError::NoSecretKey));
}

/// A modified MDC (SEIPD v1) or AEAD tag (v2): an integrity failure, no plaintext.
#[test]
fn tampered_ciphertext_is_an_integrity_failure() {
    let bob = generate("Bob <bob@example.net>", None);
    for v2 in [false, true] {
        let mut binary = encrypt_with(&bob, None, v2, &[b'x'; 4096], None, false);
        let at = binary.len() - 10;
        binary[at] ^= 0x01;
        let out = engine::decrypt(&binary, &secret_armor(&bob), b"", b"", now());
        assert_eq!(out.map(|_| ()), Err(EngineError::NotIntegrityProtected), "v2={v2}");
    }
}

/// SEIPD v2's cipher and AEAD octets are not authenticated before rPGP
/// uses them. An edited one must read as an integrity failure, never as
/// something softer like `unsupported` (Camellia-256 and Twofish have the
/// same key size as AES-256, so they reach the AEAD step; an unknown AEAD
/// octet makes rPGP's nonce set-up fail). A cipher the session key does not
/// fit is `malformed`. With a locked key and the right passphrase the
/// verdicts are the same: none reads as a wrong passphrase.
#[test]
fn an_edited_seipd_v2_header_is_an_integrity_failure() {
    let bob = generate("Bob <bob@example.net>", None);
    let carol = generate("Carol <carol@example.net>", Some("pw"));
    use EngineError::{Malformed, NotIntegrityProtected};
    for ((what, at, value, verdict), (key, pw)) in [
        ("Camellia-256", 1, 13, NotIntegrityProtected), ("Twofish", 1, 10, NotIntegrityProtected),
        ("EAX", 2, 1, NotIntegrityProtected), ("GCM", 2, 3, NotIntegrityProtected),
        ("unknown AEAD", 2, 0x7f, NotIntegrityProtected), ("no AEAD", 2, 0, NotIntegrityProtected),
        ("AES-128", 1, 7, Malformed), ("unknown cipher", 1, 99, Malformed),
    ].into_iter().flat_map(|case| [(case, (&bob, "")), (case, (&carol, "pw"))]) {
        let msg = encrypt_with(key, None, true, b"secret", None, false);
        assert_eq!(packets(&msg)[1].1[..3], [2, 9, 2], "v2, AES-256, OCB");
        let bad: Vec<u8> = packets(&msg).into_iter().flat_map(|(tag, mut body)| {
            if tag == 18 {
                body[at] = value;
            }
            packet(tag, &body)
        }).collect();
        assert_eq!(engine::decrypt(&bad, &secret_armor(key), pw.as_bytes(), b"", now()).map(|_| ()),
                   Err(verdict), "{what}, passphrase {pw:?}");
        if !pw.is_empty() {
            assert_eq!(engine::decrypt(&bad, &secret_armor(key), b"wrong", b"", now()).map(|_| ()),
                       Err(EngineError::PassphraseRequired), "{what}");
        }
    }
}

/// Packets of a binary message: (tag, body), new or old format headers.
fn packets(mut data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while let Some((&first, rest)) = data.split_first() {
        data = rest;
        let (tag, mut body) = if first & 0x40 != 0 {
            let tag = first & 0x3f;
            let mut body = Vec::new();
            loop {
                let (len, partial, used) = match data[0] {
                    l @ 0..=191 => (l as usize, false, 1),
                    l @ 192..=223 => ((((l as usize) - 192) << 8) + data[1] as usize + 192, false, 2),
                    255 => (u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize, false, 5),
                    l => (1usize << (l & 0x1f), true, 1),
                };
                body.extend_from_slice(&data[used..used + len]);
                data = &data[used + len..];
                if !partial {
                    break;
                }
            }
            (tag, body)
        } else {
            let tag = (first >> 2) & 0x0f;
            let (len, used) = match first & 3 {
                0 => (data[0] as usize, 1),
                1 => (u16::from_be_bytes([data[0], data[1]]) as usize, 2),
                2 => (u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize, 4),
                _ => (data.len(), 0),
            };
            let body = data[used..used + len].to_vec();
            data = &data[used + len..];
            (tag, body)
        };
        out.push((tag, std::mem::take(&mut body)));
    }
    out
}

fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xC0 | tag, 255];
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Legacy SED (no integrity protection): refused before decryption.
#[test]
fn a_message_without_integrity_protection_is_refused() {
    let bob = generate("Bob <bob@example.net>", None);
    let seipd = encrypt_with(&bob, None, false, b"secret", None, false);
    let sed: Vec<u8> = packets(&seipd)
        .into_iter()
        .flat_map(|(tag, body)| if tag == 18 { packet(9, &body[1..]) } else { packet(tag, &body) })
        .collect();
    assert_eq!(engine::decrypt(&sed, &secret_armor(&bob), b"", b"", now()).map(|_| ()),
               Err(EngineError::NotIntegrityProtected));
}

// MARK: - GnuPG interoperability

/// A throwaway GnuPG home. A Unix system and GnuPG 2.4.x are required (CI's
/// Ubuntu image has both): without them these tests fail, they are not
/// skipped. The home is short and under /tmp because gpg-agent's socket
/// path has a length limit.
struct Gpg {
    home: std::path::PathBuf,
}

impl Gpg {
    fn new() -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let home = std::path::PathBuf::from(format!(
            "/tmp/dmgpg-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir(&home).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let gpg = Gpg { home };
        let version = String::from_utf8(gpg.run(&["--version"], b"")).unwrap();
        assert!(version.starts_with("gpg (GnuPG) 2.4."), "GnuPG 2.4 is required: {version}");
        gpg
    }

    fn run(&self, args: &[&str], stdin: &[u8]) -> Vec<u8> {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = Command::new("gpg")
            .arg("--homedir").arg(&self.home)
            .args(["--batch", "--no-tty", "--quiet", "--pinentry-mode", "loopback", "--passphrase", "",
                   "--trust-model", "always", "--no-auto-key-locate"])
            .args(args)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn()
            .expect("gpg (GnuPG 2.4) must be installed to run the interoperability tests");
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "gpg {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        out.stdout
    }

    /// A key as GnuPG 2.4 makes it by default (Ed25519 + Cv25519,
    /// advertising AEAD), without a passphrase. Returns (secret, public), armored.
    /// A key whose Ed25519 seed begins with 0x00 is replaced: rPGP refuses
    /// it unprotected (issue #16, tested on its own below).
    fn generate(&self, uid: &str) -> (Vec<u8>, Vec<u8>) {
        loop {
            self.run(&["--quick-generate-key", uid, "default", "default", "never"], b"");
            if mpi(&ed25519_secret(&self.run(&["--export-secret-keys", uid], b"")).1).1[0] != 0 {
                return (self.run(&["--armor", "--export-secret-keys", uid], b""),
                        self.run(&["--armor", "--export", uid], b""));
            }
            self.run(&["--yes", "--delete-secret-and-public-key", &gpg_fingerprint(self, uid)], b"");
        }
    }

    /// `gpg --encrypt` (binary) to `to`, with extra options.
    fn encrypt(&self, to: &str, options: &[&str], plaintext: &[u8]) -> Vec<u8> {
        let mut args = vec!["--encrypt", "--recipient", to];
        args.extend_from_slice(options);
        self.run(&args, plaintext)
    }
}

impl Drop for Gpg {
    fn drop(&mut self) {
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir").arg(&self.home).args(["--kill", "all"])
            .output();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn tags(binary: &[u8]) -> Vec<u8> {
    packets(binary).into_iter().map(|(tag, _)| tag).collect()
}

/// The message with the body of its OCB Encrypted Data packet (type 20)
/// changed by `edit`, re-framed with a fixed length.
fn edit_ocb(binary: &[u8], edit: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
    packets(binary)
        .into_iter()
        .flat_map(|(tag, mut body)| {
            if tag == 20 {
                edit(&mut body);
            }
            packet(tag, &body)
        })
        .collect()
}

/// Size of the header of a type 20 body: version, cipher, mode, chunk
/// size, then OCB's 15-octet IV.
const OCB_HEADER: usize = 4 + 15;
const TAG: usize = 16;

/// What GnuPG 2.4 sends by default to a key it generated: AES-256 OCB in
/// packet type 20, compressed and signed. It decrypts, and the inner
/// signature verifies.
#[test]
fn gnupg_ocb_message_decrypts() {
    let gpg = Gpg::new();
    let (bob_secret, _) = gpg.generate("Bob <bob@example.net>");
    let (_, alice_public) = gpg.generate("Alice <alice@example.org>");
    let text = b"Ciao Bob, from GnuPG 2.4\n";
    for armored in [false, true] {
        let mut options = vec!["--sign", "--local-user", "alice@example.org"];
        if armored {
            options.push("--armor");
        }
        let msg = gpg.encrypt("bob@example.net", &options, text);
        if !armored {
            assert_eq!(tags(&msg), [1, 20], "GnuPG chose packet type 20");
            assert_eq!(&packets(&msg)[1].1[..3], [1, 9, 2], "v1, AES-256, OCB");
        }
        let out = engine::decrypt(&msg, &bob_secret, b"", &alice_public, now()).unwrap();
        assert_eq!(out.plaintext.as_slice(), text);
        assert!(out.integrity_protected);
        assert!(matches!(&out.signatures[..], [SignatureResult::Good { signer }]
            if signer.user_ids == ["Alice <alice@example.org>"]), "{:?}", out.signatures);
    }
}

/// Several small chunks (GnuPG's `--chunk-size 10`: 1 KiB), so every
/// boundary is near.
fn chunked_ocb(gpg: &Gpg, options: &[&str], plaintext: &[u8]) -> Vec<u8> {
    let mut all = vec!["--chunk-size", "10"];
    all.extend_from_slice(options);
    let msg = gpg.encrypt("bob@example.net", &all, plaintext);
    assert_eq!(tags(&msg), [1, 20]);
    assert_eq!(packets(&msg)[1].1[3], 4, "1 KiB chunks");
    msg
}

/// Every octet of the type 20 body flipped, and the body cut at every
/// length (with and without the final tag put back): never plaintext,
/// not even the chunks that authenticated. Past the version, cipher and
/// mode octets everything is authenticated (chunk size and IV through the
/// nonce and associated data), so a flip there is an integrity failure.
/// Four shapes: plain, signed, signed and compressed, and one whose
/// encrypted data fills its chunks exactly (no partial last chunk).
#[test]
fn gnupg_ocb_tampering_and_truncation_release_nothing() {
    let gpg = Gpg::new();
    let (bob, _) = gpg.generate("Bob <bob@example.net>");
    let decrypt = |m: &[u8]| engine::decrypt(m, &bob, b"", b"", now());
    let text = vec![b'x'; 2500];
    let plain = ["--compress-algo", "none"];
    let signed = ["--compress-algo", "none", "--sign", "--local-user", "bob@example.net"];
    let compressed = ["--sign", "--local-user", "bob@example.net"];
    let chunk = 1024 + TAG;
    // The encrypted data is the literal packet, a few octets longer than the
    // text: find a text length that makes it exactly two chunks.
    let exact = (2000..2048)
        .map(|n| chunked_ocb(&gpg, &plain, &vec![b'e'; n]))
        .find(|m| (packets(m)[1].1.len() - OCB_HEADER - TAG).is_multiple_of(chunk))
        .expect("a text length that fills two chunks exactly");
    let shapes = [
        ("plain", chunked_ocb(&gpg, &plain, &text)),
        ("signed", chunked_ocb(&gpg, &signed, &text)),
        ("signed and compressed", chunked_ocb(&gpg, &compressed, &[b"compressible ".repeat(400), text.clone()].concat())),
        ("exact chunks", exact),
    ];
    for (shape, msg) in &shapes {
        assert!(decrypt(msg).is_ok(), "{shape}: the untouched message decrypts");
        let body = &packets(msg)[1].1;
        let body_len = body.len();
        let final_tag = body[body_len - TAG..].to_vec();
        for at in 0..body_len {
            let out = decrypt(&edit_ocb(msg, |b| b[at] ^= 0x01)).map(|_| ());
            if at >= 4 {
                assert_eq!(out, Err(EngineError::NotIntegrityProtected), "{shape}: flip at {at} of {body_len}");
            } else {
                assert!(out.is_err(), "{shape}: flip at {at}");
            }
        }
        for keep in 0..body_len {
            let out = decrypt(&edit_ocb(msg, |b| b.truncate(keep)));
            assert!(out.is_err(), "{shape}: cut to {keep} of {body_len}");
            if keep < body_len - TAG {
                let out = decrypt(&edit_ocb(msg, |b| {
                    b.truncate(keep);
                    b.extend_from_slice(&final_tag);
                }));
                assert!(out.is_err(), "{shape}: cut to {keep} of {body_len}, final tag put back");
            }
        }
    }

    // The same octets as an armored message: same outcome.
    let (_, msg) = &shapes[0];
    let armored = gpg.run(&["--enarmor"], &edit_ocb(msg, |b| b[OCB_HEADER + 100] ^= 0x40));
    assert_eq!(decrypt(&armored).map(|_| ()), Err(EngineError::NotIntegrityProtected));
}

/// Well-formed type 20 messages with a cipher rPGP has no OCB for
/// (Camellia, Twofish) are `unsupported`. GnuPG's EAX mode
/// (mode octet 1, which GnuPG 2.4 no longer emits) is refused by rPGP's
/// parser with an untyped error, so it reads `malformed`.
#[test]
fn gnupg_ocb_with_other_ciphers_or_eax_is_refused() {
    let gpg = Gpg::new();
    let (bob, _) = gpg.generate("Bob <bob@example.net>");
    for (cipher, id) in [("CAMELLIA256", 13), ("TWOFISH", 10)] {
        let msg = gpg.encrypt("bob@example.net", &["--cipher-algo", cipher], b"secret");
        assert_eq!(tags(&msg), [1, 20], "{cipher}");
        assert_eq!(packets(&msg)[1].1[1], id, "{cipher}");
        assert_eq!(engine::decrypt(&msg, &bob, b"", b"", now()).map(|_| ()),
                   Err(EngineError::Unsupported), "{cipher}");
    }
    // BZip2: rPGP is built without it and reports that with an untyped I/O
    // error, so it reads `malformed` (a known limit, in the README).
    let msg = gpg.encrypt("bob@example.net", &["--compress-algo", "bzip2"], &[b'z'; 1000]);
    assert_eq!(engine::decrypt(&msg, &bob, b"", b"", now()).map(|_| ()), Err(EngineError::Malformed));

    let msg = gpg.encrypt("bob@example.net", &[], b"secret");
    let eax = edit_ocb(&msg, |b| b[2] = 1);
    assert_eq!(engine::decrypt(&eax, &bob, b"", b"", now()).map(|_| ()), Err(EngineError::Malformed));
}

/// GnuPG to a key that does not advertise its AEAD format (one made by
/// rPGP): SEIPD v1 with an MDC, as before.
#[test]
fn gnupg_seipd_v1_message_decrypts_as_before() {
    let gpg = Gpg::new();
    let bob = generate("Bob <bob@example.net>", None);
    gpg.run(&["--import"], &public_armor(&bob));
    let msg = gpg.encrypt("bob@example.net", &["--compress-algo", "none"], &[b'y'; 3000]);
    assert_eq!(tags(&msg), [1, 18]);
    let out = engine::decrypt(&msg, &secret_armor(&bob), b"", b"", now()).unwrap();
    assert_eq!(out.plaintext.as_slice(), &[b'y'; 3000][..]);
    let bad = packets(&msg).into_iter().flat_map(|(tag, mut body)| {
        if tag == 18 { body[100] ^= 0x01; }
        packet(tag, &body)
    }).collect::<Vec<u8>>();
    assert_eq!(engine::decrypt(&bad, &secret_armor(&bob), b"", b"", now()).map(|_| ()),
               Err(EngineError::NotIntegrityProtected));
}

#[test]
fn detached_packet_limit_is_identical_for_binary_and_armor() {
    use pgp::{composed::Deserializable, ser::Serialize};
    let alice = generate("Alice <alice@example.org>", None);
    let certs = public_armor(&alice);
    let one = DetachedSignature::from_armor_single(detached(&alice, "", b"payload").as_slice())
        .unwrap()
        .0;
    let other = DetachedSignature::from_armor_single(detached(&alice, "", b"other").as_slice())
        .unwrap()
        .0;
    let armor = |sigs: &[DetachedSignature]| {
        let mut bytes = Vec::new();
        pgp::armor::write(
            &sigs,
            pgp::armor::BlockType::Signature,
            &mut bytes,
            None,
            false,
        )
        .unwrap();
        bytes
    };
    let duplicates = vec![one.clone(); engine::MAX_SIGNATURES * 4];
    let blocks = one.to_armored_bytes(ArmorOptions::default()).unwrap();
    for accepted in [
        duplicates.to_bytes().unwrap(),
        armor(&duplicates),
        blocks.repeat(64),
    ] {
        assert!(good_signer(
            &engine::verify_detached(b"payload", &accepted, &certs, now()).unwrap()
        ));
    }
    let mut excess = duplicates.clone();
    excess.push(other.clone());
    for rejected in [
        excess.to_bytes().unwrap(),
        armor(&excess),
        [armor(&duplicates), armor(std::slice::from_ref(&other))].concat(),
        [blocks.repeat(64), armor(&[other])].concat(),
    ] {
        assert_eq!(
            engine::verify_detached(b"payload", &rejected, &certs, now()),
            Err(EngineError::Malformed)
        );
    }
}

#[test]
fn cleartext_distinct_signature_limit_preserves_duplicate_handling() {
    let alice = generate("Alice <alice@example.org>", None);
    let certs = public_armor(&alice);
    let one = CleartextSignedMessage::sign(
        &mut rng(),
        "payload",
        &alice.primary_key,
        &Password::empty(),
    )
    .unwrap();
    let config = one.signatures()[0].config().unwrap().clone();
    let signatures: Vec<_> = (0..17)
        .map(|i| {
            let config = retimed(&config, ts(i), vec![]);
            config
                .sign(&alice.primary_key, &Password::empty(), &b"payload"[..])
                .unwrap()
        })
        .collect();
    let message = |signatures| {
        CleartextSignedMessage::new_many("payload", |_| Ok(signatures))
            .unwrap()
            .to_armored_bytes(ArmorOptions::default())
            .unwrap()
    };
    assert!(good_signer(
        &engine::verify_cleartext(
            &message(vec![one.signatures()[0].clone(); 100]),
            &certs,
            now()
        )
        .unwrap()
        .signatures
    ));
    assert_eq!(
        engine::verify_cleartext(&message(signatures), &certs, now()),
        Err(EngineError::Malformed)
    );
}

// MARK: - Signing authority (audit 2026-11-29, security leads)

/// `config` re-issued by `issuer`: no back-signature, no issuer subpackets.
fn reissued(config: &SignatureConfig, issuer: &SignedSecretKey) -> SignatureConfig {
    let mut c = config.clone();
    for list in [&mut c.hashed_subpackets, &mut c.unhashed_subpackets] {
        list.retain(|p| !matches!(p.data, SubpacketData::EmbeddedSignature(_)
            | SubpacketData::IssuerFingerprint(_) | SubpacketData::IssuerKeyId(_)));
    }
    c.hashed_subpackets.push(
        Subpacket::regular(SubpacketData::IssuerFingerprint(issuer.primary_key.fingerprint())).unwrap());
    c
}

/// Bob binds Alice's public signing subkey to himself. Without the
/// subkey's back-signature, Alice's signatures must not count as Bob's.
#[test]
fn a_signing_subkey_without_a_back_signature_signs_for_nobody() {
    let alice = make(Spec { signing_subkey: true, ..Default::default() });
    let bob = generate("Bob <bob@example.net>", None);
    let data = b"payload";
    let sig = subkey_sig(&alice, data);
    let alice_sub = alice.to_public_key().public_subkeys[1].clone();
    let mut fake = bob.to_public_key();
    let binding = reissued(alice_sub.signatures[0].config().unwrap(), &bob)
        .sign_subkey_binding(&bob.primary_key, &fake.primary_key, &Password::empty(), &alice_sub.key)
        .unwrap();
    fake.public_subkeys.push(pgp::composed::SignedPublicSubKey::new(alice_sub.key.clone(), vec![binding]));
    let result = engine::verify_detached(data, &sig, &armor_public(&fake), now()).unwrap();
    assert!(!matches!(&result[..], [SignatureResult::Good { .. } | SignatureResult::KeyNotValid { .. }]),
            "{result:?}");
    // Control: Alice's own certificate still verifies.
    assert!(good_signer(&engine::verify_detached(data, &sig, &public_armor(&alice), now()).unwrap()));
}

/// A subkey binding whose signature has expired, or is not yet valid, no
/// longer grants signing.
#[test]
fn an_expired_or_future_subkey_binding_does_not_grant_signing() {
    let alice = make(Spec { signing_subkey: true, ..Default::default() });
    let data = b"payload";
    let sig = subkey_sig(&alice, data);
    let with_binding = |created: Timestamp, extra: Vec<SubpacketData>, keep: bool| {
        let mut cert = alice.to_public_key();
        let original = cert.public_subkeys[1].signatures[0].config().unwrap().clone();
        let binding = retimed(&original, created, extra)
            .sign_subkey_binding(&alice.primary_key, &cert.primary_key, &Password::empty(),
                                 &cert.public_subkeys[1].key)
            .unwrap();
        if !keep {
            cert.public_subkeys[1].signatures.clear();
        }
        cert.public_subkeys[1].signatures.push(binding);
        armor_public(&cert)
    };
    let expiring = with_binding(ts(5), vec![SubpacketData::SignatureExpirationTime(days(1))], false);
    assert!(good_signer(&engine::verify_detached(data, &sig, &expiring, now()).unwrap()));
    assert!(key_not_valid(&engine::verify_detached(data, &sig, &expiring, later(2)).unwrap()));
    // A binding not yet in effect binds nothing yet.
    let future = with_binding(ts(86_400), vec![], false);
    assert!(matches!(&engine::verify_detached(data, &sig, &future, now()).unwrap()[..],
                     [SignatureResult::UnknownKey { .. }]));
    assert!(good_signer(&engine::verify_detached(data, &sig, &future, later(2)).unwrap()));
    // A future binding beside the current one (a fast clock): the current
    // one still governs.
    let fast = with_binding(ts(3600), vec![], true);
    assert!(good_signer(&engine::verify_detached(data, &sig, &fast, now()).unwrap()));
}

/// The same for the self-signature that lets the primary key sign.
#[test]
fn an_expired_or_future_self_signature_does_not_grant_signing() {
    let alice = generate("Alice <alice@example.org>", None);
    let data = b"payload";
    let sig = detached(&alice, "", data);
    let with_self_sig = |created: Timestamp, extra: Vec<SubpacketData>, keep: bool| {
        let mut cert = alice.to_public_key();
        let original = cert.details.users[0].signatures[0].config().unwrap().clone();
        let binding = retimed(&original, created, extra)
            .sign_certification(&alice.primary_key, &cert.primary_key, &Password::empty(),
                                Tag::UserId, &cert.details.users[0].id)
            .unwrap();
        if !keep {
            cert.details.users[0].signatures.clear();
        }
        cert.details.users[0].signatures.push(binding);
        armor_public(&cert)
    };
    let expiring = with_self_sig(ts(5), vec![SubpacketData::SignatureExpirationTime(days(1))], false);
    assert!(good_signer(&engine::verify_detached(data, &sig, &expiring, now()).unwrap()));
    assert!(key_not_valid(&engine::verify_detached(data, &sig, &expiring, later(2)).unwrap()));
    let future = with_self_sig(ts(86_400), vec![], false);
    assert!(key_not_valid(&engine::verify_detached(data, &sig, &future, now()).unwrap()));
    // A future self-signature beside the current one: the current one governs.
    let fast = with_self_sig(ts(3600), vec![], true);
    assert!(good_signer(&engine::verify_detached(data, &sig, &fast, now()).unwrap()));
}

/// GnuPG's own signing subkey (with its back-signature) is still accepted.
#[test]
fn a_gnupg_signing_subkey_signs() {
    let gpg = Gpg::new();
    let (_, _) = gpg.generate("Alice <alice@example.org>");
    let listing = String::from_utf8(gpg.run(&["--with-colons", "--list-keys", "alice@example.org"], b"")).unwrap();
    let primary = listing.lines().find(|l| l.starts_with("fpr:")).unwrap().split(':').nth(9).unwrap().to_owned();
    gpg.run(&["--quick-add-key", &primary, "ed25519", "sign", "never"], b"");
    let listing = String::from_utf8(gpg.run(&["--with-colons", "--list-keys", "alice@example.org"], b"")).unwrap();
    let sub = listing.lines().rfind(|l| l.starts_with("fpr:")).unwrap().split(':').nth(9).unwrap().to_owned();
    assert_ne!(sub, primary);
    let data = b"signed by a GnuPG subkey";
    let sig = gpg.run(&["--armor", "--detach-sign", "--local-user", &format!("{sub}!")], data);
    let public = gpg.run(&["--armor", "--export", "alice@example.org"], b"");
    assert!(good_signer(&engine::verify_detached(data, &sig, &public, now()).unwrap()));
}

/// GnuPG's default key (Ed25519 [SC] + Cv25519, v4) signs outbound with its
/// primary key once re-protected, and GnuPG verifies the signature.
#[test]
fn a_gnupg_default_key_signs_with_its_primary_key_after_reprotection() {
    use engine::outbound::{self, SigningOptions, SigningUsability};
    let gpg = Gpg::new();
    let (secret, public) = gpg.generate("Alice <alice@example.org>");
    let listing = String::from_utf8(gpg.run(&["--with-colons", "--list-keys", "alice@example.org"], b"")).unwrap();
    let primary = listing.lines().find(|l| l.starts_with("fpr:")).unwrap().split(':').nth(9).unwrap().to_owned();
    let summary = &engine::import_secret(&secret, now()).unwrap().keys[0];
    assert_eq!((summary.version, summary.algorithm.as_str()), (4, "EdDSALegacy"));
    assert_eq!(summary.fingerprint, primary);
    assert!(summary.can_sign_outbound);
    assert_eq!(summary.signing_usability, SigningUsability::NeedsReprotection);
    let data = b"Content-Type: text/plain\r\n\r\nCiao from DreaMail\r\n";
    let sign = |key: &[u8]| outbound::sign_detached(data, &public, key, b"pw", &SigningOptions::default(), now());
    assert_eq!(sign(&secret), Err(EngineError::PolicyViolation));
    let reprotected = outbound::reprotect_secret(&secret, b"", b"pw", now()).unwrap();
    assert_eq!(reprotected.keys[0].signing_usability, SigningUsability::Usable);
    let signature = sign(&reprotected.armored).unwrap();
    let (sig, _) = <DetachedSignature as pgp::composed::Deserializable>::from_armor_single(
        signature.as_slice()).unwrap();
    let issuers: Vec<String> = sig.signature.issuer_fingerprint().iter()
        .map(|f| f.as_bytes().iter().map(|b| format!("{b:02X}")).collect())
        .collect();
    assert_eq!(issuers, std::slice::from_ref(&primary));
    assert!(good_signer(&engine::verify_detached(data, &signature, &public, now()).unwrap()));
    assert_eq!(gpg_valid_signer(&gpg, data, &signature), primary);
}

/// `gpg --verify` of a detached signature: the fingerprint in VALIDSIG.
fn gpg_valid_signer(gpg: &Gpg, data: &[u8], signature: &[u8]) -> String {
    let data_path = gpg.home.join("data");
    let sig_path = gpg.home.join("data.asc");
    std::fs::write(&data_path, data).unwrap();
    std::fs::write(&sig_path, signature).unwrap();
    let status = String::from_utf8(gpg.run(&["--status-fd", "1", "--verify",
        sig_path.to_str().unwrap(), data_path.to_str().unwrap()], b"")).unwrap();
    let valid = status.lines().find_map(|l| l.strip_prefix("[GNUPG:] VALIDSIG ")).expect("gpg --verify");
    valid.split(' ').next().unwrap().to_owned()
}

/// The primary key's S2K usage and what follows it, in a binary GnuPG
/// export of an Ed25519 (EdDSALegacy, v4) key.
fn ed25519_secret(binary: &[u8]) -> (u8, Vec<u8>) {
    let (_, body) = packets(binary).into_iter().find(|(tag, _)| *tag == 5).expect("secret key packet");
    assert_eq!((body[0], body[5]), (4, 22), "v4 EdDSALegacy");
    let public_mpi = 7 + body[6] as usize; // version, time, algorithm, OID length, OID
    let bits = u16::from_be_bytes([body[public_mpi], body[public_mpi + 1]]) as usize;
    let usage_at = public_mpi + 2 + bits.div_ceil(8);
    (body[usage_at], body[usage_at + 1..].to_vec())
}

/// An MPI's bit count and bytes.
fn mpi(data: &[u8]) -> (u16, &[u8]) {
    let bits = u16::from_be_bytes([data[0], data[1]]);
    (bits, &data[2..2 + (bits as usize).div_ceil(8)])
}

/// Issue #16, rpgp/rpgp#901. GnuPG writes an Ed25519 seed that begins with
/// 0x00 as a padded MPI (256 bits, 32 bytes); rPGP checks the checksum of an
/// unprotected key against its own minimal re-encoding, so it refuses the
/// whole file. The same key protected with a passphrase (`gpg --passwd`)
/// imports, re-protects and signs. About 1 key in 256 is affected; the loop
/// stops at 2,000 (a miss has a chance of about 4 in 10,000).
#[test]
fn a_gnupg_key_whose_seed_begins_with_zero_is_refused_until_protected() {
    use engine::outbound::{self, SigningOptions, SigningUsability};
    let gpg = Gpg::new();
    let (uid, binary) = (0..2000)
        .find_map(|i| {
            let uid = format!("zero{i}@example.org");
            gpg.run(&["--quick-generate-key", &uid, "default", "default", "never"], b"");
            let binary = gpg.run(&["--export-secret-keys", &uid], b"");
            let (usage, secret) = ed25519_secret(&binary);
            assert_eq!(usage, 0, "unprotected");
            (mpi(&secret).1[0] == 0).then_some((uid, binary))
        })
        .expect("no GnuPG key with a 0x00 Ed25519 seed in 2,000 attempts");
    let secret = ed25519_secret(&binary).1;
    let (bits, seed) = mpi(&secret);
    assert_eq!((bits, seed.len()), (256, 32), "GnuPG's padded MPI");
    let armored = gpg.run(&["--armor", "--export-secret-keys", &uid], b"");
    let fixed = "rPGP now reads GnuPG's padded seed (rpgp/rpgp#901): \
                 update DreaMail's import message and close dreamail-openpgp#16";
    for input in [&binary, &armored] {
        assert_eq!(engine::read_keys(input).map(|_| ()), Err(EngineError::Malformed), "{fixed}");
        assert_eq!(engine::inspect_keys(input, now()).map(|_| ()), Err(EngineError::Malformed), "{fixed}");
        assert_eq!(engine::import_secret(input, now()).map(|_| ()), Err(EngineError::Malformed), "{fixed}");
        assert_eq!(outbound::reprotect_secret(input, b"", b"pw", now()).map(|_| ()),
                   Err(EngineError::Malformed), "{fixed}");
    }

    // The workaround: a passphrase in GnuPG, then export again.
    let primary = gpg_fingerprint(&gpg, &uid);
    gpg.run(&["--passphrase", "gpg-pw", "--passwd", &primary], b"");
    let protected = gpg.run(&["--passphrase", "gpg-pw", "--armor", "--export-secret-keys", &uid], b"");
    let protected_binary = gpg.run(&["--passphrase", "gpg-pw", "--export-secret-keys", &uid], b"");
    assert_eq!(ed25519_secret(&protected_binary).0, 254, "S2K usage 254 (CFB, SHA-1 check)");
    let summary = &engine::import_secret(&protected, now()).unwrap().keys[0];
    assert_eq!(summary.fingerprint, primary);
    assert_eq!(summary.signing_usability, SigningUsability::NeedsReprotection);
    let reprotected = outbound::reprotect_secret(&protected, b"gpg-pw", b"pw", now()).unwrap();
    assert_eq!(reprotected.keys[0].signing_usability, SigningUsability::Usable);
    let public = gpg.run(&["--armor", "--export", &uid], b"");
    let data = b"Content-Type: text/plain\r\n\r\nsigned with a 0x00 seed\r\n";
    let signature = outbound::sign_detached(data, &public, &reprotected.armored, b"pw",
                                            &SigningOptions::default(), now()).unwrap();
    assert!(good_signer(&engine::verify_detached(data, &signature, &public, now()).unwrap()));
    assert_eq!(gpg_valid_signer(&gpg, data, &signature), primary);
}

/// A `v4_compatible` key for the GnuPG tests, with the real clock.
fn v4_compatible(uid: &str) -> engine::outbound::GeneratedKeyMaterial {
    use engine::outbound::{generate_key, KeyGenerationOptions, Profile, DEFAULT_EXPIRY_SECS};
    let options = KeyGenerationOptions {
        schema_version: 1,
        profile: Profile::V4Compatible,
        user_id: uid.into(),
        expires_in_secs: DEFAULT_EXPIRY_SECS,
    };
    generate_key(&options, b"pw", now()).unwrap()
}

fn gpg_fingerprint(gpg: &Gpg, uid: &str) -> String {
    let listing = String::from_utf8(gpg.run(&["--with-colons", "--list-keys", uid], b"")).unwrap();
    listing.lines().find(|l| l.starts_with("fpr:")).unwrap().split(':').nth(9).unwrap().to_owned()
}

/// DreaMail encrypts and signs, from a `v4_compatible` key, to GnuPG's
/// default key (Ed25519 + Cv25519) and to an RSA-3072 key: SEIPD v1, and
/// GnuPG decrypts and reports VALIDSIG for the sender's primary key.
#[test]
fn gnupg_decrypts_and_verifies_dreamail_messages_to_v4_keys() {
    use engine::outbound::{self, EncryptionOptions, SigningOptions};
    let gpg = Gpg::new();
    let sender = v4_compatible("Sender <sender@example.org>");
    gpg.run(&["--import"], &sender.public_key);
    gpg.generate("Ed <ed@example.org>");
    gpg.run(&["--quick-generate-key", "RSA <rsa@example.org>", "rsa3072", "cert,sign", "never"], b"");
    gpg.run(&["--quick-add-key", &gpg_fingerprint(&gpg, "rsa@example.org"), "rsa3072", "encr", "never"], b"");
    let data = b"Content-Type: text/plain\r\n\r\nCiao GnuPG, from DreaMail\r\n";
    for uid in ["ed@example.org", "rsa@example.org"] {
        let public = gpg.run(&["--armor", "--export", uid], b"");
        let certs = [public.as_slice(), sender.public_key.as_slice()].concat();
        let options = EncryptionOptions {
            schema_version: 1,
            recipient_fingerprints: vec![gpg_fingerprint(&gpg, uid)],
            sender_fingerprint: sender.key.fingerprint.clone(),
            encryption_keys: Default::default(),
        };
        let (plan, message) = outbound::sign_encrypt(data, &certs, &options, &sender.secret_key, b"pw",
            &SigningOptions::default(), now()).unwrap();
        assert_eq!((plan.seipd_version, plan.aead, plan.cipher), (1, "none", "aes256"), "{uid}");
        let output = gpg.home.join(format!("{uid}.out"));
        let status = String::from_utf8(gpg.run(&["--status-fd", "1", "--output", output.to_str().unwrap(),
            "--decrypt"], &message)).unwrap();
        assert!(status.lines().any(|l| l == "[GNUPG:] DECRYPTION_OKAY"), "{uid}: {status}");
        let valid = status.lines().find_map(|l| l.strip_prefix("[GNUPG:] VALIDSIG ")).expect("VALIDSIG");
        assert_eq!(valid.split(' ').next(), Some(sender.key.fingerprint.as_str()), "{uid}: {status}");
        assert_eq!(std::fs::read(&output).unwrap(), data, "{uid}");
        // GnuPG reads the encryption-only form as well.
        let (_, message) = outbound::encrypt(data, &certs, &options, now()).unwrap();
        let output = gpg.home.join(format!("{uid}.plain"));
        gpg.run(&["--output", output.to_str().unwrap(), "--decrypt"], &message);
        assert_eq!(std::fs::read(&output).unwrap(), data, "{uid}");
    }
}

/// A generated `v4_compatible` public key imports into GnuPG, which then
/// encrypts (and signs) to it in SEIPD v1, and DreaMail decrypts.
#[test]
fn gnupg_encrypts_to_a_generated_v4_compatible_key() {
    let gpg = Gpg::new();
    let carol = v4_compatible("Carol <carol@example.org>");
    let status = String::from_utf8(gpg.run(&["--status-fd", "1", "--import"], &carol.public_key)).unwrap();
    assert!(status.lines().any(|l| l.starts_with("[GNUPG:] IMPORT_OK 1 ")), "{status}");
    let (_, gnupg_public) = gpg.generate("Ed <ed@example.org>");
    let plaintext = [b'z'; 3000];
    let msg = gpg.encrypt("carol@example.org", &["--compress-algo", "none"], &plaintext);
    assert_eq!(tags(&msg), [1, 18]);
    let out = engine::decrypt(&msg, &carol.secret_key, b"pw", &carol.public_key, now()).unwrap();
    assert_eq!(out.plaintext.as_slice(), &plaintext[..]);
    let msg = gpg.encrypt("carol@example.org", &["--sign", "--local-user", "ed@example.org"], &plaintext);
    let out = engine::decrypt(&msg, &carol.secret_key, b"pw", &gnupg_public, now()).unwrap();
    assert_eq!(out.plaintext.as_slice(), &plaintext[..]);
    assert!(good_signer(&out.signatures));
}

/// GnuPG's Brainpool P-256 and P-384 keys (rPGP since 0.23) decrypt and
/// verify; outbound policy refuses to encrypt to them or sign with them.
#[test]
fn gnupg_brainpool_keys_are_incoming_only() {
    let gpg = Gpg::new();
    for curve in ["brainpoolP256r1", "brainpoolP384r1"] {
        let uid = format!("{curve}@example.org");
        gpg.run(&["--quick-generate-key", &uid, curve, "cert,sign", "never"], b"");
        gpg.run(&["--quick-add-key", &gpg_fingerprint(&gpg, &uid), curve, "encr", "never"], b"");
        let secret = gpg.run(&["--armor", "--export-secret-keys", &uid], b"");
        let public = gpg.run(&["--armor", "--export", &uid], b"");
        let msg = gpg.encrypt(&uid, &["--sign", "--local-user", &uid], b"Ciao");
        let out = engine::decrypt(&msg, &secret, b"", &public, now()).unwrap();
        assert_eq!(out.plaintext.as_slice(), b"Ciao", "{curve}");
        assert!(good_signer(&out.signatures), "{curve}");
        let summary = &engine::inspect_keys(&public, now()).unwrap()[0];
        assert_eq!(summary.validity, Validity::Valid, "{curve}");
        assert!(!summary.can_sign_outbound, "{curve}");
        assert!(summary.subkeys.iter().all(|s| !s.can_encrypt_outbound && !s.can_sign_outbound), "{curve}");
    }
}

/// One subkey listed many times is judged once: the cost stays linear.
#[test]
fn a_subkey_listed_many_times_is_judged_once() {
    let alice = make(Spec { signing_subkey: true, ..Default::default() });
    let data = b"payload";
    let sig = subkey_sig(&alice, data);
    let mut cert = alice.to_public_key();
    let listing = cert.public_subkeys[1].clone();
    cert.public_subkeys.extend(std::iter::repeat_n(listing, 2000));
    let armored = armor_public(&cert);
    let start = std::time::Instant::now();
    assert!(good_signer(&engine::verify_detached(data, &sig, &armored, now()).unwrap()));
    assert_eq!(engine::inspect_keys(&armored, now()).unwrap().len(), 1);
    // Quadratic work here took minutes; linear takes well under a second.
    assert!(start.elapsed() < Duration::from_secs(30), "{:?}", start.elapsed());
}

// MARK: - Signature budget inside encrypted content

/// Raw DEFLATE (OpenPGP "ZIP") made of stored blocks: no compression, but a
/// real compressed layer for the parser.
fn stored_deflate(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let chunks: Vec<&[u8]> = data.chunks(65_535).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        out.push(u8::from(i + 1 == chunks.len()));
        let len = chunk.len() as u16;
        out.extend(len.to_le_bytes());
        out.extend((!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// `signatures` copies of one signature packet before a literal packet,
/// optionally inside a compressed packet, encrypted (SEIPD v1) to `to`.
fn many_signatures(to: &SignedSecretKey, signer: &SignedSecretKey, signatures: usize,
                   compressed: bool) -> Vec<u8> {
    many_signatures_under(to, signer, signatures, compressed, 0)
}

/// The same, with `outer` signature packets ahead of the compressed layer.
fn many_signatures_under(to: &SignedSecretKey, signer: &SignedSecretKey, signatures: usize,
                         compressed: bool, outer: usize) -> Vec<u8> {
    use pgp::packet::{LiteralData, PacketTrait};
    let mut rng = rng();
    let text = b"hello";
    let mut one = Vec::new();
    DetachedSignature::sign_binary_data(&mut rng, &signer.primary_key, &Password::empty(),
                                        HashAlgorithm::Sha256, &text[..])
        .unwrap()
        .signature
        .to_writer_with_header(&mut one)
        .unwrap();
    let mut inner = one.repeat(signatures);
    LiteralData::from_bytes("", text.to_vec().into())
        .unwrap()
        .to_writer_with_header(&mut inner)
        .unwrap();
    if compressed {
        let mut body = vec![1u8]; // ZIP
        body.extend(stored_deflate(&inner));
        inner = [one.repeat(outer), packet(8, &body)].concat();
    }
    encrypted_to(to, &inner)
}

/// `inner` packets in SEIPD v1 to `to`.
fn encrypted_to(to: &SignedSecretKey, inner: &[u8]) -> Vec<u8> {
    use pgp::packet::{PacketTrait, PublicKeyEncryptedSessionKey, SymEncryptedProtectedData};
    let mut rng = rng();
    let mut key = vec![0u8; 32];
    rng.fill_bytes(&mut key);
    let public = to.to_public_key();
    let mut out = Vec::new();
    PublicKeyEncryptedSessionKey::from_session_key_v3(&mut rng, &key[..].into(),
                                                      SymmetricKeyAlgorithm::AES256,
                                                      &public.public_subkeys[0].key, false)
        .unwrap()
        .to_writer_with_header(&mut out)
        .unwrap();
    SymEncryptedProtectedData::encrypt_seipdv1(&mut rng, SymmetricKeyAlgorithm::AES256, &key, inner)
        .unwrap()
        .to_writer_with_header(&mut out)
        .unwrap();
    out
}

#[test]
fn signature_metadata_inside_encrypted_content_is_bounded() {
    let alice = generate("Alice <alice@example.org>", None);
    let bob = generate("Bob <bob@example.net>", None);
    let decrypt = |msg: &[u8]| {
        engine::decrypt(msg, &secret_armor(&bob), b"", &public_armor(&alice), now()).map(|d| d.signatures)
    };
    for compressed in [false, true] {
        let ok = decrypt(&many_signatures(&bob, &alice, 1, compressed)).unwrap();
        assert!(good_signer(&ok), "compressed={compressed}: {ok:?}");
        assert_eq!(decrypt(&many_signatures(&bob, &alice, 17, compressed)), Err(EngineError::Malformed));
    }
    // Expanded signature packets beyond the prelude budget stop parsing early.
    let flood = many_signatures(&bob, &alice, 40_000, true);
    assert_eq!(decrypt(&flood), Err(EngineError::TooLarge));
    // Also when the compressed layer sits under a signature.
    let ok = decrypt(&many_signatures_under(&bob, &alice, 0, true, 1)).unwrap();
    assert!(good_signer(&ok), "{ok:?}");
    let flood = many_signatures_under(&bob, &alice, 40_000, true, 1);
    assert_eq!(decrypt(&flood), Err(EngineError::TooLarge));
}

/// Signed and compressed three times over: the text comes back, not
/// compressed bytes (signed layers do not use up the nesting depth).
#[test]
fn signed_and_compressed_layers_nest() {
    use pgp::packet::{LiteralData, PacketTrait};
    let alice = generate("Alice <alice@example.org>", None);
    let bob = generate("Bob <bob@example.net>", None);
    let mut sig = Vec::new();
    DetachedSignature::sign_binary_data(&mut rng(), &alice.primary_key, &Password::empty(),
                                        HashAlgorithm::Sha256, &b"hello"[..])
        .unwrap()
        .signature
        .to_writer_with_header(&mut sig)
        .unwrap();
    let mut inner = Vec::new();
    LiteralData::from_bytes("", b"hello".to_vec().into()).unwrap().to_writer_with_header(&mut inner).unwrap();
    for _ in 0..3 {
        inner = [sig.clone(), packet(8, &[&[1u8][..], &stored_deflate(&inner)].concat())].concat();
    }
    let out = engine::decrypt(&encrypted_to(&bob, &inner), &secret_armor(&bob), b"", b"", now()).unwrap();
    assert_eq!(out.plaintext.as_slice(), b"hello");
}

/// The same theft with a binding that does not claim signing: no back-signature
/// is needed for it, but it must not attribute the signature either, nor hide
/// Alice's own Good result, in either certificate order.
#[test]
fn a_subkey_bound_without_the_sign_flag_signs_for_nobody() {
    let alice = make(Spec { signing_subkey: true, ..Default::default() });
    let bob = generate("Bob <bob@example.net>", None);
    let data = b"payload";
    let sig = subkey_sig(&alice, data);
    let alice_sub = alice.to_public_key().public_subkeys[1].clone();
    let mut fake = bob.to_public_key();
    let mut config = reissued(alice_sub.signatures[0].config().unwrap(), &bob);
    for p in &mut config.hashed_subpackets {
        if let SubpacketData::KeyFlags(flags) = &mut p.data {
            flags.set_sign(false);
            flags.set_encrypt_comms(true);
        }
    }
    let binding = config
        .sign_subkey_binding(&bob.primary_key, &fake.primary_key, &Password::empty(), &alice_sub.key)
        .unwrap();
    fake.public_subkeys.push(pgp::composed::SignedPublicSubKey::new(alice_sub.key.clone(), vec![binding]));
    let fake = armor_public(&fake);
    let alone = engine::verify_detached(data, &sig, &fake, now()).unwrap();
    assert!(matches!(&alone[..], [SignatureResult::UnknownKey { .. }]), "{alone:?}");
    for certs in [[fake.clone(), public_armor(&alice)].concat(), [public_armor(&alice), fake].concat()] {
        let result = engine::verify_detached(data, &sig, &certs, now()).unwrap();
        assert!(matches!(&result[..], [SignatureResult::Good { signer }]
            if signer.user_ids == ["Alice <alice@example.org>"]), "{result:?}");
    }
}

/// PKESK v6 and the body of a SEIPD v2 packet over `inner`, to `to`.
fn seipd_v2_to(to: &SignedSecretKey, inner: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use pgp::packet::{PacketTrait, PublicKeyEncryptedSessionKey, SymEncryptedProtectedData};
    use pgp::ser::Serialize;
    let mut rng = rng();
    let mut key = vec![0u8; 32];
    rng.fill_bytes(&mut key);
    let public = to.to_public_key();
    let mut esk = Vec::new();
    PublicKeyEncryptedSessionKey::from_session_key_v6(&mut rng, &key[..].into(), &public.public_subkeys[0].key, false)
        .unwrap()
        .to_writer_with_header(&mut esk)
        .unwrap();
    let body = SymEncryptedProtectedData::encrypt_seipdv2(
        &mut rng, SymmetricKeyAlgorithm::AES256, pgp::crypto::aead::AeadAlgorithm::Ocb,
        pgp::crypto::aead::ChunkSize::default(), &key, inner)
        .unwrap()
        .to_bytes()
        .unwrap();
    (esk, body)
}

/// What follows the compressed packet inside the encrypted packet is still
/// read to the end and authenticated, and only padding may follow.
#[test]
fn data_after_the_compressed_packet_is_still_checked() {
    use pgp::packet::{LiteralData, PacketTrait};
    let bob = generate("Bob <bob@example.net>", None);
    let decrypt = |esk: &[u8], body: &[u8]| {
        engine::decrypt(&[esk, &packet(18, body)].concat(), &secret_armor(&bob), b"", b"", now())
            .map(|d| d.plaintext.to_vec())
    };
    let literal = |text: &[u8]| {
        let mut out = Vec::new();
        LiteralData::from_bytes("", text.to_vec().into()).unwrap().to_writer_with_header(&mut out).unwrap();
        out
    };
    let compressed = packet(8, &[&[1u8][..], &stored_deflate(&literal(b"shown"))].concat());
    let padded = [compressed.clone(), packet(21, &vec![0u8; 200_000])].concat();
    let (esk, body) = seipd_v2_to(&bob, &padded);
    assert_eq!(decrypt(&esk, &body).unwrap(), b"shown");
    let mut flipped = body.clone();
    let at = flipped.len() - 3000;
    flipped[at] ^= 1;
    assert_eq!(decrypt(&esk, &flipped), Err(EngineError::NotIntegrityProtected));
    assert_eq!(decrypt(&esk, &body[..body.len() - 5000]), Err(EngineError::NotIntegrityProtected));
    let (esk, body) = seipd_v2_to(&bob, &[compressed.clone(), literal(b"hidden")].concat());
    assert_eq!(decrypt(&esk, &body), Err(EngineError::Malformed));
    // A packet after the encrypted packet itself.
    let (esk, body) = seipd_v2_to(&bob, &compressed);
    let outside = [esk.clone(), packet(18, &body), literal(b"outside")].concat();
    assert_eq!(engine::decrypt(&outside, &secret_armor(&bob), b"", b"", now()).map(|_| ()),
               Err(EngineError::Malformed));

    // The same checks through nested and signed layers.
    let alice = generate("Alice <alice@example.org>", None);
    let mut sig = Vec::new();
    DetachedSignature::sign_binary_data(&mut rng(), &alice.primary_key, &Password::empty(),
                                        HashAlgorithm::Sha256, &b"shown"[..])
        .unwrap()
        .signature
        .to_writer_with_header(&mut sig)
        .unwrap();
    let wrap = |inner: &[u8]| packet(8, &[&[1u8][..], &stored_deflate(inner)].concat());
    let padding = packet(21, &vec![0u8; 200_000]);
    for (shape, inner) in [
        ("nested", [wrap(&compressed), padding.clone()].concat()),
        ("nested, padding inside", wrap(&[compressed.clone(), padding.clone()].concat())),
        ("signed", [sig.clone(), compressed.clone(), padding.clone()].concat()),
    ] {
        let (esk, body) = seipd_v2_to(&bob, &inner);
        assert_eq!(decrypt(&esk, &body).unwrap(), b"shown", "{shape}");
        let mut flipped = body.clone();
        let at = flipped.len() - 3000;
        flipped[at] ^= 1;
        assert_eq!(decrypt(&esk, &flipped), Err(EngineError::NotIntegrityProtected), "{shape}");
        assert_eq!(decrypt(&esk, &body[..body.len() - 5000]), Err(EngineError::NotIntegrityProtected),
                   "{shape}");
    }
}

/// Alice's signing subkey re-tagged as the primary key of a certificate
/// nobody certified: broken, so it neither decides nor hides her Good.
#[test]
fn a_broken_certificate_around_anothers_key_decides_nothing() {
    use pgp::ser::Serialize;
    let alice = make(Spec { signing_subkey: true, ..Default::default() });
    let data = b"payload";
    let sig = subkey_sig(&alice, data);
    let body = alice.to_public_key().public_subkeys[1].key.to_bytes().unwrap();
    let hostile = [packet(6, &body), packet(13, b"Mallory <m@example.net>")].concat();
    assert!(matches!(&engine::verify_detached(data, &sig, &hostile, now()).unwrap()[..],
                     [SignatureResult::KeyUnusable { .. }]));
    assert_eq!(engine::verify_detached(b"altered", &sig, &hostile, now()).unwrap(), vec![SignatureResult::Bad]);
    let alice_binary = alice.to_public_key().to_bytes().unwrap();
    // Also when the hostile certificate is given twice.
    for certs in [[hostile.clone(), alice_binary.clone()].concat(),
                  [hostile.clone(), hostile, alice_binary].concat()] {
        let result = engine::verify_detached(data, &sig, &certs, now()).unwrap();
        assert!(matches!(&result[..], [SignatureResult::Good { signer }]
            if signer.user_ids == ["Alice <alice@example.org>"]), "{result:?}");
    }
}

/// A signature naming more issuers than any real one is refused before it
/// is matched against every key.
#[test]
fn a_signature_with_too_many_issuers_is_bad() {
    use pgp::composed::SubpacketConfig;
    let alice = generate("Alice <alice@example.org>", None);
    let data = b"payload";
    let sign = |extra: usize| {
        let mut unhashed = vec![
            Subpacket::regular(SubpacketData::IssuerFingerprint(alice.primary_key.fingerprint())).unwrap()];
        for _ in 0..extra {
            unhashed.push(Subpacket::regular(SubpacketData::IssuerKeyId(alice.primary_key.legacy_key_id())).unwrap());
        }
        let hashed = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap()];
        armor_sig(DetachedSignature::sign_binary_data_with_subpackets(
            &mut rng(), &alice.primary_key, &Password::empty(), HashAlgorithm::Sha256, &data[..],
            SubpacketConfig::UserDefined { hashed, unhashed })
            .unwrap()
            .signature)
    };
    let certs = public_armor(&alice);
    assert!(good_signer(&engine::verify_detached(data, &sign(7), &certs, now()).unwrap()));
    assert!(matches!(&engine::verify_detached(data, &sign(8), &certs, now()).unwrap()[..],
                     [SignatureResult::Bad]));
}

/// A signature is tried against at most four keys: naming four other keys
/// listed first uses them up.
#[test]
fn verification_attempts_per_signature_are_capped() {
    use pgp::composed::SubpacketConfig;
    let alice = generate("Alice <alice@example.org>", None);
    let others: Vec<_> = (0..4).map(|i| generate(&format!("Other {i} <o{i}@example.net>"), None)).collect();
    let data = b"payload";
    let mut unhashed = vec![
        Subpacket::regular(SubpacketData::IssuerFingerprint(alice.primary_key.fingerprint())).unwrap()];
    for other in &others {
        unhashed.push(Subpacket::regular(SubpacketData::IssuerFingerprint(other.primary_key.fingerprint())).unwrap());
    }
    let hashed = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap()];
    let sig = armor_sig(DetachedSignature::sign_binary_data_with_subpackets(
        &mut rng(), &alice.primary_key, &Password::empty(), HashAlgorithm::Sha256, &data[..],
        SubpacketConfig::UserDefined { hashed, unhashed })
        .unwrap()
        .signature);
    // Broken certificates are tried last: they do not use up the attempts.
    let broken: Vec<u8> = others.iter().flat_map(|other| {
        let mut cert = other.to_public_key();
        cert.details.users[0].id =
            pgp::packet::UserId::from_str(Default::default(), "Mallory <mallory@example.net>").unwrap();
        armor_public(&cert)
    }).collect();
    assert!(engine::inspect_keys(&broken, now()).unwrap().iter().all(|k| k.validity == Validity::Broken));
    let after_broken = [broken, public_armor(&alice)].concat();
    assert!(good_signer(&engine::verify_detached(data, &sig, &after_broken, now()).unwrap()));
    let others: Vec<u8> = others.iter().flat_map(public_armor).collect();
    let first = [public_armor(&alice), others.clone()].concat();
    assert!(good_signer(&engine::verify_detached(data, &sig, &first, now()).unwrap()));
    let last = [others, public_armor(&alice)].concat();
    assert!(matches!(&engine::verify_detached(data, &sig, &last, now()).unwrap()[..],
                     [SignatureResult::Bad]));
}

#[test]
fn certificate_merge_renews_v4_expiry_and_drops_third_party_certifications() {
    let alice = make(Spec { more_uids: &["Other <other@example.org>"], ..Default::default() });
    let bob = generate("Bob <bob@example.org>", None);
    let mut old = alice.to_public_key();
    for user in &mut old.details.users {
        user.signatures = vec![retimed(user.signatures[0].config().unwrap(), ts(0),
            vec![SubpacketData::KeyExpirationTime(days(1))])
            .sign_certification(&alice.primary_key, &old.primary_key, &Password::empty(), Tag::UserId, &user.id).unwrap()];
    }
    let third_party = old.details.users[0].id.clone()
        .sign_third_party(&mut rng(), &bob.primary_key, &Password::empty(), &alice.primary_key, SignatureType::CertGeneric).unwrap();
    old.details.users[0].signatures.extend(third_party.signatures);
    let mut update = old.clone();
    update.details.users.truncate(1);
    let user = &mut update.details.users[0];
    user.signatures = vec![retimed(user.signatures[0].config().unwrap(), ts(1),
        vec![SubpacketData::KeyExpirationTime(days(4))])
        .sign_certification(&alice.primary_key, &old.primary_key, &Password::empty(), Tag::UserId, &user.id).unwrap()];
    let merged = engine::certificates::merge_certificates(&armor_public(&old), &armor_public(&update), later(2)).unwrap();
    assert_eq!(merged.keys[0].validity, Validity::Valid);
    assert_eq!(merged.keys[0].user_ids.len(), 2);
    let (public, secret) = engine::read_keys(&merged.armored).unwrap();
    assert!(secret.is_empty());
    // Two self-signatures on the first user ID, one on the second; Bob's is gone.
    let users = &public[0].details.users;
    assert_eq!(users.iter().map(|u| u.signatures.len()).collect::<Vec<_>>().iter().sum::<usize>(), 3);
    for user in users {
        assert!(user.signatures.iter().all(|s| s
            .verify_certification(&public[0].primary_key, Tag::UserId, &user.id).is_ok()));
    }
    let signed = detached(&alice, "", b"payload");
    assert!(good_signer(&engine::verify_detached(b"payload", &signed, &merged.armored, later(2)).unwrap()));
}
