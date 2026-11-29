//! Public certificate refresh: a bounded union of authenticated components.
use super::*;
use pgp::ser::Serialize as PgpSerialize;
use std::collections::BTreeMap;

pub const MAX_MERGE_SIGNATURES: usize = 256;
pub const MAX_MERGE_COMPONENTS: usize = 128;
fn bounded(cert: &SignedPublicKey) -> Result<(), EngineError> {
    let components =
        cert.details.users.len() + cert.details.user_attributes.len() + cert.public_subkeys.len();
    let signatures = cert.details.revocation_signatures.len()
        + cert.details.direct_signatures.len()
        + cert
            .details
            .users
            .iter()
            .map(|u| u.signatures.len())
            .sum::<usize>()
        + cert
            .details
            .user_attributes
            .iter()
            .map(|u| u.signatures.len())
            .sum::<usize>()
        + cert
            .public_subkeys
            .iter()
            .map(|s| s.signatures.len())
            .sum::<usize>();
    if components > MAX_MERGE_COMPONENTS || signatures > MAX_MERGE_SIGNATURES {
        return Err(EngineError::TooLarge);
    }
    Ok(())
}
fn encoded(value: &impl PgpSerialize) -> Result<Vec<u8>, EngineError> {
    value.to_bytes().map_err(|_| EngineError::Malformed)
}
fn signatures(target: &mut Vec<Signature>, update: Vec<Signature>) -> Result<(), EngineError> {
    let mut unique = BTreeMap::new();
    for sig in target.drain(..).chain(update) {
        unique.insert((created(&sig), encoded(&sig)?), sig);
    }
    *target = unique.into_values().collect();
    Ok(())
}
fn authenticate(cert: &SignedPublicKey) -> Result<(), EngineError> {
    let primary = &cert.primary_key;
    let accept = |sig: &Signature, verifies: bool| {
        if self_hash_ok(sig) && verifies {
            Ok(())
        } else {
            Err(EngineError::PolicyViolation)
        }
    };
    for sig in &cert.details.revocation_signatures {
        accept(sig, sig.verify_key(primary).is_ok())?;
    }
    for sig in &cert.details.direct_signatures {
        let verified = sig.verify_key(primary).is_ok();
        if verified || issued_by(sig, primary) {
            accept(sig, verified)?;
        }
    }
    for user in &cert.details.users {
        for sig in &user.signatures {
            let verified = sig
                .verify_certification(primary, Tag::UserId, &user.id)
                .is_ok();
            if verified || issued_by(sig, primary) {
                accept(sig, verified)?;
            }
        }
    }
    for attr in &cert.details.user_attributes {
        for sig in &attr.signatures {
            let verified = sig
                .verify_certification(primary, Tag::UserAttribute, &attr.attr)
                .is_ok();
            if verified || issued_by(sig, primary) {
                accept(sig, verified)?;
            }
        }
    }
    for sub in &cert.public_subkeys {
        for sig in &sub.signatures {
            accept(sig, sig.verify_subkey_binding(primary, &sub.key).is_ok())?;
            if sig.typ() == Some(SignatureType::SubkeyBinding) && sig.key_flags().sign() {
                let back = sig
                    .embedded_signature()
                    .ok_or(EngineError::PolicyViolation)?;
                accept(
                    back,
                    back.verify_primary_key_binding(&sub.key, primary).is_ok(),
                )?;
            }
        }
    }
    Ok(())
}
fn parse(data: &[u8]) -> Result<SignedPublicKey, EngineError> {
    if data.len() > outbound::MAX_KEY_INPUT {
        return Err(EngineError::TooLarge);
    }
    let (mut public, secret) = read_keys(data)?;
    if public.len() != 1 || !secret.is_empty() {
        return Err(EngineError::InvalidOptions);
    }
    let cert = public.pop().ok_or(EngineError::Malformed)?;
    bounded(&cert)?;
    Ok(cert)
}
/// Merge exactly two public certificates for the same primary packet. No secret
/// material is accepted or produced. Expired/revoked certificates can be refreshed;
/// revocations and older bindings are retained even when replaying a stale copy.
/// Third-party certifications are retained as opaque metadata, never trusted.
pub fn merge_certificates(
    stored: &[u8],
    update: &[u8],
    now: SystemTime,
) -> Result<Import, EngineError> {
    let mut merged = parse(stored)?;
    let update = parse(update)?;
    if encoded(&merged.primary_key)? != encoded(&update.primary_key)? {
        return Err(EngineError::InvalidOptions);
    }
    authenticate(&merged)?;
    authenticate(&update)?;
    signatures(
        &mut merged.details.revocation_signatures,
        update.details.revocation_signatures,
    )?;
    signatures(
        &mut merged.details.direct_signatures,
        update.details.direct_signatures,
    )?;
    let mut users = BTreeMap::new();
    for mut user in merged.details.users.drain(..).chain(update.details.users) {
        let entry = users.entry(encoded(&user.id)?).or_insert_with(|| {
            let mut empty = user.clone();
            empty.signatures.clear();
            empty
        });
        signatures(&mut entry.signatures, std::mem::take(&mut user.signatures))?;
    }
    merged.details.users = users.into_values().collect();
    let mut attrs = BTreeMap::new();
    for mut attr in merged
        .details
        .user_attributes
        .drain(..)
        .chain(update.details.user_attributes)
    {
        let entry = attrs.entry(encoded(&attr.attr)?).or_insert_with(|| {
            let mut empty = attr.clone();
            empty.signatures.clear();
            empty
        });
        signatures(&mut entry.signatures, std::mem::take(&mut attr.signatures))?;
    }
    merged.details.user_attributes = attrs.into_values().collect();
    let mut subs = BTreeMap::new();
    for mut sub in merged.public_subkeys.drain(..).chain(update.public_subkeys) {
        let entry = subs.entry(encoded(&sub.key)?).or_insert_with(|| {
            let mut empty = sub.clone();
            empty.signatures.clear();
            empty
        });
        signatures(&mut entry.signatures, std::mem::take(&mut sub.signatures))?;
    }
    merged.public_subkeys = subs.into_values().collect();
    bounded(&merged)?;
    let cert = Cert::new(&merged);
    match cert.validity(now) {
        Validity::Broken => return Err(EngineError::PolicyViolation),
        Validity::Unsupported => return Err(EngineError::Unsupported),
        _ => {}
    }
    let keys = vec![cert.summary(None, now)];
    let armored = merged
        .to_armored_bytes(ArmorOptions::default())
        .map_err(|_| EngineError::Internal)?;
    if armored.len() > outbound::MAX_KEY_INPUT {
        return Err(EngineError::TooLarge);
    }
    Ok(Import {
        keys,
        armored: Zeroizing::new(armored),
    })
}
