//! Additive outbound C ABI. Existing DMResult layout is unchanged.
use super::*;

/// Borrowed input. Null is permitted only when len is zero. Never retained.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DMInput {
    pub ptr: *const u8,
    pub len: usize,
}

/// Key generation owns four separate buffers, including sensitive revocation
/// material. Free exactly once using dm_pgp_free_key_material, even on failure.
#[repr(C)]
pub struct DMKeyMaterialResult {
    pub json: DMBuffer,
    pub public_key: DMBuffer,
    pub secret_key: DMBuffer,
    pub revocation: DMBuffer,
}

unsafe fn input<'a>(value: DMInput, max: usize) -> Result<&'a [u8], EngineError> {
    if value.len > max {
        return Err(EngineError::TooLarge);
    }
    if value.ptr.is_null() && value.len != 0 {
        return Err(EngineError::InvalidOptions);
    }
    Ok(bytes(value.ptr, value.len))
}

fn key_material_result(
    result: Result<engine::outbound::GeneratedKeyMaterial, EngineError>,
) -> DMKeyMaterialResult {
    match result {
        Ok(mut key) => {
            let mut json = serde_json::to_vec(&json!({"ok": true, "key": key.key,
                "profile": key.profile, "policy_version": engine::outbound::POLICY_VERSION}))
            .unwrap_or_default();
            DMKeyMaterialResult {
                json: DMBuffer::from_bytes(&mut json),
                public_key: DMBuffer::from_bytes(&mut key.public_key),
                secret_key: DMBuffer::from_bytes(&mut key.secret_key),
                revocation: DMBuffer::from_bytes(&mut key.revocation),
            }
        }
        Err(error) => {
            let result = err(error);
            DMKeyMaterialResult {
                json: result.json,
                public_key: result.data,
                secret_key: DMBuffer::empty(),
                revocation: DMBuffer::empty(),
            }
        }
    }
}

/// Policy and supported operations; no inputs or secret material.
#[no_mangle]
pub extern "C" fn dm_pgp_capabilities() -> DMResult {
    guarded(|| {
        ok(
            json!({"ok": true, "capabilities": engine::outbound::capabilities()}),
            Vec::new(),
        )
    })
}

/// # Safety
/// Every nonempty input must point to readable bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn dm_pgp_generate_key(
    options: DMInput,
    passphrase: DMInput,
    now_unix: i64,
) -> DMKeyMaterialResult {
    quiet_panics();
    key_material_result(
        catch_unwind(AssertUnwindSafe(|| {
            let options =
                engine::outbound::options(input(options, engine::outbound::MAX_OPTIONS)?)?;
            let passphrase = input(passphrase, engine::outbound::MAX_PASSPHRASE)?;
            let now = engine::system_time(now_unix)?;
            engine::outbound::generate_key(&options, passphrase, now)
        }))
        .unwrap_or(Err(EngineError::Internal)),
    )
}

/// # Safety
/// Every nonempty input must point to readable bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn dm_pgp_reprotect_secret(
    secret: DMInput,
    old_passphrase: DMInput,
    new_passphrase: DMInput,
    now_unix: i64,
) -> DMResult {
    with_clock(now_unix, |now| {
        let run = || {
            engine::outbound::reprotect_secret(
                input(secret, engine::outbound::MAX_KEY_INPUT)?,
                input(old_passphrase, engine::outbound::MAX_PASSPHRASE)?,
                input(new_passphrase, engine::outbound::MAX_PASSPHRASE)?,
                now,
            )
        };
        match run() {
            Ok(import) => ok(
                json!({"ok":true, "keys":import.keys,
                    "policy_version":engine::outbound::POLICY_VERSION}),
                import.armored.to_vec(),
            ),
            Err(e) => err(e),
        }
    })
}

/// # Safety
/// Every nonempty input must point to readable bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn dm_pgp_merge_certificates(
    stored: DMInput,
    update: DMInput,
    now_unix: i64,
) -> DMResult {
    with_clock(now_unix, |now| {
        let run = || {
            engine::certificates::merge_certificates(
                input(stored, engine::outbound::MAX_KEY_INPUT)?,
                input(update, engine::outbound::MAX_KEY_INPUT)?,
                now,
            )
        };
        match run() {
            Ok(import) => ok(
                json!({"ok":true, "keys":import.keys,
                "policy_version":engine::outbound::POLICY_VERSION}),
                import.armored.to_vec(),
            ),
            Err(e) => err(e),
        }
    })
}

/// # Safety
/// The result must be an unmodified value returned by dm_pgp_generate_key,
/// and must not have been freed before.
#[no_mangle]
pub unsafe extern "C" fn dm_pgp_free_key_material(result: DMKeyMaterialResult) {
    result.json.free();
    result.public_key.free();
    result.secret_key.free();
    result.revocation.free();
}

/// # Safety
/// Every nonempty input must point to readable bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn dm_pgp_sign_detached(
    data: DMInput,
    certs: DMInput,
    secret: DMInput,
    passphrase: DMInput,
    options: DMInput,
    now_unix: i64,
) -> DMResult {
    with_clock(now_unix, |now| {
        let run = || {
            let options =
                engine::outbound::options(input(options, engine::outbound::MAX_OPTIONS)?)?;
            engine::outbound::sign_detached(
                input(data, engine::MAX_INPUT)?,
                input(certs, engine::outbound::MAX_KEY_INPUT)?,
                input(secret, engine::outbound::MAX_KEY_INPUT)?,
                input(passphrase, engine::outbound::MAX_PASSPHRASE)?,
                &options,
                now,
            )
        };
        match run() {
            Ok(signature) => ok(
                json!({"ok":true, "hash":"sha256",
                        "policy_version": engine::outbound::POLICY_VERSION}),
                signature,
            ),
            Err(e) => err(e),
        }
    })
}

/// # Safety
/// Every nonempty input must point to readable bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn dm_pgp_plan_encryption(
    certs: DMInput,
    options: DMInput,
    now_unix: i64,
) -> DMResult {
    with_clock(now_unix, |now| {
        let run = || {
            let options =
                engine::outbound::options(input(options, engine::outbound::MAX_OPTIONS)?)?;
            engine::outbound::plan_encryption(
                input(certs, engine::outbound::MAX_KEY_INPUT)?,
                &options,
                now,
            )
        };
        match run() {
            Ok(plan) => ok(json!({"ok":true, "plan":plan}), Vec::new()),
            Err(e) => err(e),
        }
    })
}

/// # Safety
/// Every nonempty input must point to readable bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn dm_pgp_encrypt(
    data: DMInput,
    certs: DMInput,
    options: DMInput,
    now_unix: i64,
) -> DMResult {
    with_clock(now_unix, |now| {
        let run = || {
            let options =
                engine::outbound::options(input(options, engine::outbound::MAX_OPTIONS)?)?;
            engine::outbound::encrypt(
                input(data, engine::MAX_INPUT)?,
                input(certs, engine::outbound::MAX_KEY_INPUT)?,
                &options,
                now,
            )
        };
        match run() {
            Ok((plan, data)) => ok(json!({"ok":true, "plan":plan}), data),
            Err(e) => err(e),
        }
    })
}

/// # Safety
/// Every nonempty input must point to readable bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn dm_pgp_sign_encrypt(
    data: DMInput,
    certs: DMInput,
    options: DMInput,
    secret: DMInput,
    passphrase: DMInput,
    signing_options: DMInput,
    now_unix: i64,
) -> DMResult {
    with_clock(now_unix, |now| {
        let run = || {
            let options =
                engine::outbound::options(input(options, engine::outbound::MAX_OPTIONS)?)?;
            let signing =
                engine::outbound::options(input(signing_options, engine::outbound::MAX_OPTIONS)?)?;
            engine::outbound::sign_encrypt(
                input(data, engine::MAX_INPUT)?,
                input(certs, engine::outbound::MAX_KEY_INPUT)?,
                &options,
                input(secret, engine::outbound::MAX_KEY_INPUT)?,
                input(passphrase, engine::outbound::MAX_PASSPHRASE)?,
                &signing,
                now,
            )
        };
        match run() {
            Ok((plan, data)) => ok(json!({"ok":true, "plan":plan, "hash":"sha256"}), data),
            Err(e) => err(e),
        }
    })
}
