//! Developer-only interoperability harness. Dummy keys are generated at runtime
//! and written only to the explicitly supplied directory, never logged.
use dreamail_rpgp::engine::{self, outbound::*, SignatureResult};
use serde_json::{json, Value};
use std::{path::PathBuf, time::SystemTime};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().ok_or("expected export or verify")?;
    let directory = PathBuf::from(args.next().ok_or("expected a private scratch directory")?);
    let profile = match args.next().as_deref() {
        None | Some("modern") => Profile::Modern,
        Some("nist_curves") => Profile::NistCurves,
        Some("v4_compatible") => Profile::V4Compatible,
        _ => return Err("unknown profile".into()),
    };
    let now = SystemTime::now();
    let path = directory.join("rust.json");
    if mode == "export" {
        let key = generate_key(
            &KeyGenerationOptions {
                schema_version: 1,
                profile,
                user_id: "Interop <interop@example.org>".into(),
                expires_in_secs: DEFAULT_EXPIRY_SECS,
            },
            b"dummy-interop-passphrase",
            now,
        )
        .map_err(|_| "generation failed")?;
        let options = EncryptionOptions {
            schema_version: 1,
            recipient_fingerprints: vec![key.key.fingerprint.clone()],
            sender_fingerprint: key.key.fingerprint.clone(),
            encryption_keys: Default::default(),
        };
        let data = b"Content-Type: text/plain\r\n\r\nIndependent interoperability check\r\n";
        let signature = sign_detached(
            data,
            &key.public_key,
            &key.secret_key,
            b"dummy-interop-passphrase",
            &SigningOptions::default(),
            now,
        )
        .map_err(|_| "signing failed")?;
        let (_, encrypted) =
            encrypt(data, &key.public_key, &options, now).map_err(|_| "encryption failed")?;
        let (_, signed) = sign_encrypt(
            data,
            &key.public_key,
            &options,
            &key.secret_key,
            b"dummy-interop-passphrase",
            &SigningOptions::default(),
            now,
        )
        .map_err(|_| "signing and encryption failed")?;
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).expect("armor is UTF-8");
        let value = json!({"public_key":text(&key.public_key),"secret_key":text(&key.secret_key),
            "data":text(data),"signature":text(&signature),"encrypted":text(&encrypted),"signed_encrypted":text(&signed)});
        std::fs::create_dir_all(&directory)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
        }
        std::fs::write(path, serde_json::to_vec(&value)?)?;
    } else if mode == "verify" {
        let source: Value = serde_json::from_slice(&std::fs::read(path)?)?;
        let reply: Value = serde_json::from_slice(&std::fs::read(directory.join("js.json"))?)?;
        let field = |object: &Value, name: &str| object[name].as_str().unwrap().as_bytes().to_vec();
        let cert = field(&source, "public_key");
        let secret = field(&source, "secret_key");
        let data = field(&source, "data");
        let signatures = engine::verify_detached(&data, &field(&reply, "signature"), &cert, now)
            .map_err(|_| "JS signature verification failed")?;
        assert!(matches!(
            signatures.as_slice(),
            [SignatureResult::Good { .. }]
        ));
        for (name, signed) in [("encrypted", false), ("signed_encrypted", true)] {
            let decoded = engine::decrypt(
                &field(&reply, name),
                &secret,
                b"dummy-interop-passphrase",
                &cert,
                now,
            )
            .map_err(|_| "JS message decryption failed")?;
            assert_eq!(decoded.plaintext.as_slice(), data);
            if signed {
                assert!(matches!(
                    decoded.signatures.as_slice(),
                    [SignatureResult::Good { .. }]
                ));
            } else {
                assert!(decoded.signatures.is_empty());
            }
        }
    } else {
        return Err("unknown mode".into());
    }
    Ok(())
}
