// Runtime smoke test of the C ABI as imported by Swift. Only dummy keys.
import Foundation
import DreaMailRPGP

func borrowed<T>(_ data: Data, _ body: (DMInput) throws -> T) rethrows -> T {
    try data.withUnsafeBytes { raw in
        try body(DMInput(ptr: raw.bindMemory(to: UInt8.self).baseAddress, len: raw.count))
    }
}
func copied(_ buffer: DMBuffer) -> Data {
    buffer.len == 0 ? Data() : Data(bytes: buffer.ptr!, count: buffer.len)
}
func metadata(_ buffer: DMBuffer) throws -> [String: Any] {
    try JSONSerialization.jsonObject(with: copied(buffer)) as! [String: Any]
}
let now = Int64(Date().timeIntervalSince1970)
let passphrase = Data("swift-test-only-passphrase".utf8)
let options = Data(#"{"user_id":"Swift <swift@example.org>"}"#.utf8)
let key = borrowed(options) { opts in
    borrowed(passphrase) { pw in dm_pgp_generate_key(opts, pw, now) }
}
defer { dm_pgp_free_key_material(key) }
let keyMetadata = try metadata(key.json)
precondition(keyMetadata["ok"] as? Bool == true)
let originalPublicKey = copied(key.public_key)
let merged = borrowed(originalPublicKey) { cert in dm_pgp_merge_certificates(cert, cert, now) }
defer { dm_pgp_free(merged) }
let mergeMetadata = try metadata(merged.json)
precondition(mergeMetadata["ok"] as? Bool == true)
let publicKey = copied(merged.data)
let originalSecretKey = copied(key.secret_key)
let reprotected = borrowed(originalSecretKey) { secret in
    borrowed(passphrase) { pw in dm_pgp_reprotect_secret(secret, pw, pw, now) }
}
defer { dm_pgp_free(reprotected) }
let reprotectionMetadata = try metadata(reprotected.json)
precondition(reprotectionMetadata["ok"] as? Bool == true)
let secretKey = copied(reprotected.data)
let fingerprint = (keyMetadata["key"] as! [String: Any])["fingerprint"] as! String
let encryptionOptions = try JSONSerialization.data(withJSONObject: ["recipient_fingerprints": [fingerprint], "sender_fingerprint": fingerprint])
let data = Data("Swift C ABI round trip\r\n".utf8)
let signingOptions = Data("{}".utf8)
let result = borrowed(data) { payload in
    borrowed(publicKey) { cert in
        borrowed(encryptionOptions) { opts in
            borrowed(secretKey) { secret in
                borrowed(passphrase) { pw in
                    borrowed(signingOptions) { signing in
                        dm_pgp_sign_encrypt(payload, cert, opts, secret, pw, signing, now)
                    }
                }
            }
        }
    }
}
defer { dm_pgp_free(result) }
let resultMetadata = try metadata(result.json)
precondition(resultMetadata["ok"] as? Bool == true)
let encrypted = copied(result.data)
let decoded = encrypted.withUnsafeBytes { bytes in
    secretKey.withUnsafeBytes { secret in
        passphrase.withUnsafeBytes { pw in
            publicKey.withUnsafeBytes { cert in
                dm_pgp_decrypt(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count,
                    secret.bindMemory(to: UInt8.self).baseAddress, secret.count,
                    pw.bindMemory(to: UInt8.self).baseAddress, pw.count,
                    cert.bindMemory(to: UInt8.self).baseAddress, cert.count, now)
            }
        }
    }
}
defer { dm_pgp_free(decoded) }
let decodedMetadata = try metadata(decoded.json)
precondition(decodedMetadata["ok"] as? Bool == true)
precondition(copied(decoded.data) == data)
precondition((decodedMetadata["signatures"] as! [[String: Any]])[0]["status"] as? String == "good")
