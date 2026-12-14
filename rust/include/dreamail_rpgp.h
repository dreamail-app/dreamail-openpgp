// C interface of the dreamail-openpgp library (DreaMail's OpenPGP engine
// over rPGP). Hand-written to match src/lib.rs; the build script checks that
// the exported symbols match the functions declared here.
//
// Every call is synchronous and may take time (key parsing, decryption):
// call it off the main thread. `now_unix` is the caller's clock in seconds;
// zero or negative is refused. Every result must be freed exactly once with
// dm_pgp_free, which zeroes both buffers first.
//
// Decryption errors "unsupported" and "malformed" are unauthenticated: the
// bytes that produce them are not integrity-protected, so anyone on the path
// can turn an authentic message into either. Do not present them as more
// benign than "not_integrity_protected", and never suggest resending the
// message unencrypted.
#ifndef DREAMAIL_RPGP_H
#define DREAMAIL_RPGP_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *ptr;  // NULL when len is 0; owned by the library
    size_t len;
} DMBuffer;

typedef struct {
    DMBuffer json;  // UTF-8 {"ok":true,...} or {"ok":false,"error":"..."}
    DMBuffer data;  // plaintext, signed text or re-serialized keys; empty otherwise
} DMResult;

DMResult dm_pgp_verify_detached(const uint8_t *data, size_t data_len,
                                const uint8_t *signature, size_t signature_len,
                                const uint8_t *certs, size_t certs_len,
                                int64_t now_unix);
DMResult dm_pgp_verify_cleartext(const uint8_t *message, size_t message_len,
                                 const uint8_t *certs, size_t certs_len,
                                 int64_t now_unix);
DMResult dm_pgp_decrypt(const uint8_t *message, size_t message_len,
                        const uint8_t *secret_keys, size_t secret_keys_len,
                        const uint8_t *passphrase, size_t passphrase_len,
                        const uint8_t *certs, size_t certs_len,
                        int64_t now_unix);
// What the keys are, with their validity; `data` is empty. The primary key and
// each subkey report can_sign_outbound and signing_usability (see
// docs/OUTBOUND.md); inspection never unlocks secrets.
DMResult dm_pgp_inspect_keys(const uint8_t *data, size_t data_len, int64_t now_unix);
// Public keys that may be stored (not broken, supported algorithm),
// re-serialized in `data`; never secret material.
DMResult dm_pgp_import_public(const uint8_t *data, size_t data_len, int64_t now_unix);
// Valid secret keys, re-serialized in `data` under their own passphrase.
DMResult dm_pgp_import_secret(const uint8_t *data, size_t data_len, int64_t now_unix);
void dm_pgp_free(DMResult result);

// Outbound policy v1. DMInput is borrowed for one synchronous call. A null
// pointer is valid only with len == 0. Options are UTF-8 JSON, schema_version
// defaults to 1. Unknown fields and unsupported versions are errors.
typedef struct { const uint8_t *ptr; size_t len; } DMInput;
typedef struct {
    DMBuffer json;
    DMBuffer public_key;
    DMBuffer secret_key;
    DMBuffer revocation;
} DMKeyMaterialResult;

DMResult dm_pgp_capabilities(void);
DMKeyMaterialResult dm_pgp_generate_key(DMInput options, DMInput passphrase, int64_t now_unix);
// Union of two public certificates for the same primary key; preserves revocations.
// Returns keys in JSON and public armor in data; free with dm_pgp_free.
DMResult dm_pgp_merge_certificates(DMInput stored, DMInput update, int64_t now_unix);
// Explicit protected copy of one secret key; original/storage untouched.
// Returns keys in JSON and protected armor in data; free with dm_pgp_free.
DMResult dm_pgp_reprotect_secret(DMInput secret, DMInput old_passphrase,
                                DMInput new_passphrase, int64_t now_unix);
void dm_pgp_free_key_material(DMKeyMaterialResult result);
DMResult dm_pgp_sign_detached(DMInput data, DMInput certs, DMInput secret,
                              DMInput passphrase, DMInput options, int64_t now_unix);
// The plan (also returned by encrypt and sign_encrypt) reports seipd_version
// 2 (aead "gcm") or 1 (aead "none": a key lacks SEIPD v2), cipher aes256/aes128.
DMResult dm_pgp_plan_encryption(DMInput certs, DMInput options, int64_t now_unix);
DMResult dm_pgp_encrypt(DMInput data, DMInput certs, DMInput options, int64_t now_unix);
DMResult dm_pgp_sign_encrypt(DMInput data, DMInput certs, DMInput options,
                             DMInput secret, DMInput passphrase,
                             DMInput signing_options, int64_t now_unix);

#endif
