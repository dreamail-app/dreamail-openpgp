# Outbound OpenPGP API (policy v1)

The C ABI can be imported by Swift through `DreaMailRPGP`'s existing module
map. It now supports key generation, detached signatures, encryption and
sign-then-encrypt. Existing entry points and `DMResult` layout are unchanged.
The owner approved this scope extension on 28 November 2026.

## Defaults

- `modern`: v6 Ed25519 certification primary, separate Ed25519 signing subkey
  and X25519 encryption subkey. `nist_curves` substitutes ECDSA/ECDH P-256.
  `v4_compatible` makes GnuPG's v4 layout (below).
- SHA-256 for all newly generated signatures, including certifications,
  bindings and revocations. Caller-provided clock, two-year expiry by default.
- SEIPD v2, AES-256-GCM; AES-128-GCM only when it is the strongest common
  permitted recipient preference. When any key (recipient or sender) does
  not advertise SEIPD v2, the whole message is SEIPD v1 with an MDC, AES-256
  or else AES-128 (owner decision DreaMail DEC-234). No compression.
- Every generated secret component: Argon2id (64 MiB, 3 passes, parallelism 1)
  and AES-256-GCM. Independent random salt/nonce for each component.
- Revocation output: an armored public certificate with a valid primary-key
  revocation. Store it securely; importing it should revoke the original key.

`modern` is not a claim of NIST/FIPS validation. X25519 and Argon2id are not
an assertion of NIST approval. Even the `nist_curves` profile does not provide
FIPS module validation. Legacy hashes and encryption without integrity
protection are not offered. RSA key transport (PKCS#1 v1.5, as OpenPGP
defines it) is used only for v4 RSA recipients of 3072 bits or more, and
SEIPD v1 only when a key does not advertise SEIPD v2 (DEC-234). Incoming
historical mail retains its separate policy.

The modern profile is deliberately restrictive: no assumption is made that
all versions of Thunderbird, eM Client, GPG Mail, GnuPG or KMail can read it.
Qualify actual client versions before advertising compatibility. OpenPGP v6,
SEIPD v2 and LibrePGP's OCB packets are distinct formats.

Recommended **application** defaults (also reported in capabilities): signing
and encryption off until configured; offer always-sign as an explicit choice;
turn signing on when encryption is requested; encrypt to the sender too;
PGP/MIME; public-key attachment/publication off; five-minute passphrase cache
in memory. The library does not enforce UI preferences, Keychain, MIME,
network access, address-to-key trust, Bcc separation or draft storage.
The app must use separately encrypted copies for Bcc and must never silently
send a protected draft/message in cleartext after an error.

## Ownership, options and errors

Every new input is `DMInput { const uint8_t *ptr; size_t len; }`, borrowed for
one synchronous call. Null is accepted only with zero length. All nonempty
pointers must reference readable memory; no C API can validate arbitrary
addresses. Calls can be expensive: invoke them off the main thread. Do not
install a `log` logger in the host process.

Options are UTF-8 JSON, at most 16 KiB. Unknown or duplicate top-level fields
and unknown schema versions fail. Within the `encryption_keys` map, a repeated
primary fingerprint keeps its last value; that selection is still fully validated.
`schema_version` defaults to `1`. Never put passphrases
or secret material in options: use the separate byte inputs. Passphrases are
nonempty byte strings up to 1024 bytes. Key bundles are at most 1 MiB, with at
most 32 selected encryption certificates including the sender; other
certificates in the bundle are ignored and do not count. Payloads to encrypt
are at most 32 MiB (`max_payload`), so the armored message stays within the
48 MiB that the receiver accepts; detached signing takes up to 48 MiB
(`max_signed_payload`).

`DMResult.json` contains `ok`, metadata or an error string; `.data` contains
the armored signature/message. Always call `dm_pgp_free` exactly once.
Generation returns `DMKeyMaterialResult` with separate `json`, `public_key`,
`secret_key`, `revocation` buffers; free the entire result exactly once with
`dm_pgp_free_key_material`, also after an error. Both free functions zero
buffers. Copy any needed bytes before freeing; the caller owns and must
protect its copies. No persistent key handles or logging are introduced.

Errors include `invalid_options`, `policy_violation`, `key_expired`,
`key_revoked`, `no_signing_key`, `no_encryption_key`, `bad_passphrase`,
`passphrase_required`, `recipient_key_not_accepted`, `no_common_algorithm`,
`randomness_unavailable`, `too_large`, `malformed`, `no_secret_key`, `internal`.
Failures return empty data/material buffers. There is no unencrypted retry.

## Calls

### `dm_pgp_capabilities()`

Returns `{"ok":true,"capabilities":{...}}`: policy/schema versions, profiles,
defaults, supported operations and bounds. Query this before enabling UI.

### `dm_pgp_generate_key(options, passphrase, now_unix)`

```json
{"schema_version":1,"user_id":"Alice <alice@example.org>",
 "profile":"modern","expires_in_secs":63072000}
```

Only `user_id` is required; the other values above are defaults. Rejects
control characters, user IDs over 1024 UTF-8 bytes, zero expiry and expiry
beyond ten years. Outbound timestamps must fit OpenPGP's 32-bit time range.
Returns public/secret/revocation material and `key`, `profile`, `policy_version`
in JSON. Persist the protected key and backup before enabling it for sending.

Profiles:

| Profile | Primary | Subkeys | Features |
|---|---|---|---|
| `modern` (default) | v6 Ed25519, certify | v6 Ed25519 sign, v6 X25519 encrypt | SEIPD v2, AES-256/128-GCM |
| `nist_curves` | v6 ECDSA P-256, certify | v6 ECDSA P-256 sign, v6 ECDH P-256 encrypt | SEIPD v2, AES-256/128-GCM |
| `v4_compatible` | v4 Ed25519 (EdDSALegacy), certify and sign | v4 Cv25519 ECDH encrypt (KDF SHA-256, AES-128) | SEIPD v1 only, no AEAD preferences |

`v4_compatible` is GnuPG's default [SC] + [E] layout, for correspondents
whose software reads only v4 keys: its features make GnuPG (and OpenPGP.js
with `aeadProtect`) answer in SEIPD v1, which they read too. All profiles
prefer AES-256 then AES-128 and SHA-256, SHA-384, SHA-512, and protect every
secret component the same way (Argon2id, AES-256-GCM, S2K usage 253).
GnuPG 2.4 cannot import that protection: `gpg --import` of a generated
secret key fails ("read_block: read error: Not implemented", "Invalid
keyring") and imports nothing. A GnuPG-format secret export is out of
scope; the public key imports into GnuPG normally.

### `dm_pgp_merge_certificates(stored, update, now_unix)`

Returns the union of exactly two public certificates for the same primary
key packet. Accepts armored or binary input, including partial updates with
only a revocation or a new binding. Rejects secret material, multiple keys
and a different primary key. It never accesses or modifies storage. Save the
returned certificate only after checking success.
The result uses `keys` and `policy_version` in JSON and public armor in `data`;
free it with `dm_pgp_free`. Errors return no certificate data.

User IDs, attributes, subkeys and all their signatures are deduplicated by
serialized packet body and sorted deterministically. Existing components and
primary, user ID and subkey revocations survive stale reimports; revocations
are never undone by newer bindings. Only owner signatures are kept: those
that verify as made by the primary key with the existing accepted-hash policy
(signing subkeys also need a valid embedded back-signature). Third-party
certifications are dropped from both inputs, together with user IDs,
attributes and subkeys left without an owner signature, before the union and
before the size limits, so they can neither be stored nor exhaust the limits.
No trust or designated-revoker support is introduced.

Both inputs are treated as untrusted: a stored copy saved by an older release
may carry added packets as well as the update. A signature that does not
verify, or uses a rejected hash, is not the owner's and is dropped wherever it
is, so no added packet can veto the merge. `dm_pgp_import_public` applies the
same filter, work budget and limits to every certificate it keeps (one over
the limits is not imported; `too_large` if none is left), so an import and any
later merge always agree, including on revocation.

Following [RFC 9580 §5.2.3.10](https://www.rfc-editor.org/rfc/rfc9580.html#name-self-signatures),
newer owner signatures update expiry, including removing it. Primary expiry
comes from the newest self-signature already made (v6: direct-key signatures;
v4: direct-key or unrevoked-user self-signatures). A v6 certificate without
a current, verified direct-key self-signature is broken; removing it cannot
remove primary expiry. Revoked certificates remain revoked. Equal-time primary
expiry conflicts use the earliest finite expiry. Subkeys use their newest binding.
Future-dated renewals are retained but are not yet effective. Expired/revoked
certificates can be refreshed; their current status is returned in `keys`.

Each input over 1 MiB is `too_large` before parsing or any filter. Work on each input is then
limited before anything is known about who made a signature: identical copies
count once, signatures that name only other issuers are dropped unverified
(revocations excepted, since issuer subpackets are not authenticated), and at
most 512 verifications hashing at most 16 MiB in total are made. A quarter of
both is reserved for revocations and the rest for other signatures, so neither
kind can crowd out the other. Signatures are verified in this order:
primary-key revocations naming the primary key or no issuer, other such
revocations, signatures naming the primary key, issuerless signatures,
revocations naming only other issuers; what does not fit is dropped. A genuine
revocation can therefore be crowded out only by more than 128 distinct
packets claiming to be the owner's revocations, in an update or in a copy
being imported; whoever serves such a copy could as well omit it (accepted
residual risk). The key is then valid at import and stays so in every merge;
it never turns valid again after being shown revoked. The worst case measured is
about 1 s per input for a P-521 primary key, under 0.1 s for P-256.

Each input, once filtered, and the union are limited to 128 components (user
IDs, attributes and subkeys), 256 signatures plus 16 primary-key revocations,
the same verification budget, and 1 MiB of armored output, so every result
can be merged again without losing anything. When these limits reject a merge
whose update carries new, valid primary-key revocations, the result is the
stored copy with the newest of them that fit (only the newest one if the
stored copy is itself over the limits); the rest of the update is not
applied. Capabilities advertise `merge_certificates`.
Only public certificates are merged: applying the resulting certificate to
secret-key storage and the app's transactional save remains a client task.

### `dm_pgp_reprotect_secret(secret, old_passphrase, new_passphrase, now_unix)`

Explicitly returns a protected copy of **one** imported secret key. The
input is at most 1 MiB, with at most 32 secret components (primary plus
secret subkeys). Multiple keys, mixed public/secret bundles and unsupported
key versions are refused. The output is also limited to 1 MiB so it can be
read back through the same APIs.

Returns the same `keys` summary array as secret import, plus `policy_version`
in JSON, and the protected secret key's armor in `data`. Free the result
with `dm_pgp_free`. The function never stores or overwrites anything; the
caller must validate and save the returned copy before replacing its original.
On error it returns no key data, including if a later component fails to unlock.

Every secret component is re-protected with fresh random salt/nonce using
the existing generation policy: AES-256-GCM, Argon2id, 64 MiB, 3 passes,
1 lane. The primary fingerprint, public packets, bindings, user IDs,
expiry and revocations are preserved. Public-only subkeys remain public-only.
Expired/revoked certificates can be re-protected for archival use; broken or
unsupported certificates are refused. Re-protection does not change algorithms,
key versions, certificate validity or outbound eligibility. It is what makes an
eligible imported key usable: a GnuPG key (v4 EdDSALegacy) exported unprotected
or under CFB/iterated S2K is `needs_reprotection` until re-protected, and then
signs. RSA keys never become outbound signing keys.

The new passphrase must be nonempty; both passphrases are at most 1024 bytes.
The old passphrase may be empty and is ignored for unprotected components.
All encrypted components must unlock with that same old passphrase. The
same passphrase may be supplied as both old and new to change protection only.

Before any unlock, every secret component is checked. Input supports v4/v6
unprotected secrets, integrity-protected CFB (S2K usage 254) with known rPGP
ciphers and simple/salted/iterated S2K, and AES EAX/OCB/GCM AEAD (usage 253)
with iterated S2K or Argon2id. For v6, only AES and non-weak hashes are accepted,
and simple S2K is refused. Unknown/private S2K types, legacy CFB parameters,
malleable CFB (S2K usage 255, two-octet checksum) and invalid IV/nonce sizes
are refused. Parsed out-of-policy parameters return
`policy_violation`; malformed encodings may fail parsing first. Classic iteration
counts are bounded by their one-byte encoding (at most 65,011,712 bytes per
hash round). Input Argon2id is limited to 1–3 passes, 1–4 lanes, 8 KiB–64 MiB
and at least 8 KiB per lane. Out-of-budget input returns `policy_violation`
without running its KDF. The component limit bounds the number of derivations.

Up to 0.21.1, rPGP parsed usage 255 as usage 254, and such keys then failed
to unlock on the SHA-1 checksum. Since 0.22 rPGP tells the two apart, and
usage 255 is refused here before any unlock (`policy_violation`).
Decryption refuses the same protections: rPGP since 0.22 can unlock
usage-255 and legacy-CFB keys (they used to fail as a wrong passphrase), but
the engine never hands rPGP a key whose component the message is for is so
protected, and a message only for such keys is `policy_violation`. The user
re-protects such a key with GnuPG first (re-protection here refuses it too:
import it into GnuPG and export it again). A stub with
a private S2K type, such as GnuPG's gnu-dummy for an offline primary key, is
not protection and does not count.

An unlock/integrity failure reports `bad_passphrase`; no weaker fallback is
attempted. Plain secret parameters stay local and use rPGP's zeroizing types.
As with generation, run the synchronous operation on a background worker.
Capabilities advertise `reprotect_secret` and `max_reprotect_components`.

### `dm_pgp_sign_detached(data, certs, secret, passphrase, options, now_unix)`

```json
{"schema_version":1,"signing_key_fingerprint":"FULL_SUBKEY_FINGERPRINT"}
```

`{}` is valid: choose the newest usable signing subkey, with fingerprint as a
deterministic tie-breaker. When no subkey may sign, the primary key signs if
it may (below). Explicit selection must be a full fingerprint, not a short key
ID: the primary's fingerprint selects the primary key, a subkey's selects that
subkey, which then never falls back to the primary (a revoked or expired
selected subkey is an error). Accepted signing algorithms are native Ed25519,
P-256 ECDSA and, for v4 keys only, EdDSALegacy Ed25519 (GnuPG's default,
algorithm 22; RFC 9580 §9.1 reserves that encoding for v4). RSA and every other
algorithm are refused. For a subkey, both the binding and the subkey's
back-signature must verify and be valid. The primary key signs only if the
certificate passes outbound policy, its current self-signature carries the
sign flag, and the newest self-signature in force grants signing (the same
rule incoming verification uses); generated v6 primaries are
certification-only and never sign. Owner decision DreaMail DEC-230 (amending
DEC-097); capabilities report `v4_legacy_signing: true`.

Encryption to v4 keys (owner decision DreaMail DEC-234, amending DEC-097 and
DEC-230): GnuPG keys are recipients and senders. Accepted encryption
subkeys are native X25519 and P-256 ECDH and, on v4 keys only, Cv25519 ECDH
(Curve25519Legacy, GnuPG's default) and RSA (algorithm 1 or 2) with a
modulus of 3072 bits or more (`rsa_min_bits`). A certificate's primary key
may be RSA of 3072 bits or more (GnuPG's RSA layout), but RSA never signs
outbound. RSA under 3072 bits and every other algorithm are refused. A
GnuPG key does not advertise SEIPD v2, so messages that include one are
SEIPD v1 (see the plan rules below); capabilities report `v4_encryption: true`.
Known limit (as for X25519 before): rPGP 0.21.1 does not reject a
low-order Curve25519 recipient point when encrypting, so a recipient who
publishes such a key exposes that message; only that recipient's own key
can cause it.

Encrypted signing keys, primary or subkey, must be protected as generated
keys are: Argon2id with 64 MiB and 3 passes, 1 to 4 lanes, AES-256-GCM.
Unprotected keys and any other protection are rejected (`policy_violation`)
before a passphrase is tried; re-protect imported keys first.

`certs` must hold the sender's own public certificate as the app currently
stores it, exactly once. Validity, revocation and the signing subkey's binding
are judged on it, not on the copy inside the secret key, so a revocation
imported later stops signing (`key_revoked`). `dm_pgp_sign_encrypt` judges
the signer the same way, on its `certs`.

The input bytes are signed without text normalization. For PGP/MIME, the app
must supply the final canonical MIME entity (headers, body and attachments).
JSON reports `hash: "sha256"`; build `multipart/signed` in the app afterward.

### `dm_pgp_plan_encryption(certs, options, now_unix)`

```json
{"schema_version":1,
 "recipient_fingerprints":["FULL_ACCEPTED_RECIPIENT_PRIMARY_FINGERPRINT"],
 "sender_fingerprint":"FULL_SENDER_PRIMARY_FINGERPRINT",
 "encryption_keys":{"FULL_RECIPIENT_PRIMARY_FINGERPRINT":"FULL_SUBKEY_FINGERPRINT"}}
```

The first two fingerprint fields are required; `encryption_keys` is optional.
Keys in that map must be canonical uppercase primary fingerprints from the
selected set. Other fingerprint values accept either case. Without a subkey
pin, select the newest valid accepted encryption subkey (above). Certificates
with missing or invalid bindings, revocations, expiry or future creation
times do not become usable. Only authenticated preferences count, and one
container is chosen for every key, recipients and sender:

- every key advertises SEIPD v2 (feature 0x08; GnuPG's 0x02 does not count):
  SEIPD v2 with AES-256-GCM, else AES-128-GCM, if every key lists that pair;
  otherwise `no_common_algorithm` (no fallback to SEIPD v1);
- any key without SEIPD v2: SEIPD v1 with an MDC, AES-256 if every key lists
  it, else AES-128 if every key lists it, else `no_common_algorithm`. v6
  recipients in such a message get v3 PKESKs, as RFC 9580 allows.

Extra certificates in a bundle are never added as recipients automatically.
Duplicate certificates for a selected fingerprint are rejected; the app must
merge certificate updates before calling.

The supplied fingerprints are the **app's explicit acceptance decision**.
The engine cannot infer trust or email ownership from a public key. Sender
is always included and deduplicated. The plan reports `cipher` (`aes256` or
`aes128`), `aead` (`gcm`, or `none` for SEIPD v1), `seipd_version` (2 or 1),
`policy_version` and the primary/subkey fingerprints selected. An app that
accepts only `seipd_version` 2 must be updated before it uses release
0.4.0 (the policy version stays 1, so existing options remain valid).
It is informational; encryption repeats all validation against its inputs.
A planner failure is an error code, not a partial list of accepted recipients.

### `dm_pgp_encrypt(data, certs, options, now_unix)`

Uses the same encryption options and returns an armored OpenPGP message plus
`plan` in JSON. Every call obtains fresh cryptographic randomness/session
material. The app builds the outer PGP/MIME `multipart/encrypted` container.
The inner literal filename is empty and compression is disabled.

### `dm_pgp_sign_encrypt(data, certs, options, secret, passphrase, signing_options, now_unix)`

Produces a binary OpenPGP signature inside the encrypted message. It is not
a detached signature attached alongside ciphertext. The signing certificate
must match `sender_fingerprint`. Signing options are the same as detached
signing; validation and algorithm negotiation are repeated at execution.

`dm_pgp_inspect_keys` additionally reports the primary algorithm/version and
public subkey metadata, including outbound usability. Each key summary also
reports the primary key's own `can_sign_outbound` and `signing_usability`
(same values as below, judged by the primary-key rule above; the secret
key's primary counts only if its fingerprint matches). Algorithm names are
fixed strings (`Ed25519`, `X25519`, `ECDSA`, `ECDH`, `EdDSALegacy`, `RSA`,
...); an algorithm without a name is `unknown_<number>` (RFC 9580 ID). Usability does not
imply the app trusts that identity. It is false when primary policy or
subkey validation fails.

Each subkey summary also includes `signing_usability`, a static assessment
using the certificate and any matching secret subkey in that same key:

| Value | Meaning |
|---|---|
| `not_eligible` | The primary certificate or subkey fails outbound signing policy, regardless of secret material. |
| `no_secret_key` | The certificate permits signing, but the matching signing secret subkey is absent (including public-only certificates). |
| `needs_reprotection` | The matching secret subkey is unprotected or its protection fails the same check used by signing: AES-256-GCM, Argon2id with 64 MiB, 3 passes and 1–4 lanes. |
| `usable` | The certificate permits signing, the matching secret subkey exists and its protection parameters pass policy. |

This additive field does not change `can_sign_outbound`, which remains a
certificate-only assessment. It appears in all key summaries: inspection,
import, generation and verification results. Public import and verification
summaries describe public certificates and therefore never report `usable`.
Secret inspection/import and generation include the matching secret context.
Separate public and secret blocks are assessed independently, not merged.

Inspection reads protection metadata only: it accepts no passphrase, performs
no key derivation and does not unlock or validate encrypted secret material.
`usable` therefore does not guarantee a correct passphrase or valid ciphertext.
It reflects the supplied certificate at the supplied clock, not a separately
stored certificate that may contain a newer revocation. Signing still checks
the app's current certificate, selection and passphrase at execution. The
inspection field neither changes policy v1 nor implies identity trust.

## Swift call pattern

Use the existing C module, not a second crypto wrapper or a new SwiftPM
binary dependency. `Package.swift` continues to reference the last published
binary until the normal Release workflow publishes the updated framework.
Build the local XCFramework to test these new symbols before that release.

```swift
import Foundation
import DreaMailRPGP

// Run on a background worker. Keep each input alive across the C call.
func generateKey(userID: String, passphrase: Data, now: Int64) throws {
    let options = try JSONSerialization.data(withJSONObject: ["user_id": userID])
    try options.withUnsafeBytes { opt in
        try passphrase.withUnsafeBytes { pw in
            let result = dm_pgp_generate_key(
                DMInput(ptr: opt.bindMemory(to: UInt8.self).baseAddress, len: opt.count),
                DMInput(ptr: pw.bindMemory(to: UInt8.self).baseAddress, len: pw.count), now)
            defer { dm_pgp_free_key_material(result) }
            // Decode result.json, require ok == true, then copy and securely
            // persist public_key, secret_key and revocation before returning.
            // Do not log result buffers or convert passphrases to String.
        }
    }
}
```

This is an integration pattern, not a persistence implementation. Cancellation
of a Swift task does not stop an in-flight synchronous Rust call: finish and
free/discard its result. Keychain storage, typed Swift errors and composing UI
belong in the DreaMail app repository.

## Verification and release

`cargo test --locked --offline` runs existing receiver regressions plus
`tests/outbound.rs`: every generation profile, protection/revocation/expiry,
signing and alteration detection, multi-recipient encryption including self,
authenticated negotiation (SEIPD v2 and v1, mixed v4 and v6 recipients, RSA
size limits), errors/limits and every new ABI entry point. Tests generate
their keys at runtime. No fixtures containing key material are committed.
GnuPG 2.4 is required by the interop suite in `tests/engine.rs`, which also
checks that GnuPG decrypts and verifies DreaMail's SEIPD v1 messages to its
default Ed25519 key and to an RSA-3072 key, and that a generated
`v4_compatible` public key imports into GnuPG, which encrypts to it.

Use `scripts/build-xcframework.sh` for both Apple architectures. The symbol
check includes all new functions. Release only through the existing workflow;
update the package version/checksum only after that workflow publishes them.
The CI also runs bidirectional, independent OpenPGP.js 6.3.3 checks for every
profile (`scripts/interop` has a test-only npm lockfile); for `v4_compatible`
it also checks that both directions use SEIPD v1. To run manually:

```sh
npm ci --ignore-scripts --prefix scripts/interop
# Choose a private scratch directory outside the repository.
(cd rust && cargo run --locked --offline --example outbound_interop -- export "$scratch" modern)
node scripts/interop/check.mjs "$scratch"
(cd rust && cargo run --locked --offline --example outbound_interop -- verify "$scratch" modern)
# Repeat with nist_curves and v4_compatible, each in a fresh scratch directory.
```

The example writes only dummy runtime keys to that explicitly chosen
directory. Remove it after the check. The macOS job additionally compiles a
Swift C-ABI smoke test for both architectures and runs it on arm64.
Interactive client interoperability remains a separate release qualification;
local roundtrips alone do not establish client compatibility.
