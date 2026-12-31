# dreamail-openpgp

The OpenPGP engine of DreaMail: [rPGP](https://github.com/rpgp/rpgp) behind a
small C interface, shipped as a prebuilt, checksummed `DreaMailRPGP.xcframework`
for macOS (arm64 and x86_64) that SwiftPM fetches as a `binaryTarget`.

- Verify signatures (PGP/MIME detached and
cleartext), decrypt, read and import keys.
- Generate protected v6 keys (or GnuPG-style v4 keys with the
  `v4_compatible` profile), sign, and encrypt outgoing messages (outbound
  policy v1). Signing also accepts imported v4 EdDSALegacy keys (GnuPG's
  Ed25519) once re-protected, and the primary key when no subkey may sign.
  Encryption also reaches v4 keys (Cv25519, or RSA of 3072 bits or more):
  SEIPD v1 whenever a key does not advertise SEIPD v2.
- [Outbound API, defaults and Swift integration](docs/OUTBOUND.md).
- The Swift side (`RPGPEngine`, conforming to DreaMail's
`OpenPGPEngine`) and the `DREAMAIL_PGP` build switch live in DreaMail.

## Why rPGP

No ready-made Swift or Objective-C library is adequate (survey of 25 November
2026, PR #56 in the app repository):

- ObjectivePGP is free only for non-commercial use, is RFC 4880 only, and
  vendors OpenSSL 1.1.1h, which has been out of support since 2023.
- The pure-Swift packages are months old, unaudited and have a single author.
- Sequoia is LGPL and its C API is deprecated.
- GopenPGP puts the Go runtime in the app.

rPGP is MIT or Apache-2.0, implements RFC 9580 and 4880, and has been audited
(Radically Open Security 2024, ETH 2024, Include Security 2019; see its
[SECURITY_STATUS](https://github.com/rpgp/rpgp/blob/f6819bde31dea3c9403cbe5d947231959e2d397e/docs/SECURITY_STATUS.md)).

## What is pinned

| | |
|---|---|
| rPGP | crate `pgp` `=0.23.1` (crates.io, 23 December 2026), MIT OR Apache-2.0 |
| rPGP crate checksum (crates.io, also in `rust/Cargo.lock`) | `bfe99cbd046dbb31eb57db08d7a7d39d1ee47b7aa7fcb585b4820b3c7d855d39` |
| rPGP git tag `v0.23.1` | tag object `803fa1835a8f6ec46b34ed88403693220ec10187`, commit `f6819bde31dea3c9403cbe5d947231959e2d397e` |
| Every other crate | `rust/Cargo.lock` (149 packages including test-only ones; 144 linked into the macOS library), fetched with `--locked`, built `--offline`; all under permissive licences; no C code is compiled |
| Rust compiler | `rust/rust-toolchain.toml`: 1.97.0 |
| Default features | off (`default-features = false`: no bzip2) |
| GitHub Actions | pinned by full commit SHA |
| cargo-deny (advisory check) | 0.20.2, installed with `--locked` |

## Policy (`rust/src/engine.rs`)

Everything cryptographic is rPGP's. What this crate decides is policy, which
rPGP leaves to the application.

**Certificates**
- Only self-signatures count. Each must verify with an accepted hash, and at
  least one user ID must be bound; otherwise the key is `broken`.
- Third-party certifications are ignored in validation (rPGP's own
  `verify_bindings` would reject a key that carries one) and dropped by
  public import and certificate merging.
- A user ID revoked by its owner is not listed.
- Every key revocation is tried against the primary key, whatever issuer it
  names.
- Expiry comes from the newest self-signature already made: direct-key for
  v6, direct-key or unrevoked-user self-signatures for v4. Equal-time primary
  expiry conflicts choose the earliest finite expiry. Within one signature,
  the last hashed expiration subpacket counts (rPGP since 0.22; RFC 9580).
- A v6 key without a current, verified direct-key self-signature is `broken`;
  stripping that signature cannot remove its expiry. Revoked keys stay revoked.

**Signing keys**
- The primary key signs data only if its newest self-signature carries the
  sign flag.
- A subkey signs data only if its newest verifying binding carries the sign
  flag, it is not revoked, and its own expiry has not passed.
- A signature by a revoked or expired key or subkey, or an expired signature,
  is `key_not_valid`.
- A signature that verifies under a `broken` key is `key_unusable`. `key_id` is
  the fingerprint of the key or subkey that verified, an identifier only: no
  user ID is given, because nothing in the certificate can be trusted, and a
  revocation in it is not reported. When a sound copy of the same certificate is
  given too, the first of the two decides; any other sound certificate goes
  first. Altered data stays `bad`.
- A signature created before its key, or more than 10 minutes in the future,
  is `bad`.

**Hashes**
- Data signatures with MD5, RIPEMD-160 or SHA-1 are `unsupported`.
- Self-signatures and bindings with MD5 or RIPEMD-160 make the key `broken`.
- SHA-1 is accepted in self-signatures and bindings: many long-lived keys
  still carry SHA-1 self-signatures, and rPGP checks them with
  collision-detecting SHA-1 (`sha1-checked`).
- On ECDSA keys the hash must be at least as long as the curve, 512 bits for
  P-521 (RFC 9580; enforced by rPGP since 0.23). A shorter one,
  SHA-1 included, does not verify. A data signature is then `unsupported`; a
  user ID or direct-key self-signature makes the key `broken`; a subkey
  binding does not count, and neither does a revocation: the key stays
  unrevoked.

**Algorithms**
- Ed448 and X448 are refused (`unsupported`; keys are not imported, messages
  only to such keys are not decrypted). rPGP implements them with
  `ed448-goldilocks` and `x448` (pre-releases), whose READMEs say they have
  not been audited or reviewed. They are mandatory dependencies of rPGP
  0.23.1: no feature flag removes them from the build, so the refusal is
  policy only. Reversible decision of the owner.
- Brainpool P-256 and P-384 keys (rPGP since 0.23) verify and decrypt;
  outbound operations refuse them (`docs/OUTBOUND.md`).

**Decryption**
- Legacy SED (no integrity check) is refused before decrypting:
  `not_integrity_protected`.
- If the component a message is for is under S2K usage 255 (malleable CFB)
  or legacy CFB, protections without integrity, its key is never unlocked:
  if the message is only for such keys, `policy_violation`, whatever the
  passphrase. Other keys still decrypt. GnuPG's gnu-dummy stub
  for an offline primary key (`--export-secret-subkeys`) is no protection
  and does not count; a message only for a stub is `no_secret_key`.
- A message to anonymous recipients (GnuPG's `--hidden-recipient`) is tried
  with every key. If none of ours opens it, it is `passphrase_required` while
  one of them stays locked, then `no_secret_key`; if a key of ours was left
  out, `unsupported` (X448) or `policy_violation` (weak protection).
- A failed MDC (SEIPD v1, checked before any plaintext is released) or AEAD
  tag (SEIPD v2, GnuPG OCB) is `not_integrity_protected` too.
- GnuPG's OCB Encrypted Data packet (type 20, LibrePGP), which GnuPG 2.4
  sends by default to keys it generated, is decrypted through rPGP's
  `DecryptionOptions::enable_gnupg_aead`. It is authenticated encryption, and
  rPGP bounds it: OCB only (EAX does not parse: `malformed`), AES only (other
  ciphers: `unsupported`), chunks of 64 B to 4 MiB, each chunk's tag checked
  before its plaintext is read and a final tag over the length, so a
  truncated message fails. The whole plaintext is read before anything is
  returned: a failure releases nothing, not even chunks that authenticated.
  GnuPG's default chunk is 4 MiB, so rPGP buffers about 8 MiB per such
  decryption, whatever the message size.
  The option also enables GnuPG's v5 password packet (SKESK), which is unused:
  decryption here takes no message password.
- Well-formed features rPGP does not implement are `unsupported` when rPGP
  says so with a typed error. BZip2 content (rPGP is built without it) and
  GnuPG EAX are reported by rPGP with untyped errors and read `malformed`.
- Every AEAD error in SEIPD v2 is `not_integrity_protected`, including an
  "unsupported AEAD algorithm": v2's cipher and AEAD octets are not
  authenticated before rPGP uses them, so that error may come from an edited
  header. Only in GnuPG's packet 20 is an AEAD cipher rPGP lacks (Camellia,
  Twofish) `unsupported`: there rPGP first checks the cipher against the one
  sealed in the public-key-encrypted session key.
- **`unsupported` and `malformed` are unauthenticated verdicts.** The bytes
  that produce them are not integrity-protected, so anyone on the path can
  turn an authentic message into either. A caller must not present them as
  more benign than `not_integrity_protected`, and must never suggest that
  the sender resend the message unencrypted.
- Compressed, and signed-then-compressed, content is decompressed.

**Limits**
- Input: 48 MiB.
- Plaintext after decompression: 64 MiB, which stops compression bombs.
- 16 signatures per message, with duplicates removed. Detached verification
  accepts at most 64 signature packets in total (binary or armored) and 64
  armor blocks; excess input is an error, never a silently ignored suffix.
- 32 session-key packets.

**Signers**
- A signing subkey counts only with the sign flag and a verifying
  back-signature, so no other certificate can claim it; the binding or
  self-signature granting signing must be in force (not expired, not dated
  beyond the 10-minute clock skew).
- Give each certificate once, current copy first: when a key appears more
  than once, the first copy that holds the signing key decides. `decrypt`
  puts the caller's certificates before the secret keys' own copies.
- Inside encrypted content, each decompressed layer may hold at most 1 MiB
  of packets before its data, and what follows the compressed packet is
  still read to the end and authenticated (only padding may follow).
  Signature packets directly inside the encrypted packet are bounded only by
  the 48 MiB input.

**Import**
- Public import stores only certificates the engine parsed and checked,
  re-serialized; never the bytes handed in, and never secret material. It
  keeps only the owner's signatures, with the same work budget and limits as
  certificate merging (`docs/OUTBOUND.md`).
- Secret import is a separate call: valid, supported keys only, still under
  their own passphrase.

## Memory, logging, threads

- **Wiping.** Result buffers are zeroed when freed (`dm_pgp_free`, `zeroize`);
  plaintext is held in `Zeroizing` buffers inside the crate. Copies the caller
  makes (Swift `Data` of the passphrase, secret keys or plaintext) cannot be
  wiped reliably; keep them short-lived.
- **Logging.** Nothing logs. rPGP logs packet details at debug level through
  the `log` crate: never install a `log` logger in a process that links this
  library.
- **Panics.** A panic is caught at the boundary, reported as `internal`, and
  not printed: the library replaces the default panic hook with a silent one.
- **Threads.** Calls are synchronous and can take a while. Call them off the
  main thread, and off Swift's cooperative pool.
- **Clock.** `now_unix` comes from the caller; zero or negative is refused,
  rather than read as 1970, which would hide every expiry.

## Known limits

- **Advisories:** none is allow-listed in `rust/deny.toml`: any applicable
  advisory fails CI. rPGP 0.23 brought the fixed releases of `rsa`
  (RUSTSEC-2023-0071), `crypto-bigint` (RUSTSEC-2026-0387) and
  `curve25519-dalek` (RUSTSEC-2026-0620).
- **Legacy algorithms** compiled into rPGP, with no feature to remove them,
  are refused by the policy above.
- **Not evaluated:** designated revokers, third-party certifications (no web
  of trust), and signature creation time against a key's past validity
  windows. An old message signed by a key that has since expired reads
  `key_not_valid`.
- **Reproducibility.** The release workflow builds twice on one runner and
  refuses to publish if the zips differ. Whether two different Macs produce
  the same zip has not been verified. The checksum is committed with each
  release, and SwiftPM verifies it on download.

## Licences

- This repository: MIT (`LICENSE`).
- Linked crates: `THIRD_PARTY_LICENSES.md` lists every crate linked into the
  library and its licence texts. It is generated by
  `scripts/third_party_licenses.py` from `rust/Cargo.lock`, checked in CI, and
  attached to every release.
- Crates that publish no licence file: their texts come from upstream, see
  `licenses/README.md` (none at present).
- MIT, Apache-2.0 and BSD require their notices in redistributed binaries; how
  a public DreaMail release ships them is decided at distribution time.

## Build and test

```sh
(cd rust && cargo fetch --locked && cargo test --locked --offline)   # any platform; needs gpg 2.4 on PATH
(cd rust && cargo deny check advisories)                            # needs cargo-deny 0.20.2
scripts/third_party_licenses.py --check                             # licences match Cargo.lock
scripts/build-xcframework.sh                                        # macOS: build/DreaMailRPGP.xcframework.zip and .sha256
```

The GnuPG interoperability tests need a Unix system and GnuPG 2.4.x on
`PATH` (CI uses the one on the Ubuntu 24.04 runner image). They run it in
throwaway homes under `/tmp`, with keys generated at run time. Without it
they fail; they are never skipped.

`make check` runs the same checks; `make licences` regenerates the licence file.

## Upgrading rPGP

The **Upgrade rPGP** workflow runs every Monday (or by hand, with an
optional version). When crates.io has a newer stable `pgp`, it runs
`scripts/upgrade_rpgp.py` on `main`, pushes `deps/rpgp-<version>` and opens a
pull request. If every check passed, it waits for CI on the branch, merges
the pull request **without review** (owner's decision) and dispatches the
release. If a check failed, the pull request is a draft and waits for a
person, who runs **Release** by hand after merging it. Locally the same script is
`make upgrade-rpgp [VERSION=X.Y.Z]`, which leaves the changes uncommitted.

The script does the mechanical part:

- checks the release on crates.io: not yanked, MSRV within the pinned
  toolchain (otherwise it stops: raising the toolchain is a separate change);
- sets the exact pin and runs `cargo update -p pgp --precise`, so only what
  rPGP requires moves in `Cargo.lock`, and checks the lockfile checksum
  against crates.io;
- reads the tag object and commit of git tag `v<version>`, and stops unless
  the crate's recorded source commit (`.cargo_vcs_info.json`, published
  from a clean checkout of the repository root) is that commit. This binds
  the version to an existing tag; it does not compare the crate's files with
  the tag's;
- regenerates `THIRD_PARTY_LICENSES.md` and updates "What is pinned";
- runs tests, clippy, the licence check and cargo-deny, and checks that every
  crate added or changed in `Cargo.lock` is at least 7 days old on crates.io
  and that no crate name is new (otherwise: a draft pull request);
- writes the report `build/rpgp-upgrade-<version>.md`, which is the pull
  request's body: lockfile changes, check results, and the remaining
  mentions of the old version.

With no version, a run takes the newest release that is at least 7 days
old; a version given by hand is taken at once (and is a draft if it, or any
crate it moves, is younger). Crate code (build scripts, proc macros, tests)
runs only in a read-only job, whose result can make the pull request a
draft but never allows the merge. The job that holds the write token starts
from a clean checkout of `main`, redoes only `cargo update`, `fetch` and
`metadata` (`--no-checks`), runs the crate age and new-name check on the
lockfile it publishes (metadata only), and publishes nothing if a file
other than `rust/Cargo.toml`, `rust/Cargo.lock`, `README.md` or
`THIRD_PARTY_LICENSES.md` changed. The merge is tied to the commit CI tested,
and pull requests from forks with the same branch name are ignored.

The tests are therefore the gate for an upgrade that passes them. The
report's checklist is what a person still reads, after the merge: the rPGP
changelog; whether the policy in `rust/src/engine.rs` still holds (error
mapping, `enable_gnupg_aead`, refused algorithms); whether `ed448-goldilocks`
and `x448` are still mandatory and unaudited; the `rust/deny.toml` ignores and the known limits; licence files
of new crates. The upgrade does
not reach the app until DreaMail moves its `revision` (below).

The branch is pushed and the pull request opened with the release bot's
token (below), so CI runs on it as on any pull request;
`scripts/merge_when_green.sh` waits for that run and merges only if it
passed, at the commit it tested. The merge is made with `GITHUB_TOKEN`,
which triggers no workflow, so Upgrade rPGP dispatches the release. It
needs no branch rule requiring a review on `main`.

### Release bot

A pull request opened, or a branch pushed, with `GITHUB_TOKEN` starts a CI
run that waits for a maintainer's approval and, left alone, ends as a
failure with no jobs when the pull request is merged. So the Release and
Upgrade rPGP workflows push and open pull requests as a GitHub App of the
`dreamail-app` organisation, with a token minted in the job
(`actions/create-github-app-token`), limited to this repository, contents
and pull requests, and revoked when the job ends. It is minted only in jobs
that run no crate code. Release checks the bot (a read-only token) before
it builds or publishes anything. Setup, once:

1. Organisation settings, Developer settings, GitHub Apps, New: no
   webhook; repository permissions **Contents: read and write** and **Pull
   requests: read and write** (Metadata: read comes with them), nothing
   else; only on this account.
2. Generate a private key; install the App on `dreamail-openpgp` only.
3. In this repository, Settings, Environments, New environment
   `release-bot`: deployment branches **Selected branches**, `main` only,
   and no required reviewers (the workflows run unattended). In it,
   variable `RELEASE_BOT_CLIENT_ID` (the App's Client ID) and secret
   `RELEASE_BOT_PRIVATE_KEY` (the whole `.pem`). Then delete the `.pem`.
   A workflow on any other branch does not get the key. Generate a new key
   (and delete the old one) when someone with write access leaves.

"Allow GitHub Actions to create and approve pull requests" (Settings,
Actions, General) is then not needed and stays off.

## Releasing

1. The **Release** workflow runs only as a manual run on `main`: by hand, or
   dispatched by Upgrade rPGP after it merges an upgrade (after merging a
   draft, run it by hand). It never runs on a pull request event, whose
   workflow file would come from the pull request's branch. It releases only
   a commit on `main`, never one that already carries a release tag, and
   refuses a version whose tag exists. With no version it takes the latest
   `vX.Y.Z` tag and raises the patch number (`v0.2.0` → `0.2.1`); give one
   by hand for a minor or major release, e.g. when the C interface changes.
   It checks licences and advisories and builds the zip twice, with a
   read-only token, refusing to go on if the two differ. A separate job,
   which runs no cargo, checks the zip against that build's SHA-256, signs a
   build provenance attestation for it (`actions/attest-build-provenance`)
   and creates release `v<version>` with the zip, its `.sha256` and
   `THIRD_PARTY_LICENSES.md`. Releases are immutable (repository setting):
   once published, assets cannot be replaced. Check a zip by hand with
   `gh attestation verify DreaMailRPGP.xcframework.zip --repo
   dreamail-app/dreamail-openpgp --cert-identity
   https://github.com/dreamail-app/dreamail-openpgp/.github/workflows/release.yml@refs/heads/main
   --source-ref refs/heads/main --deny-self-hosted-runners`: the signer must
   be this file on `main`, since a run on another branch would use that
   branch's copy of it. Releases up to v0.2.0 have no attestation.
2. The same workflow then downloads the published zip, checks it against
   the checksum, verifies its attestation, and opens the pull request
   `release/package-v<version>`
   that sets `version` and `checksum` in `Package.swift`, and merges it once
   CI passes, without review (owner's decision). A re-run replaces the
   branch and reuses its pull request. Cross-check the checksum
   with a local `scripts/build-xcframework.sh` on another Mac.
3. DreaMail pins **that commit** in `project.yml`, the same way as GRDB:
   ```yaml
   packages:
     DreaMailRPGP:
       url: https://github.com/dreamail-app/dreamail-openpgp
       revision: <40-hex commit from step 2>
   ```
   SwiftPM refuses a downloaded zip whose SHA-256 differs from `checksum`.
