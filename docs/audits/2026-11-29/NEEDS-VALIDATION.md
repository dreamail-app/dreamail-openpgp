# Security leads requiring validation

**Status, 29 November 2026:** all three leads below were reproduced and are
fixed; see "Security leads remediation" in [REPORT.md](REPORT.md). The text
below is the original record.

**Partial audit.** Final independent record verification was not completed because the verifier service hit a usage limit. Each record below passed a separate candidate-level source review. No target code was executed, no exploit was demonstrated, and no severity is assigned. Reviewed source: `9f1c2a0e5c6a3a0260a476dcbe6064f581bc613b`.

The safe fixture plans are follow-up work, not executed reproductions. Required OS-enforced memory containment and scratch disk quota were not verified. Do not execute target-controlled fixtures until all containment controls are available.

## 1. Incoming verification may accept expired or future signing authorizations

Fingerprint: `rust/incoming/authorization-signature-time-not-enforced`

Incoming verification checks data-signature time and key expiry, but source does not apply those time checks to the self-signatures and subkey bindings granting signing authority. A realistic producer is a former delegate retaining the private signing subkey and its genuine primary-signed binding after that binding expires. If the host already accepts the affected primary certificate, a fresh message signature could be reported Good under that primary despite the expired grant. The certificate must still have a valid primary certification, a binding with the signing flag, no effective source-recognized revocation or key expiry, and a mathematically valid data signature. This does not establish impersonation of an unrelated primary, automatic identity trust, disclosure, or an observed runtime result. Future-dated authorizations are another source-visible case of the same missing effective-time check.

### Claimed root cause

Cert::new has no clock argument and selects cryptographically verified self-certifications and direct-key signatures by creation timestamp without checking authorization SignatureExpirationTime or whether their creation time is effective. Cert::candidates likewise chooses the newest verified subkey binding and checks KeyExpirationTime, signing flags and revocation, but omits the binding signature's creation/currentness and SignatureExpirationTime. check_signature applies its temporal checks only to the data signature. Inspection of locally cached rPGP 0.21.1 shows the certification and subkey-binding verification helpers check cryptography and signature structure, not current time; that primitive-level baseline leaves this application policy to the caller.

### Verified source trace

- **entrypoint:** `rust/src/engine.rs:592` (`verify_detached`). Accepts producer-controlled data-signature bytes and supplied certificate bytes with a caller clock; parses certificates and constructs Cert values at lines 600-601.
- **propagation:** `rust/src/engine.rs:391` (`Cert::new`). Verifies self-certifications and selects the newest bound certification without checking its signature expiration or effective creation time; direct-key signatures follow the same pattern at lines 414-420.
- **propagation:** `rust/src/engine.rs:491` (`Cert::candidates`). Selects the newest cryptographically verified SubkeyBinding, then derives usable from its signing flag, no subkey revocation and KeyExpirationTime only.
- **sink:** `rust/src/engine.rs:558` (`check_signature`). Returns Good for a valid certificate and usable candidate when the data signature has not expired; authorization-signature time is not part of this condition. No expired-binding fixture has been executed.

### Evidence and controls

- `rust/src/engine.rs:393`. Self-certification cryptographic verification is required; subsequent newest selection and primary-signing flags do not enforce authorization-signature time.
- `rust/src/engine.rs:486`. A subkey binding must verify under the certificate primary and pass hash policy; this prevents arbitrary producers from minting authority for an unrelated accepted primary.
- `rust/src/engine.rs:497`. The subkey expiration calculation reads KeyExpirationTime, relative to subkey creation; usable at line 502 does not check SignatureExpirationTime or binding creation time.
- `rust/src/engine.rs:546`. Data signatures must be created no earlier than the signing key and no more than the allowed clock skew into the future; the following expiration check at line 549 reads the data signature itself.
- `rust/src/engine/outbound.rs:160`. The sibling outbound signature_current helper requires a positive, nonfuture creation time and an unexpired SignatureExpirationTime.
- `rust/src/engine/outbound.rs:482`. Outbound subkey selection applies signature_current to the selected binding before authorizing it, providing a source-visible policy comparison.
- `rust/tests/engine.rs:376`. The incoming signing-subkey test exercises valid, revoked and KeyExpirationTime-expired bindings; its expiry fixture at line 401 does not use SignatureExpirationTime.
- `rust/Cargo.toml:16`. Pins pgp exactly to 0.21.1, matching the locally inspected certification and subkey-binding verification helper contracts.

### Exact blockers

- Target execution is not approved: required OS-enforced memory containment and disk quota have not been verified. No build, fixture generation or runtime verification was performed.
- A structurally valid dummy certificate containing a genuinely primary-signed, expired binding and a fresh data signature created after that binding expiration has not been observed through the native incoming interfaces; the exact Good versus rejection result remains unverified.

### Safe resolution plan

**Local:** Only after approved containment is available, use isolated dummy primary, signing subkey and recipient keys, a fixed supplied clock, and a small fixed payload. Give the primary a current self-certification and no revocation/key expiry. Include exactly one primary-signed signing binding with a valid embedded back-signature, made at t0 with SignatureExpirationTime=60 seconds and no KeyExpirationTime. Create the data signature at t0+120 and verify at t0+121, so this is fresh signing after grant expiration rather than verification of an old authorized message. Compare against an otherwise identical nonexpiring-binding control and an altered-data negative control. First observe verify_detached; record returned status and the dummy primary fingerprint and stop if the claimed result is refuted. If reproduced, cover cleartext and decrypted signature attribution using their shared check_signature path, and compare outbound selection rejection of the same expired binding. Separately test a binding created after the supplied clock while keeping key and data-signature creation before that clock. Finally isolate self-certification/direct-key expiration with primary signing, keeping all unrelated policy conditions valid. Fix the authorization-time checks and require these fixtures to stop returning Good while the current-authority control remains Good.

**Deployment:** No deployed service probe is required or authorized. If estimating user impact after local reproduction, the owner should inspect the host app's existing certificate acceptance and Good-result display policy for the same primary fingerprint; do not infer mailbox identity trust from this library result or send test mail.

## 2. Decrypted signature limits run after metadata expansion and plaintext hashing

Fingerprint: `rust/incoming/decrypted-signature-budget-after-expansion-and-hashing`

Source inspection supports a path where a sender knowing a recipient's public key supplies integrity-valid encrypted content containing compressed, syntactically accepted signature metadata. Before enforcing the 16-signature policy, decrypt lets pinned rPGP retain signature/OPS packets, create a hasher for each supported signature hash algorithm, and hash literal plaintext through all of those hashers. The 48MiB transfer cap, authenticated encryption, four decompression calls and 64MiB returned-plaintext cap remain effective in their respective scopes, but do not impose an expanded metadata/cardinality budget on this path. Potential impact is transient memory or CPU consumption in the decryption process; no measured growth, exhaustion, crash or effect on other mailbox/UI work has been demonstrated. rPGP itself shares the inspected parser/hasher pattern; no GnuPG or OpenPGP.js comparison was independently established.

### Claimed root cause

decrypt places Take on the final Message reader, after decrypt_the_ring/decompress have constructed intermediate parsed messages, and checks num_signatures only after read_to_end. In the locally cached exact pgp 0.21.1 dependency, MessageParser::run pushes each syntactically accepted Signature/OPS packet into messages without a count cap; finish constructs SignatureManyReader, whose constructor creates per-packet optional hashers and whose fill_inner updates all supported hashers for each plaintext chunk. Unsupported algorithms and malformed packets can fail or yield no hasher, but repeated supported, syntactically accepted packets are not capped at 16 before this work.

### Verified source trace

- **entrypoint:** `rust/src/engine.rs:654` (`decrypt`). Public Rust entrypoint accepts lower-trust encrypted message bytes; check_size at line 661 enforces MAX_INPUT (48MiB).
- **propagation:** `rust/src/engine.rs:687` (`decrypt`). Decrypts an integrity-protected container after recipients rejects legacy SED and more than 32 ESKs; encryption integrity does not authenticate the sender.
- **propagation:** `rust/src/engine.rs:694` (`decrypt`). Parses an expanded compressed message through rPGP before applying the final literal-byte Take; the parser collects signature/OPS metadata and constructs optional per-packet hashers.
- **propagation:** `rust/src/engine.rs:703` (`decrypt`). Reads literal plaintext through all supported per-signature hashers; Take caps returned literal bytes at 64MiB plus one, not signature metadata or hasher count.
- **sink:** `rust/src/engine.rs:712` (`decrypt`). Rejects more than 16 signatures only after intermediate parsing and the plaintext read have completed.

### Evidence and controls

- `rust/src/engine.rs:690`. The application makes at most four decompression calls; this is not an expanded signature-packet count or metadata-byte budget.
- `rust/src/engine.rs:702`. Take bounds final plaintext bytes only.
- `rust/src/engine.rs:711`. Signature count is checked after the complete plaintext read.
- `rust/tests/engine.rs:541`. Existing compression-bomb coverage expands literal data; it does not exercise compressed signature/OPS multiplicity.
- `rust/Cargo.toml:16`. Pins pgp exactly to 0.21.1. Independently inspected local dependency source: composed/message/parser.rs:101 and :118 append Signature/OPS records; :191 constructs SignatureManyReader; reader/signed_many.rs:142 creates optional per-packet hashers and :263/:297 update all supported hashers per chunk. These are dependency-contract observations, not runtime proof.
- `rust/src/engine.rs:751`. The 32-ESK limit is checked before decrypt_the_ring and does not bound signature packet count inside the encrypted compressed body; legacy SED is refused at lines 748-749.

### Exact blockers

- No target execution is approved: OS-enforced memory containment and disk quota have not been verified. No target build, fixture generation or decryption was run.
- No bounded integrity-valid compressed fixture has independently demonstrated the accepted interface/packet shape and measured metadata allocation or per-chunk hash-work growth before rejection.
- The separate host application is outside this repository; process/worker isolation, cancellation, UI and other-mailbox sharing, and recovery after worker termination are unknown. A meaningful shared availability effect is therefore unestablished.

### Safe resolution plan

**Local:** After an OS-enforced sandbox provides no network, an empty allowlisted environment, read-only target/tools, scratch-only writes, memory/CPU/disk limits and a short wall-clock timeout, use dummy recipient material. Exercise decrypt with integrity-valid encrypted ZLIB content containing 1, 16, 17 and 32 repeated syntactically valid supported-hash signature packets before one 1KiB literal packet; separately cover matched OPS/trailing-signature pairs. Instrument only parser retained-item counts and hasher update counts, varying payload from 1KiB to 2KiB at those small counts. Record exact input sizes and returned errors and stop at the first bounded proof of pre-rejection extra work; do not attempt exhaustion. Verify any fix bounds expanded metadata during parsing and rejects excess signature count before plaintext hashing; merely moving the existing count check cannot undo allocations already performed by parser construction.

**Deployment:** Ask the owner to identify the actual decryption process and enforced resource limits, whether the same worker/process serves other mailboxes or UI work, how cancellation interrupts parsing/hashing, and whether worker failure automatically recovers without repeatedly retrying the same message. Establish these from configuration or existing observations; do not inject a resource-exhausting message or terminate a live process.

## 3. Incoming verification omits signing-subkey consent to its primary

Fingerprint: `rust/incoming/signing-subkey-missing-primary-back-binding`

A remote certificate producer controlling primary B can construct its own valid user-ID certification and a signing-flag binding over the public signing subkey of primary A. Incoming source checks the B-to-subkey binding but does not check the subkey-to-B back-signature, so an unchanged genuine signature from that subkey may be reported Good with B's primary fingerprint and user IDs. Source-visible issuer matching, cryptographic data verification, accepted hashes, primary certificate standing, subkey revocation and expiry, and data-signature creation/expiry checks still apply; none authenticates the omitted reverse relationship. The producer must control B's secret primary and have B supplied among the caller's certificates. This does not establish impersonation of an unrelated trusted primary, data-signature forgery, or a meaningful host authorization consequence. No runtime result was observed.

### Claimed root cause

Cert::candidates accepts the newest primary-verified SubkeyBinding with the sign flag without requiring its embedded primary-key binding signature to verify with the subkey over this primary. The locally cached pinned rPGP 0.21.1 verify_subkey_binding implementation hashes primary plus subkey and verifies only with the primary; its separate verify_primary_key_binding operation provides the reverse check. rPGP's composed SignedPublicSubKey::verify_bindings and the sibling outbound policy explicitly require that reverse check, but incoming read_keys only parses and Cert::new does not call composed verify_bindings.

### Verified source trace

- **entrypoint:** `rust/src/engine.rs:592` (`verify_detached`). Accepts data, a potentially remote detached signature, and caller-supplied certificate bytes; parses the certificates and passes the parsed signature to check_signature. The remote certificate matters only if the host supplies it.
- **propagation:** `rust/src/engine.rs:486` (`Cert::candidates`). After matching the data signature's issuer to the subkey, checks an accepted binding hash and primary-to-subkey cryptographic verification, then selects the newest binding and recognizes verifying revocations.
- **propagation:** `rust/src/engine.rs:502` (`Cert::candidates`). Marks the subkey usable from signing flags, revocation and key expiry without checking a back-signature for this primary.
- **sink:** `rust/src/engine.rs:559` (`check_signature`). Following successful data-signature mathematics, algorithm and time checks, returns Good with the enclosing certificate's summary when that certificate is Valid and the candidate is usable.

### Evidence and controls

- `rust/src/engine.rs:473`. The complete candidate-selection body through line 506 never requests embedded_signature or verify_primary_key_binding; issuer matching still requires the actual subkey's fingerprint or key ID.
- `rust/src/engine.rs:457`. The signer summary's fingerprint is the enclosing primary key's fingerprint, while user IDs come from the primary-certified non-revoked users; line 554 obtains this summary for the Good result.
- `rust/src/engine.rs:199`. Incoming read_keys uses rPGP parsing and push_key, with no composed verify_bindings call. The inspected local rPGP parser and SignedPublicSubKey constructor retain typed binding signatures without cryptographically validating the reverse binding during parsing.
- `rust/src/engine/outbound.rs:497`. The sibling outbound signing policy requires an embedded signature and, at line 502, verifies it with the subkey against the current primary. This is calibration of the omitted check, not runtime reproduction.
- `rust/tests/outbound.rs:555`. The source regression removes embedded signatures, regenerates the outer binding using only the primary, and expects PolicyViolation from sign_detached. Incoming signing-subkey tests at rust/tests/engine.rs:376 cover Good, revocation and expiry but do not test this transplant. These tests were inspected, not executed.
- `rust/Cargo.toml:16`. Pins pgp exactly to 0.21.1. Its locally inspected packet/signature/types.rs:665-711 verifies only the primary-to-subkey direction; lines 720-764 implement the separate reverse check. Its composed/signed_key/public.rs:292-307 requires that reverse check for a signing-capable subkey, unlike the incoming custom policy.

### Exact blockers

- Target execution is not approved: required OS-enforced memory containment and disk quota have not been verified, so no target build, fixture or test was run.
- A bounded fixture has not observed whether verify_detached returns Good with primary B's exact fingerprint for a genuine signature by A's transplanted public signing subkey.
- The separate host's certificate acceptance, displayed signer selection and address-to-primary decisions are outside the inspected repository; no meaningful authorization or user-visible identity consequence has been observed.

### Safe resolution plan

**Local:** After all required execution controls are established, use only two dummy primaries A and B and one signing subkey S belonging to A, with fixed current timestamps, supported algorithms and accepted hashes. First verify S's genuine detached signature over a short fixed payload with A as a positive control. Construct B with its own valid self-certified user ID and a valid B-signed SubkeyBinding over S's unchanged public packet, with sign flag and no embedded back-signature. Supply only that B certificate to verify_detached for the unchanged signature and payload; record the exact result variant and returned primary fingerprint against independently recorded A, B and S fingerprints. Do not use S's secret material to construct B's binding. Include changed-payload and invalid-outer-binding rejection controls. After observing the minimum result, stop; separately evaluate a proposed back-signature check using absent and wrong-primary back-signatures as negative controls and a genuine A/S binding as the positive control. No retained execution artifact may be used without the parent-controlled promotion procedure.

**Deployment:** Have the host owner use only the two dummy identities to trace how the supplied B certificate becomes accepted, which returned primary fingerprint/user IDs are displayed, and whether any accepted-address decision changes because the signature is attributed to B. Record the exact acceptance condition and user-visible consequence without importing real identities or changing production trust. If the host rejects the certificate or shows no meaningful identity consequence, limit the impact claim accordingly.
