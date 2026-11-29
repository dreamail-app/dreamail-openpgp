What this repo does: dreamail-openpgp provides OpenPGP key handling, incoming verification/decryption, and outgoing key creation, signing and encryption through Rust and a C interface for Swift. It ships as a macOS XCFramework. This review assumes a personal email client with several accounts, background operations and potentially hostile messages and imported keys.

## Ponytail remediation — 29 November 2026

All eight numbered Ponytail findings below are addressed. The rest of this file
preserves the original audit of `9f1c2a0`; its source line numbers refer to that
revision. The three security leads are fixed (see "Security leads remediation" below); the audit's
incomplete final verification remains open. Ordinary development regression tests below do not validate those
separate security hypotheses.

| Item | Change | Regression evidence |
|---|---|---|
| 1 | One candidate password for the whole decryption ring | Two protected certificates; actual password-read counter stays at one for the matching key; correct, wrong and empty passwords |
| 2 | Reject immediately after the seventeenth distinct signature | Comparison counter stops at the first excess item; cleartext excess and duplicate cases |
| 3 | Reject over 64 detached packets in total, consistently across encodings | 64 duplicates accepted; distinct 65th rejected in binary, one armor block, two blocks and 65 blocks |
| 4 | Protect existing promotion gates with tests | Fake `gh`: old/new/wrong-SHA/failed/cancelled/missing runs and changed PR head; mocked `--no-checks` main path checks the actual lockfile and forbids real subprocess/network calls |
| 5 | Cover imported-key protection policy boundaries | Unsupported S2K/cipher/AEAD and each out-of-range Argon2 parameter rejected before unlock; accepted range endpoints and protected-key control |
| 6 | Cover certificate, pin and tie-break selection | Duplicate selected certificates rejected; valid pin works; equal-time subkeys in both orders, with and without a lower-priority explicit pin; actual encrypted-recipient fingerprint multiset matches the plan |
| 7 | Unlock the selected signing subkey once per call | Signing succeeds with a password callback that panics if read again; dependency secret types require zeroization on drop; original key stays encrypted; both signing operations retain round-trip coverage |
| 8 | Document duplicate top-level fields versus nested map keys | Last nested value retained; duplicate top-level field and invalid retained pin rejected |

Validation: **47 Rust tests passed** (4 unit, 32 incoming, 11 outgoing), using the
already installed GnuPG 2.4.9 for interoperability; **8 Python tests passed**,
including the scenario tables above; Clippy passed with warnings denied.
Independent OpenPGP.js checks passed in both directions for `modern` and
`nist_curves`. Focused, read-only Ponytail and security reviews found no actionable
issue in this change. Dependencies and public APIs are unchanged.

The system's GnuPG 2.5 initially failed the four tests that explicitly require
2.4; rerunning with the local 2.4.9 passed all four. No permanent tool or Git
configuration was changed. No new latency benchmark or XCFramework release build
was performed for this follow-up.

## Security leads remediation — 29 November 2026

All three security leads were reproduced with dummy keys generated at run
time, and are fixed in `rust/src/engine.rs`.

| Lead | Reproduced | Fix | Regression test |
|---|---|---|---|
| Signing subkey without back-signature (medium) | Bob's certificate binding Alice's public signing subkey made Alice's signature `Good` under Bob's fingerprint and user ID | A signing binding needs a verifying embedded back-signature, or the subkey is not tied to that certificate | `a_signing_subkey_without_a_back_signature_signs_for_nobody` |
| Authorization time not enforced (low) | An expired subkey binding and an expired primary self-signature still gave `Good` | The newest self-signature or binding that grants signing must be current: created no later than now plus clock skew, own expiry not passed; else `KeyNotValid` | `an_expired_or_future_subkey_binding_does_not_grant_signing`, `an_expired_or_future_self_signature_does_not_grant_signing` |
| Signature budget after expansion (medium) | 380,000 signature packets in a 45 MB encrypted, compressed message: 5.5 s and 1.6 GB before rejection; real compression expands without bound | Each compressed layer, also one under signatures, is parsed through a reader allowing 1 MiB before its message is built (`TooLarge` beyond); the signature count is checked before any plaintext is hashed. Same input: 0.2 s | `signature_metadata_inside_encrypted_content_is_bounded` |

Residual: signature packets placed directly inside the encrypted packet,
without compression, are bounded only by the 48 MiB input limit (about
1.5 GB and 4 s at that limit). Capping them needs a limit in rPGP's message
parser, or decrypting the session key outside rPGP, which this repository
does not do.

Review of these fixes, same day: a subkey bound without the sign flag is not
tied to the certificate either, and a Good result from any certificate wins
whatever their order; a self-signature or binding dated beyond the clock skew
is skipped, not blocking; data after a compressed packet is again read to the
end of the encrypted packet and authenticated, with only padding allowed.

## Original audit

## Audit status and scope

**Partial audit — final independent record verification is incomplete.** The service refused the first final verifier because of a usage limit; the remaining final checks were stopped. Each of the three security leads received a fresh independent source review, but none completed the separate final-record review. They remain `needs_validation`, without severity or a demonstrated exploit.

Reviewed revision: `9f1c2a0e5c6a3a0260a476dcbe6064f581bc613b`, branch `extension`, clean at audit start. Profile: standard. Scope: production Rust and C interface, tests/examples, build and maintenance scripts, workflows, manifests and maintained documentation. No compatible prior coverage ledger was found; no previous confirmations were carried forward. No agent budget was set; 19 agent invocations were attempted, including result-persistence follow-ups and the two final-verifier attempts.

Execution policy: source inspection and bounded local checks only. No target code, builds, tests or fixtures were executed in this audit because OS memory containment and scratch disk quota were not verified. Historical implementation tests are not fresh audit evidence. The reporting JSON validators were run; their success checks structure, not program behavior.

## Should fix

1. **Decrypt retries the same wrong password for every supplied certificate** (`rust/src/engine.rs:682`).
   - **What this is:** rPGP receives a list of possible passwords for unlocking a matching secret key.
   - **Problem:** The code repeats the one supplied password once per certificate. With N certificates and a wrong password, each matching key can repeat the same expensive password derivation N times; that list is not indexed by certificate.
   - **Fix:** Replace the expression with `key_passwords: vec![&password]`. Add a small two-locked-certificate regression with a derivation counter, and retain correct-password and error-mapping checks.
   - **If we skip it:** A wrong password makes multi-key decryption do needless repeated work. No elapsed-time or denial-of-service effect was measured.

2. **Reject excess distinct signatures before finishing duplicate checks** (`rust/src/engine.rs:572`).
   - **What this is:** `capped` removes identical signatures and allows at most 16 distinct results.
   - **Problem:** It searches the growing result list for every input before checking the limit. A cleartext message with many distinct parsed signatures does quadratic comparison work before rejection.
   - **Fix:** Check the limit immediately after adding a new distinct signature, and stop at the seventeenth. Add an excess-distinct-signature regression while preserving duplicate handling.
   - **If we skip it:** Inputs that must fail still cause avoidable work. The existing byte cap stays in place, but does not make this loop efficient.

3. **Detached verification silently omits a signature suffix** (`rust/src/engine.rs:602`).
   - **What this is:** Detached verification reads binary signature streams or one or more text-armored blocks.
   - **Problem:** Binary parsing takes only 64 packets; armor parsing takes up to 64 blocks and up to 64 packets in each. For 64 duplicate signatures followed by a distinct 65th, binary input omits the last result; armor can retain it if it is in a second block. The same signatures can therefore produce different result lists.
   - **Fix:** Use one complete-input limit policy for both encodings. Detect an excess suffix and return an explicit error rather than a successful prefix; add the 64-duplicates-plus-one boundary cases for binary, two blocks and 65 blocks.
   - **If we skip it:** Callers can receive an incomplete result list without being told. This review did not establish a forged signature or incorrect verification of any returned signature.

4. **Automatic promotion gates lack focused regression tests** (`scripts/merge_when_green.sh:23`; `scripts/upgrade_rpgp.py:309`).
   - **What this is:** The merge helper waits for a newly dispatched successful CI run on the exact proposed commit. The privileged upgrade path avoids running downloaded crate builds/tests while retaining dependency age/name gates.
   - **Problem:** Existing tests cover version/age helpers, and CI checks shell syntax, but do not protect these two authority decisions. A future edit could accept an old successful run, drop the head-commit check, or run crate code in the privileged path without a failing regression.
   - **Fix:** Add fake-`gh` cases for old runs, another commit, failed/cancelled CI, no new run and a changed PR head; assert exact-head matching on success. Add one mocked `--no-checks` main-path test for the actual lockfile gate and absence of build/test execution.
   - **If we skip it:** Important controls remain dependent on manual source review. No current bypass was found; automatic merging is the documented owner policy.

5. **Imported signing-key protection needs rejection-boundary tests** (`rust/src/engine/outbound.rs:556`).
   - **What this is:** Outgoing signing checks encrypted secret-key parameters before password derivation.
   - **Problem:** The tests do not exercise unsupported protection modes or Argon2 cost values just outside the allowed ranges. This is a security-sensitive early-rejection branch.
   - **Fix:** Add a small table for unsupported S2K/cipher/AEAD and out-of-range Argon2 parameters, expecting `PolicyViolation` before derivation. Include an accepted protected-key control.
   - **If we skip it:** A change that moves or weakens this check could pass existing tests. The present source check is in the correct order.

6. **Recipient-selection edge cases need direct tests** (`rust/src/engine/outbound.rs:532`; `rust/src/engine/outbound.rs:674`).
   - **What this is:** Selection rejects duplicate selected certificates, supports explicit encryption-subkey fingerprints and chooses deterministically among usable subkeys.
   - **Problem:** Tests for repeated recipient fingerprints do not cover duplicate selected certificates, a valid explicit subkey selection, or equal-time usable subkeys in reversed order.
   - **Fix:** Add those three cases and assert that planning and execution select the same fingerprint. Keep the existing reject-by-default behavior.
   - **If we skip it:** A regression could change which key receives mail while current selection tests remain green. No wrong selection was demonstrated in the current source.

## Nice to have

7. **Outgoing signing derives the same secret twice** (`rust/src/engine/outbound.rs:601`; `rust/src/engine/outbound.rs:617`).
   - **What this is:** `signer` unlocks the selected encrypted subkey to check the password; rPGP then unlocks it again when signing, including the sign-and-encrypt path.
   - **Problem:** Generated protected keys perform two Argon2 password derivations for one signature. The first unlocked value is discarded.
   - **Fix:** Use one owned temporary unlocked subkey for the same call, preserving `BadPassphrase` mapping and secret cleanup. Check those behaviors before adopting the optimization; do not add a persistent secret cache.
   - **If we skip it:** Signing retains an unnecessary derivation. The source-level count is two; wall-clock savings were not measured.

8. **Duplicate JSON-field documentation is broader than the parser** (`docs/OUTBOUND.md:49`; `rust/src/engine/outbound.rs:72`).
   - **What this is:** The documentation says duplicate option fields fail; `encryption_keys` is a normal ordered map.
   - **Problem:** Repeating a primary fingerprint inside that map keeps the last value under the pinned deserializer. Duplicate struct fields fail, but duplicate map keys do not.
   - **Fix:** State the distinction and test the chosen behavior. If all duplicate keys must fail, use a rejecting map deserializer instead.
   - **If we skip it:** Callers may rely on a stricter JSON contract than the implementation provides. Every retained subkey selection still has to pass the normal fingerprint and binding checks; no authorization bypass was established.

## Security audit — needs validation

**Confirmed vulnerabilities: none demonstrated.** This is not a clean security bill: runtime evidence and the final independent record pass are missing. The unresolved fingerprints are:

- `rust/incoming/signing-subkey-missing-primary-back-binding`
- `rust/incoming/authorization-signature-time-not-enforced`
- `rust/incoming/decrypted-signature-budget-after-expansion-and-hashing`

| Lead | Source path | Exact missing evidence | Bounded next step | Owner-side check |
|---|---|---|---|---|
| Signing-subkey consent to the primary is not checked incoming | `engine.rs:473–559`; outbound comparison `outbound.rs:497` | No observed result for a transplanted public subkey; host identity consequence unknown | Two dummy primaries, one genuine signature, valid outer binding without reverse binding; record exact returned primary fingerprint | Trace dummy certificate acceptance and displayed identity; do not assume trust in an unrelated primary |
| Incoming signing authorizations have no effective-time check | `engine.rs:391–502`; data decision `:558` | No observed result for a fresh signature made after its binding signature expired | Valid reverse binding, expired binding signature, current key and fresh data signature; compare current-authority control | Inspect how the accepted primary and `Good` result are used; no test mail needed |
| Signature budget is checked after expansion and hashing | `engine.rs:687–712` | No measured bounded parser/hasher growth; host worker sharing unknown | Dummy encrypted fixtures with 1/16/17/32 signature packets and 1–2 KiB plaintext; count retained items/hash updates and stop before exhaustion | Inspect process limits, cancellation and recovery from existing configuration |

All three also require verified execution containment before fixture work. The exact source traces, strongest controls, blockers and safe plans are in [NEEDS-VALIDATION.md](NEEDS-VALIDATION.md); structured records are in [findings.json](findings.json). No severity is assigned.

## Positive source patterns

- Outgoing operations recheck the actual keys and explicit accepted primary fingerprints. Planning does not grant later execution authority, and errors do not fall back to plaintext.
- Outgoing policy requires verified bindings, current authorization signatures and a signing-subkey reverse binding. The incoming discrepancies above are not silently treated as equivalent policy.
- Integrity-protected decryption is read before returning plaintext; failures have no plaintext fallback. Input, returned plaintext, ESK and output limits are explicit.
- Release paths bind commit identity, artifact checksums and successful CI; write-capable publication is separated from crate-code checks. Dependency and action revisions are pinned.

## Coverage and limits

The ledger contains 25 units: 19 covered, 6 candidate, 0 blocked, 0 deferred, 0 out_of_scope. All assigned source units have evidence-bearing dispositions; none is left planned or in progress. Six candidate units link to the three leads above; they are not six separate vulnerabilities. A first critic added framing and pre-authentication-work gaps, which received a second hunter pass. The post-wave critic and a distinct final coverage critic then found no additional uncovered invariant. Those are source-coverage checks, not the missing final finding-record verification or runtime proof.

The separate DreaMail app, real GitHub settings, live releases, upstream cryptographic internals beyond cited dependency contracts, and third-party license prose/vendor assistant instructions are outside scope. Four lower-priority notes were omitted from the numbered list: legacy/new ABI helper consolidation, armor-copy savings, stricter partial-armor error semantics and a broader incoming work budget. Incoming authorization regression gaps are included in the security leads rather than duplicated as extra findings. The two promotion-test notes are combined in item 4.

**Verdict:** Fix the repeated-password list, early distinct-signature limit and incomplete detached-result behavior first. Validate the three incoming-policy leads before claiming receiver policy equivalence with the outgoing path. This audit remains partial until final independent record verification is available.

**Lean:** No dependency removal or measured line reduction is justified by this pass. The first fix replaces one expression; no new framework is needed.

**Not checked:** No target builds, tests, runtime fixtures, benchmarks or live services were run. No host trust/UI effect, resource exhaustion, crash or forged signature was demonstrated. Prior implementation test results do not close these gaps.
