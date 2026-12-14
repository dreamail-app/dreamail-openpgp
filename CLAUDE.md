# Project instructions

This repository is part of DreaMail (https://github.com/bateman/dreamail): the
OpenPGP engine it links as a prebuilt `binaryTarget`. DreaMail's `CLAUDE.md`
applies here too: communication style, review tiers, the owner writes in
Italian (answer in Italian; code, commits and documents stay in English).

Reviews follow DreaMail's tiers, before the merge, with the skills in
`.claude/skills` (copied from DreaMail): `ponytail-review` in `full` mode,
and for a Standard change the `security-audit` in parallel. Almost every
change here is Standard (CI, dependencies, release, `engine.rs`).

Rules specific to this repository:

- Incoming and outbound OpenPGP operations (owner's decision, 28 November
  2026). Outbound policy v1: v6 keys, SHA-256, AES-GCM. Signing also accepts
  v4 EdDSALegacy keys and the primary key (DreaMail DEC-230, 13 December
  2026). Encryption also accepts v4 keys, Cv25519 or RSA of 3072 bits or
  more, with SEIPD v1 (MDC) whenever a key lacks SEIPD v2, and generation
  has a `v4_compatible` profile (DreaMail DEC-234, 14 December 2026).
- Never write cryptography by hand: everything cryptographic is rPGP's. The
  policy in `rust/src/engine.rs` (algorithms, hashes, validity, limits) is
  ours and is reviewed as security-critical code.
- Dependencies are pinned: `rust/Cargo.lock` is committed and every build
  uses `--locked`; GitHub Actions are pinned by full commit SHA. Run
  `scripts/third_party_licenses.py` after any change to `Cargo.lock`.
- No key material in the repository: tests generate keys at run time.
- Nothing logs. Never install a `log` logger in a process that links this
  library.
- Releases only through the Release workflow, then the commit that sets
  `version` and `checksum` in `Package.swift`. Never push to `main`
  directly; branch names never contain "claude".
- rPGP upgrades and their release are automatic (owner's decision, 26
  November 2026): the Upgrade rPGP workflow merges an upgrade that passes
  every check without review, and the Release workflow merges the
  `Package.swift` pull request once CI passes. Any other change, `engine.rs`
  included, is still reviewed.
