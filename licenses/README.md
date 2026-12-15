# Licence texts missing from published crates

Some crates on crates.io ship no licence file. Their texts are taken from the
upstream repository named in the crate's `Cargo.toml`, at a recorded commit,
into a directory here, and `scripts/third_party_licenses.py` uses them for
the crates listed in its `SUPPLIED` table. No crate needs one at present
(texts in a crate's `LICENSES/` directory are read directly).

**cx448** (BSD-3-Clause, <https://github.com/dignifiedquire/cx448>, commit
`58785c9ea154f646d03ccec4185f0a1ffa1c67e5`) ships no licence text, and its
repository has none either: there is no copyright notice to reproduce. It is
listed in the script as acknowledged. Its README also says "THIS CODE HAS NOT
BEEN AUDITED OR REVIEWED"; rPGP uses it for Ed448 and X448 keys only.

Recorded 25 November 2026. Since rPGP 0.22, bitfields ships its own
licence file and crc24 is no longer used, so their copies were removed
(15 December 2026).
