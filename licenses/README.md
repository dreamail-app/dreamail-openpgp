# Licence texts missing from published crates

Some crates on crates.io ship no licence file. Their texts are taken from the
upstream repository named in the crate's `Cargo.toml`, at a recorded commit,
into a directory here, and `scripts/third_party_licenses.py` uses them for
the crates listed in its `SUPPLIED` table. No crate needs one at present
(texts in a crate's `LICENSES/` directory are read directly).

Recorded 25 November 2026. Since rPGP 0.22, bitfields ships its own
licence file and crc24 is no longer used, so their copies were removed
(15 December 2026). Since rPGP 0.23, `cx448`, which had no licence
text anywhere, is no longer used.
