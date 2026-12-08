# Release signing keys

The ML-DSA-87 public keys that sign `checksums.txt` in each release, stored as
DER `SubjectPublicKeyInfo`. Every build trusts the keys listed in
`RELEASE_KEYS` in `../src/release_sig.rs`. Section 5 of `docs/RELEASING.md`
covers signing, checking a download by hand, and rotating the key.

Only public keys belong here.
