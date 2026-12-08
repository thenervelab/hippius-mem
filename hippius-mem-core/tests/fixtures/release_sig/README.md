# Release signature fixtures

Test data for `hippius-mem-core/src/release_sig.rs`. It was made with OpenSSL 3.5
and two throwaway ML-DSA-87 keys whose private halves were deleted. No build
trusts either key, and a test fails if one is ever pinned as a release key.

- `TEST-ONLY-key-a.pub.der`, `TEST-ONLY-key-b.pub.der`: public keys, DER
  `SubjectPublicKeyInfo`.
- `checksums.txt`: `shasum -a 256` of the two stand-in archives.
- `checksums.txt.sig`: key A's signature under the release context string.
- `checksums.txt.no-context.sig`: key A's signature with no context string,
  which must be refused.

To make a new set:

```sh
O="$(brew --prefix openssl@3)/bin/openssl"
"$O" genpkey -algorithm ML-DSA-87 -out a.key
"$O" pkey -in a.key -pubout -outform DER -out TEST-ONLY-key-a.pub.der
"$O" pkeyutl -sign -rawin -inkey a.key -in checksums.txt -out checksums.txt.sig \
  -pkeyopt "context-string:hippius-mem release checksums v1"
rm a.key
```
