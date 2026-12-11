Ed25519 test material, copied from certval-cms's `tests/examples/ed25519` (made there by
`generate.sh` with `openssl cms -sign`, SHA-512 digest per RFC 8419): `root.der`, a self-signed
Ed25519 root; `signed.der`, a SignedData from an Ed25519 signer the root issued, carrying the
signer's certificate; `signer.der`, that certificate, extracted with `openssl cms -verify -signer`.
Valid until 2126.
