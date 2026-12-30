# Changelog
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), except that
an increase to the minimum supported Rust version is not treated as a breaking change.

## [Unreleased]

- `tls client` presents a certificate when the server asks for one: `--cert` with `--key`, signed
  by the `--crypto` choice, or `--cert`, `--email` or `--skid` for a key that choice holds in
  a keychain, a certificate store or a PKCS #11 token, with `--ca-cert` for the CA certificates to
  send.
- `pkcs12 create` puts a certificate, its PKCS #8 key and any CA certificates in a PKCS #12 file,
  and `pkcs12 inspect` reports how a file is protected and what it holds, through certval-pkcs12
  (a git dependency until it is published). The password is `--password`, the
  `CERTVAL_PKCS12_PASSWORD` environment variable or a prompt. The `legacy` feature adds PKCS #12's
  own triple-DES and RC2 schemes and the HMAC-SHA-1 MAC.
- `tls server` listens for a TLS client, asks it for a certificate and reports how certval-rustls's
  client verifier judged it. `--cert` and `--key` name the server's own certificate and PKCS #8 key.
  It serves until interrupted, or for as many connections as `--connections` says.
  Its certificate may carry alternate certificates for `tls client --alternates` to try, and its
  own `--alternates` tries those in a client's certificate.
- `tls client` connects to a TLS server and reports how its certificate was judged by
  certval-rustls (a git dependency until it is published): what the server sent, the protocol
  version, cipher suite
  and key exchange group, and the path the certificate was accepted through, with the names it is
  valid for, what settled each certificate's revocation status and the policies the path is valid
  for. `--revocation` takes certval-rustls's levels, `--tls12` and `--tls13` offer one version
  only, and `--alternates` also tries alternate certificates
  (draft-davidben-lamps-turducken-certs, experimental), before the certificate itself with
  `--alternates=inner-first`.
- `ts request` requests a timestamp from an RFC 3161 authority and verifies the response,
  `ts query` writes a request without sending it, and `ts verify` verifies a saved response or
  token over a file, a digest or the request it answers, through certval-tsp (a git dependency
  until it is published). `--chain` certificates can supply the authority's certificate when the
  token does not carry it.

## [0.1.0-rc.4] - 2026-12-11

- `verify` and `cms verify` take `--ta-cbor`, a trust anchor store in CBOR, used instead of
  `--store` and combined with `--anchor`, and `--cbor`, a CA store in CBOR with its partial paths,
  as pittv3 writes them. With `--store`, the `--cbor` store's certificates join the store's;
  otherwise it is used with the anchors named by `--anchor` or `--ta-cbor`.
- `--chain` certificates join the store's certificate source, with its partial paths extended,
  rather than being held in a source of their own, so a path can run through store certificates
  and `--chain` certificates together: a signer whose issuer is given with `--chain` and whose
  issuer's issuer is in the store now validates.
- `verify` and `cms verify` take `--fetch`, which retrieves issuers the trust sources lack from
  the certificates' AIA and SIA URIs. Both build and validate through certval's
  `build_and_validate`. `cms verify` checks revocation as `verify` does: `--check-revocation`
  (or the settings) turns it on, and status comes from `--crl`, the CRLs and OCSP responses the
  message carries, and the network, where before it came from `--crl` only.
- Logging: `RUST_LOG` filters certval's log messages to stderr, or `--logging-config` takes a
  log4rs YAML file (`settings/log.yaml` is an example).
- Ed25519 signatures are verified, in certificates, CRLs and SignedData, with certval's software
  Ed25519 behind every `--crypto` choice (not with `--only` for a provider without it).
- Requires certval 0.2.0-rc.6 and certval-cms 0.1.0-rc.4.

## [0.1.0-rc.3] - 2026-12-08

- `list-crypto` lists the `--crypto` implementations the build offers, which follow the platform
  and the crate's features.
- `cms verify --policy` takes `all-must-verify` (the default), `first-valid` or `report-all`, after
  certval-cms's `SignerPolicy`; `all` and `any` are gone. `first-valid` is the pass/fail `any` was,
  and lists the signers it did not check. `report-all` checks and reports every signer, and succeeds,
  writing `--out`, only when every signer verified.
- `cms verify --chain` certificates also supply a signer's certificate the message leaves out
  (`cms sign --include none`), with or without `--anchor` or `--store`.
- Requires certval-cms 0.1.0-rc.3, the 0.1.0-rc.2 providers and certval 0.2.0-rc.5.

## [0.1.0-rc.2] - 2026-11-15

- The `cms` commands read messages encoded in BER, as Bouncy Castle and `openssl cms -stream` write
  them, through certval-cms 0.1.0-rc.2.

## [0.1.0-rc.1] - 2026-11-12

- `verify` checks ML-DSA and SLH-DSA signatures: certval is built with its `pqc` feature.
- `cms encrypt`, `cms decrypt`, `cms sign` and `cms verify`, by certval-cms: EnvelopedData and
  AuthEnvelopedData to RSA (key transport), EC (key agreement) and ML-KEM (KEM) recipients, and
  SignedData with RSA PKCS #1 v1.5 and RSASSA-PSS, ECDSA and ML-DSA, detached or not, with each
  signer's certificate validated against trust anchors or a store when named.
- `--crypto` chooses the implementation that performs the cryptographic operations of `verify` and
  the `cms` commands: certval's software, or with the `openssl` feature, OpenSSL through
  certval-openssl. `--only` leaves software out.
- `--crypto` also offers AWS-LC (its FIPS module with the `awslc-fips` feature), Security.framework
  on macOS, CNG on Windows, and a PKCS #11 module, named with `--pkcs11-module`, `--pkcs11-token`
  and `--pkcs11-pin`. A `--key` file is imported into the chosen implementation.
- The `cryptokit` feature gives `--crypto security-framework` CryptoKit's ML-KEM-768 and ML-KEM-1024,
  for encryption and for decryption with a PKCS #8 key, and ML-DSA-65 and ML-DSA-87, for signing
  with a PKCS #8 key and for verification.
- `cred list` lists the keys the keychain, the current user's certificate store or a PKCS #11 token
  holds, and without `--key`, `cms decrypt` and `cms sign` use them: decrypting by the message's
  recipient identifiers, and signing with the key chosen by `--cert`, `--email` or `--skid`.
- `ca issue`, `ca crl` and `ca ocsp` issue certificates (from a request or a public key), sign
  CRLs and answer OCSP requests with a CA's key, as a file or held by the `--crypto`
  implementation, through certval-cms's `CredentialSigner`.
- `req` makes a certificate request, or with `--x509` a self-signed certificate, with a PKCS #8 key
  taken into the `--crypto` implementation as a key with no certificate (certval-cms's `SigningKey`):
  software, OpenSSL, AWS-LC, Security.framework, with CryptoKit for ML-DSA, or CNG, for RSA and EC
  keys and for ML-DSA keys where Windows' CNG has ML-DSA.
- `--crypto cng` signs and verifies ML-DSA-44, -65 and -87 where Windows' CNG has ML-DSA, through
  certval-cng: `cms sign`, `cms verify`, `verify`, `ca` and `req`. It encrypts to and decrypts for
  ML-KEM-512, -768 and -1024 recipients where CNG has ML-KEM.

## [0.1.0-rc.1] - 2026-10-31

Initial release of the `certval` command: `x509`, `crl`, `asn1parse`, `verify` (path validation by
certval, against anchor files or a compiled-in FPKI or webpki store, with optional revocation
checking against CRL files or over the network) and `ocsp` (query a responder or describe a saved response). MSRV 1.89.
