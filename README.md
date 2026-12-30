# certval-cli

`certval`, an openssl-style command-line tool for X.509 certificates, CRLs, OCSP, CMS and DER, with
certification path validation by [certval](https://github.com/carl-wallace/rust-pki): RFC 5280 and
RFC 5937, including certificate policies, name constraints and cross-certified (bridge) topologies.
CMS messages are encrypted, decrypted, signed and verified by
[certval-cms](https://github.com/carl-wallace/certval-cms).

```sh
cargo install certval-cli
```

This installs a command named `certval`. The subcommands take openssl's names; the flags are this
tool's own. Every command reads DER, or PEM where the file holds it.

## Commands

### `certval x509` describes a certificate

```text
$ certval x509 GoodCACert.crt
Subject:     CN=Good CA,O=Test Certificates 2011,C=US
Issuer:      CN=Trust Anchor,O=Test Certificates 2011,C=US
Serial:      02
Version:     V3
Not before:  2010-01-01T08:30:00Z
Not after:   2030-12-31T08:30:00Z
Public key:  RSA Encryption (1.2.840.113549.1.1.1), 2048 bits
Signature:   SHA256 with RSA Encryption (1.2.840.113549.1.1.11)
SHA-256:     86:D2:18:37:...:34:3F
Extensions:
    id-ce-keyUsage (2.5.29.15), critical
        KeyCertSign, CRLSign
    id-ce-basicConstraints (2.5.29.19), critical
        CA: true
    ...
```

`--subject`, `--issuer` and `--fingerprint` print one field alone. `--der-out FILE` also writes the
certificate as DER, which converts a PEM file.

### `certval crl` describes a CRL

Issuer, this and next update, the number of revoked certificates and the CRL's extensions.
`--revoked` lists each entry with its revocation date and reason.

### `certval asn1parse` dumps DER

One line per element, in `openssl asn1parse`'s layout, which is familiar enough to keep. Object
identifiers are named. `--nested` also opens OCTET STRING and BIT STRING contents that are
themselves DER, such as extension values and public keys.

### `certval verify` validates a certification path

```text
$ certval verify --anchor TrustAnchorRootCertificate.crt --chain GoodCACert.crt ValidCertificatePathTest1EE.crt
path 0: Valid
    anchor        CN=Trust Anchor,O=Test Certificates 2011,C=US
    intermediate  CN=Good CA,O=Test Certificates 2011,C=US
    target        CN=Valid EE Certificate Test1,O=Test Certificates 2011,C=US
```

Trust anchors come from `--anchor` files or from a store compiled into the binary, `--store fpki`
or `--store webpki_root_certs` (`--list-stores` lists them). `--chain` adds intermediates. Both
flags repeat, and a PEM file may hold several certificates, so a bundle can be named once. Every
path the sources can assemble is validated and reported, and a failure names the check that failed:

```text
path 0: SignatureVerificationFailure
```

Stores in CBOR, as pittv3 writes them (`--generate`, and `--generate --cbor-ta-store` for anchors)
and the certval-stores crates carry them, are named with `--ta-cbor` for trust anchors, used instead
of `--store` and combined with `--anchor`, and `--cbor` for CA certificates with their partial
paths. With `--store`, the `--cbor` store's certificates join the store's; otherwise it is used with
the anchors from `--anchor` or `--ta-cbor`. `--chain` certificates join the same pool, so a path may
run through store certificates and `--chain` certificates together:

```text
$ certval verify --ta-cbor interop-ta.cbor --cbor interop-ca.cbor --chain WidePoint_ECA_9.der signer.der
```

`--settings FILE` takes certval's JSON path validation settings: the time of interest, the initial
policy set, name constraint and key usage handling. Revocation is not checked unless
`--check-revocation` (or a settings file) asks for it, as with `openssl verify`. `--crl FILE`
(repeatable) names CRLs to consult first, as `openssl verify -CRLfile` does; beyond those, CRLs
and OCSP responses are fetched over the network. `--fetch` retrieves issuers the trust sources
lack, from the certificates' AIA and SIA URIs, until a fetch turns up nothing new, so a store of
anchors alone is enough.

`--crypto` chooses the implementation that hashes and verifies signatures; see [Choosing the
cryptography](#choosing-the-cryptography).

certval logs what it does to stderr when `RUST_LOG` asks: `RUST_LOG=certval=info` shows each
certificate's revocation status and whether a CRL or OCSP answered, `RUST_LOG=certval=debug` adds
each URI fetched. `--logging-config FILE` takes a log4rs YAML file instead (`settings/log.yaml` is
an example), for instance to log to a file. Both work with every command.

### `certval cms` encrypts, decrypts, signs and verifies

```sh
certval cms encrypt --recip alice.crt --recip bob.crt --in message.txt --out message.der
certval cms decrypt --in message.der --cert alice.crt --key alice.key --out message.txt
certval cms sign --in message.txt --cert signer.crt --key signer.key --out signed.der
certval cms verify --in signed.der --anchor ca.crt --out message.txt
```

```text
$ certval cms verify --in signed.der --anchor ca.crt
signer CN=signer: signature verified, certificate validated
```

`encrypt` makes an AuthEnvelopedData for a GCM `--content` algorithm (the default, AES-256-GCM) and
an EnvelopedData for CBC. Each recipient's certificate decides its recipient type: key transport
for an RSA key (`--key-transport`, RSAES-OAEP with SHA-256 by default), key agreement for an EC key
and a KEM for an ML-KEM key (`--kdf`, `--wrap` and `--ukm`). `decrypt` takes the recipient's
certificate and its PKCS #8 private key, or without them, a key the `--crypto` implementation
holds for a recipient the message names (see [Keys an implementation
holds](#keys-an-implementation-holds)).

`sign` signs with the PKCS #8 key for `--cert`, or without `--key`, with a key the `--crypto`
implementation holds, for `--cert`, `--email` or `--skid`. It signs with `--digest`, and `--pss`
for RSASSA-PSS. It
adds the content-type, message-digest and signing-certificate-v2 attributes; `--no-ess-cert-id`
leaves out the last. `--detached` leaves the content out, `--include none` leaves the signer's
certificate out, and `--certfile` adds certificates such as intermediates. `verify` verifies each
signer's signature, and with `--anchor` or `--store` validates its certificate too, through the CA
certificates the message contains and any `--chain`; `--chain` also supplies a signer's certificate
a message leaves out (`--include none`). `--fetch`, `--check-revocation` and `--crl` work as
they do for `certval verify`; revocation also consults the CRLs and RFC 5940 OCSP responses the
message carries. `--content` names the content of a detached
signature. `--policy` decides which signers must verify: `all-must-verify` (the default), every
signer; `first-valid`, at least one, stopping at the first that verifies; `report-all`, every signer
checked and reported, with success only when every signer verified.

Messages are read as DER or PEM and written as DER, or as PEM (`--outform pem`) labelled `CMS`,
which `openssl cms` reads with `-inform DER` or `-inform PEM`. S/MIME is neither read nor written.

### `certval ocsp` queries a responder

```sh
certval ocsp --issuer issuer.crt cert.crt          # responder taken from the certificate's AIA
certval ocsp --issuer issuer.crt --url http://ocsp.example cert.crt --nonce --out response.der
certval ocsp --response response.der               # describe a saved response
```

Prints the response status, the responder, and each certificate's status with its this and next
update, and with `--nonce` whether the nonce was echoed. **The response's signature is not
verified**, and the output says so: certval verifies OCSP responses as part of checking a path.
`certval verify --check-revocation` is the command that does that.

### `certval ts` requests and verifies timestamps

```sh
certval ts request --in file.bin --url http://timestamp.sectigo.com --anchor tsa-root.crt
certval ts request --in file.bin --url http://tsa.example --store <id> --hash sha384 --out file.tsr
certval ts query --in file.bin --hash sha384 --out file.tsq                # a request, not sent
certval ts verify --in file.tsr --data file.bin --anchor tsa-root.crt       # over the file
certval ts verify --in file.tsr --digest 5fe1e6... --anchor tsa-root.crt    # over a digest
certval ts verify --in file.tsr --query file.tsq --anchor tsa-root.crt      # as a request's answer
```

Hashes the file with the `--crypto` choice's hash providers (`--hash`, SHA-256 by default), sends an
RFC 3161 request with a random nonce, and verifies the response: the authority's signature and
certificate, validated from the trust anchors named as `verify` validates a certificate, and that
the response answers this request (its imprint, nonce and any `--policy` asked for). Prints the
time, policy, serial number and authority. `--query-out` and `--out` write the request and the
response (`.tsq` and `.tsr`); the response is written before it is verified.

`ts query` writes the same request without sending it, for an authority reached some other way.

`ts verify` checks a timestamp kept from earlier, a response or the token alone, the same way: over
a file (`--data`), over a digest computed with the algorithm the token names (`--digest`), or as
the answer to a saved request (`--query`, which needs a response), when the nonce and any policy
the request named are checked too.

### `certval tls` makes a TLS handshake and reports on the peer's certificate

```sh
certval tls client example.com --store webpki_root_certs
certval tls client 127.0.0.1:4433 --servername example.com --anchor root.crt
certval tls client example.com:8443 --anchor root.crt --revocation required --crl ca.crl
certval tls client example.com --anchor pq-root.crt --alternates
certval tls client example.com --store webpki_root_certs --tls12
certval tls server 127.0.0.1:4433 --cert server.crt --key server.p8 --anchor root.crt
```

`tls client` makes a TLS 1.3 or 1.2 handshake (`--tls13` or `--tls12` offers only that one) and
closes the connection. The server's certificate is judged
inside the handshake by [certval-rustls](https://github.com/carl-wallace/certval-rustls) (a git
dependency until it is published), as it would be in an application: nothing is fetched, and the
path runs through the trust anchors and intermediates named as `verify` names them and the
certificates the server sends. Prints what the server sent, accepted or not, then the protocol
version, cipher suite and key exchange group, and the path the certificate was accepted through,
with the DNS names and IP addresses the certificate is valid for, what settled each certificate's
revocation status, when revocation is checked, and the policies the path is valid for.

`--revocation` takes certval-rustls's levels, `required`, `required-for-end-entity`,
`when-available` and `off`, with status from `--crl` and a stapled OCSP response. `--alternates`
also tries the alternate certificates embedded in the server's certificate
(draft-davidben-lamps-turducken-certs, experimental) when the certificate itself has no valid path,
or before it with `--alternates=inner-first`, and says when one was accepted. `RUST_LOG=certval_rustls=debug` adds why a certificate or an
alternate was rejected.

AWS-LC performs the handshake's key exchange and record protection; the server's certificates and
its handshake signature are verified by the `--crypto` choice. This is not an `s_client`: there is
no session to type into and no STARTTLS.

When the server asks for a certificate, `tls client` presents the one named as `cms sign` names
its signer: `--cert` with `--key`, a PKCS #8 key that the `--crypto` choice signs the handshake
with, or `--cert`, `--email` or `--skid` alone for a key that choice holds in a keychain, a
certificate store or a PKCS #11 token. `--ca-cert` adds CA certificates to send after it. It then
says whether the server asked, which signature scheme the key signed with, and whether the server
refused the certificate. The scheme is chosen by the kind of key: RSASSA-PSS ahead of PKCS #1 v1.5
for RSA, the curve's own hash for ECDSA, and the key's one scheme for Ed25519 and ML-DSA. A key
holder that declines the scheme chosen fails the handshake: an RSA key that cannot sign with
RSASSA-PSS is used only with a server that does not offer it.

```sh
certval tls client 127.0.0.1:4433 --anchor root.crt --cert client.crt --key client.p8
certval tls client 127.0.0.1:4433 --anchor root.crt --crypto pkcs11 --pkcs11-module module.so --skid 3fa1...
```

`tls server` listens on the address given and takes connections, one at a time, until it is
interrupted, or until it has taken as many as `--connections` says, when it exits with success if
every client was accepted. It asks each client for a certificate and closes the connection once
the handshake ends. The client's certificate is judged inside the
handshake by certval-rustls's `CertvalClientVerifier`, from the same trust anchors, intermediates,
settings, `--revocation` level and CRLs as `tls client` takes, and the same is printed, less the
names. A client that sends no certificate is rejected. The names of the CAs that issue clients'
certificates, the lowest of the intermediates named, are sent to the client as hints. `--cert` is
the server's own certificate, followed by its CA certificates, and `--key` its PKCS #8 private
key, which AWS-LC signs the handshake with, whatever `--crypto` says. `openssl s_client -cert`
makes a counterpart:

```sh
certval tls server 127.0.0.1:4433 --cert server.crt --key server.p8 --anchor root.crt --connections 1 &
openssl s_client -connect 127.0.0.1:4433 -cert client.pem -key client-key.pem </dev/null
```

The server's own certificate may carry alternate certificates
(draft-davidben-lamps-turducken-certs): the server sends it as it would any other, with the CA
certificates of each alternate's path among `--cert`, and `tls client --alternates` is the
counterpart that tries them.

```sh
certval tls server 127.0.0.1:4433 --cert server.crt --cert intermediates.pem --key server.p8 --anchor root.crt &
certval tls client 127.0.0.1:4433 --servername example.com --anchor pq-root.crt --alternates
```

A client's certificate may carry them too. `tls server --alternates` tries them, in the order
`tls client` does, and says when one was accepted. Clients do not always send the CA
certificates of an alternate's path, browsers among them, so `--chain` names them. With
`--alternates` no CA names are sent as hints: they could name an alternate's issuer and not that of
the certificate the client holds, and the client would then not offer it.

```sh
certval tls server 127.0.0.1:4433 --cert server.crt --key server.p8 --anchor pq-root.crt --chain pq-ca.crt --alternates
```

### `certval ca` issues certificates, signs CRLs and answers OCSP requests

```sh
certval ca issue --csr alice.csr --cert ca.crt --key ca.key --eku email-protection --out alice.crt
certval ca issue --public-key kem.pub --subject "CN=Bob" --san-email bob@example.com \
    --key-usage key-encipherment --cert ca.crt --key ca.key --out bob.crt
certval ca issue --csr sub.csr --ca --path-len 0 --cert ca.crt --key ca.key --out sub.crt
certval ca crl --crl-number 2 --revoke 65:09:70:E1 --cert ca.crt --key ca.key --out ca.crl
certval ca ocsp --request req.der --issuer ca.crt --revoke 65:09:70:E1 \
    --cert ca.crt --key ca.key --out resp.der
```

For making test material with any implementation's keys: the CA's key is a PKCS #8 file, or
without `--key`, a key the `--crypto` implementation holds for `--cert` or `--skid` (see [Keys an
implementation holds](#keys-an-implementation-holds)), and it signs with `--digest`, or `--pss`
for RSASSA-PSS. `issue` needs a CA certificate whose key usage, if it has one, permits
keyCertSign; `crl`, cRLSign.

`issue` certifies the subject and key of a PKCS #10 request (`--csr`), whose signature it checks
and whose requested subject alternative names it copies, or a public key alone (`--public-key`,
with `--subject`), e.g. an ML-KEM key, which cannot sign a request. It adds subject and authority
key identifiers, and `--key-usage`, `--eku`, `--san-email` and `--san-dns`; `--ca` makes a CA
certificate (basic constraints, and keyCertSign and cRLSign unless `--key-usage` says otherwise).
The serial number is 16 random octets unless `--serial` gives one, and the certificate is valid
for `--days` (365) from now. Nothing else a request asks for is copied.

`crl` lists the `--revoke` serial numbers, with the CRL number and an authority key identifier
naming the CA's key, and a next update `--next-update-days` (7) away. `ocsp` answers each
certificate a request asks about: revoked when `--revoke` names it, good otherwise, and unknown for
a certificate of a CA other than `--issuer`. It echoes the request's nonce and includes the
responder's certificate. The responder is the CA, or a certificate the CA issued containing
id-kp-OCSPSigning.

Certificates and CRLs are written as DER, or with `--outform pem`, PEM; OCSP responses as DER.

### `certval req` makes a certificate request or a self-signed certificate

```sh
certval req --key alice.key --subject "CN=Alice" --san-email alice@example.com --out alice.csr
certval req --key root.key --subject "CN=Test Root" --x509 --ca --days 3650 --out root.crt
```

Signs with a key that has no certificate yet: a PKCS #8 key, taken into the `--crypto`
implementation as one, under software, OpenSSL, AWS-LC, Security.framework or CNG.
Security.framework holds an ML-DSA key in CryptoKit, with the `cryptokit` feature; CNG holds an RSA
or EC key, and an ML-DSA key where Windows' CNG has ML-DSA. PKCS #11 does not offer such keys yet.
A request asks for the extensions `--ca`, `--key-usage`, `--eku`, `--san-email` and `--san-dns`
choose, as `openssl req -addext` does; with `--x509`, a self-signed certificate contains them, with
`--days` and `--serial` as for `ca issue`. A key that cannot sign, such as an ML-KEM key, has no
request: `ca issue --public-key` certifies it.

### `certval pkcs12` puts a key and its certificate in a PKCS #12 file, and describes one

```sh
certval pkcs12 create --cert alice.crt --key alice.key --ca-cert ca.crt --out alice.p12
certval pkcs12 create --cert alice.crt --key alice.key --out alice.p12 --friendly-name "Alice"
certval pkcs12 inspect alice.p12
```

`create` writes the certificate, its PKCS #8 key and any `--ca-cert` certificates, through
[certval-pkcs12](https://github.com/carl-wallace/certval-pkcs12). The certificates and the key are
encrypted with PBES2 (`--kdf` chooses PBKDF2's function, HMAC-SHA-256 by default, and `--enc` the
cipher, AES-256-CBC by default), and the file carries a password-based MAC (`--mac`, HMAC-SHA-256
by default). `--iterations` applies to all three and is 600,000 by default. The certificate's bag
and the key's carry the same random `localKeyID`, and the certificate's a friendly name: its
subject's common name unless `--friendly-name` gives another. On Unix the file is created readable
by its owner only.

`inspect` prints how the file is protected, which needs no password: the MAC, and the encryption of
each encrypted safe and each shrouded key. It then opens the file and describes the certificate,
the key and each additional certificate, with their bags' friendly names and key identifiers. A
wrong password is an error, and so is a key bag that does not hold a PKCS #8 private key. A file
whose MAC is PBMAC1, or whose key is not shrouded, is described but not opened.

The password is `--password`, or the `CERTVAL_PKCS12_PASSWORD` environment variable, or is typed at
a prompt when neither is given; `create` asks for it twice. A password on the command line is
visible in process listings and shell history.

With the `legacy` feature, `create --legacy-pbe` protects the certificates and the key with
PKCS #12's own triple-DES or 128-bit RC2 scheme, `--mac hmac-sha1` is offered, and `inspect` opens
files protected by those and by 40-bit RC2: what older readers and writers use.

## Choosing the cryptography

`verify` and the `cms` commands take `--crypto`, which chooses the implementation that performs
their cryptographic operations:

| `--crypto` | Implementation | Offered |
|---|---|---|
| `software` | certval's and certval-cms's RustCrypto software (the default) | everywhere |
| `openssl` | the system's OpenSSL 3, through [certval-openssl](https://github.com/carl-wallace/certval-openssl) | with the `openssl` feature, not on Windows |
| `aws-lc` | AWS-LC, through [certval-awslc](https://github.com/carl-wallace/certval-awslc) | everywhere; its FIPS module with the `awslc-fips` feature |
| `security-framework` | Security.framework, through [certval-security-framework](https://github.com/carl-wallace/certval-security-framework); with the `cryptokit` feature, CryptoKit for ML-KEM-768/1024 and ML-DSA-65/87 signing and verification | macOS; `cryptokit` needs the 26 SDK to build and macOS 26 to run |
| `cng` | CNG, through [certval-cng](https://github.com/carl-wallace/certval-cng); ML-DSA-44/65/87 signing and verification, and ML-KEM-512/768/1024 encryption and decryption, where Windows' CNG has them | Windows |
| `pkcs11` | a PKCS #11 module, through [certval-pkcs11](https://github.com/carl-wallace/certval-pkcs11) | everywhere |

The choice is registered ahead of software, so software answers only what it declines; `--only`
leaves software out, so that every operation reaches the chosen implementation or fails. The private
key operations of `cms decrypt` and `cms sign` are performed by the chosen implementation either
way, so what its keys decline, such as ECDSA on P-256 with SHA-384 by AWS-LC, or ML-DSA signing by
Security.framework without `cryptokit`, fails with or without `--only`. A PKCS #8 `--key` is imported into the chosen implementation; PKCS #11 takes keys
only from its token.

`pkcs11` loads the module `--pkcs11-module` names and uses the token `--pkcs11-token` labels, or the
first slot with a token present. It hashes and verifies through the module, and decrypts and signs
with keys on the token after logging in with `--pkcs11-pin`; content encryption and the public key
side of enveloping are software's. The three flags can be given as `CERTVAL_PKCS11_MODULE`,
`CERTVAL_PKCS11_TOKEN_LABEL` and `CERTVAL_PKCS11_USER_PIN`, which keeps the PIN off the command
line.

Which of these are built in depends on the crate's [features](#crate-feature-flags). `certval
list-crypto` lists the ones a build offers:

```sh
certval list-crypto
```

### Keys an implementation holds

`security-framework`, `cng` and `pkcs11` hold keys, each with its certificate: the keychain's
identities, the current user's personal certificate store, and the token's certificates with the
private keys of the same `CKA_ID`. `certval cred list` lists them, showing each certificate's
subject, issuer, serial number, validity, public key, key usage, extended key usage, subject
alternative names and subject key identifier:

```sh
certval cred list --crypto security-framework
certval cred list --crypto pkcs11 --pkcs11-module /usr/lib/softhsm/libsofthsm2.so
```

Without `--key`, `cms decrypt` decrypts with the key the implementation holds for the first
recipient the message names that it holds one for, and `cms sign` signs with the key for `--cert`,
for a certificate containing `--email`, or for the subject key identifier `--skid`, as `cred list`
shows it. The key must be the only one that matches and permits signing; when several do, `sign`
lists them so that one can be chosen with `--skid`.

```sh
certval cms decrypt --in message.der --crypto security-framework
certval cms sign --in message.txt --email alice@example.com --out signed.der --crypto cng
```

## Crate Feature Flags

Four `--crypto` choices are built in without a feature:

- `software`, everywhere.
- `pkcs11`, everywhere.
- `security-framework`, on macOS. CryptoKit's ML-KEM and ML-DSA are opt-in, with the `cryptokit`
  feature below.
- `cng`, on Windows. CNG's ML-DSA and ML-KEM are always included, and used where the Windows
  version has them.

Four feature gates add the rest of the `--crypto` choices, and a fifth is for `pkcs12`.

- `awslc` is enabled by default. It offers `--crypto aws-lc` on AWS-LC's ordinary build, which
  needs a C compiler.
- `awslc-fips` offers `--crypto aws-lc` on AWS-LC's FIPS module in place of its ordinary build. It
  needs CMake and Go to build, and `awslc` off: aws-lc-rs refuses to build with both, so a FIPS
  build uses `--no-default-features`, and `--all-features` does not build.
- `openssl` offers `--crypto openssl`, through the system's OpenSSL 3, which it needs to build. Not
  offered on Windows.
- `cryptokit` adds CryptoKit to `--crypto security-framework`, for ML-KEM-768/1024 encryption and
  decryption and ML-DSA-65/87 signing and verification. It needs Xcode's Swift toolchain with the
  26 SDK to build and macOS 26 to run, and does nothing elsewhere.
- `legacy` adds PKCS #12's own password-based schemes (triple DES and RC2 with SHA-1) and the
  HMAC-SHA-1 MAC to `pkcs12`, for files exchanged with readers and writers that have no PBES2.

```sh
cargo install certval-cli --features openssl
cargo install certval-cli --no-default-features --features awslc-fips
```

On macOS and Windows, AWS-LC's FIPS module is built as a shared library; Linux x86_64 and aarch64
link it statically. On macOS the binary refers to it as `@rpath/libaws_lc_fips_<version>_crypto.dylib`
without setting an rpath, so `cargo run` finds it but running the binary directly does not, and
`cargo install` leaves a binary that refers to a build directory that no longer exists. To run a
FIPS build elsewhere, ship the library beside the binary and build with an rpath, for example
`RUSTFLAGS="-C link-arg=-Wl,-rpath,@executable_path"`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success; for `verify`, at least one path is valid; for `tls`, the peer's certificate was accepted |
| 1 | `verify` found no valid path; `ts request` or `ts verify`: the timestamp did not verify; `tls`: the peer's certificate was rejected, or a client sent none |
| 2 | an error: a file that cannot be read or decoded, a missing argument, a responder that cannot be reached |

## Not yet

`req` under `--crypto pkcs11` waits on certval-pkcs11 offering keys that have no certificate.
`pkcs12 inspect` does not yet validate the certificate it finds or write out what the file holds.

## Testing

`cargo test` runs the unit tests with no setup. The command tests run the binary against rust-pki's
example files, named by an environment variable; when it is unset they say so and pass.

```sh
CERTVAL_CLI_EXAMPLES=../rust-pki/certval/tests/examples cargo test
```

The CMS tests run the binary against `openssl cms` in both directions, under each `--crypto`
choice with `--only`: what openssl encrypts or signs, `certval cms` decrypts or verifies, and the
reverse, with RSA, EC, ML-KEM and ML-DSA keys from a CA they make with openssl. A case a choice
declines is run to see it fail with `--only`, then without, unless its key performs it.
`CERTVAL_CMS_OPENSSL` names the `openssl` command; when it is unset they say so and pass. ML-KEM
and ML-DSA need OpenSSL 3.5 or later, and ML-KEM in CMS 3.6; with an older openssl those cases
are skipped and say so.

```sh
CERTVAL_CMS_OPENSSL=$(command -v openssl) cargo test --features openssl -- --nocapture
```

The `ca` tests use the same openssl. Under each `--crypto` choice with `--only`, a P-256 CA and,
with OpenSSL 3.5 or later, an ML-DSA-65 CA, both made by openssl, issue a certificate from an
openssl request, sign a CRL revoking it and answer an openssl OCSP request about it; openssl
verifies each, and `certval verify` validates the certificate and, with the CRL, finds it
revoked. They also issue an ML-KEM certificate from a public key, and check what `ca` refuses.

One CMS test puts an EC key and its certificate on a PKCS #11 token, as token objects it removes
afterwards, then lists, signs with and decrypts with it through `--crypto pkcs11`. It reads
`CERTVAL_PKCS11_MODULE`, `CERTVAL_PKCS11_TOKEN_LABEL` and `CERTVAL_PKCS11_USER_PIN`, as
certval-pkcs11's tests do; with the module or PIN unset it says so and passes. CI runs it on
SoftHSM.

The `pkcs12` tests write a file from the example key and certificates and read it back, with each
choice of key derivation, cipher and MAC. With the same openssl, `openssl pkcs12` reads what
`pkcs12 create` writes and `pkcs12 inspect` reads what `openssl pkcs12 -export` writes, and each
refuses a wrong password. With the `legacy` feature they cover triple DES, RC2 and the SHA-1 MAC;
openssl writes 40-bit RC2 only with its legacy provider, and those files are skipped without it.

`scripts/openssl-interop.sh` runs a wider matrix against openssl than the tests do, and prints it:
every RSA, EC, ML-KEM and ML-DSA parameter set, each key transport, KDF, key wrap and content
algorithm, for `ca`, a CA of each signing key type and a delegated OCSP responder, for `req`, a request and
a self-signed certificate from each signing key, and for `ts`, openssl's timestamp authority with
each RSA and EC key, whose responses `ts verify` must verify where `openssl ts -verify` does, and
answering `ts query`'s requests, and for `tls`, `tls server` judging the client certificate
`openssl s_client` presents, from each signing key and two it must reject, and `openssl s_server`
verifying the certificate and handshake signature of `tls client`, with each signing key and one
certificate it must refuse, under every `--crypto` choice, PKCS #11 included when a module is named. For `pkcs12`, which takes no
`--crypto`, each signing key and each choice of key derivation, cipher and MAC goes both ways
between `pkcs12 create`, `pkcs12 inspect` and `openssl pkcs12`, in the software column. Each cell says whether the choice did
the case alone (`ok`), with software's help (`sw`), declined it (`no`), or failed. It is not part
of `cargo test`; `-h` gives its options.

```sh
cargo build --features openssl,cryptokit
OPENSSL=$(command -v openssl) scripts/openssl-interop.sh -c target/debug/certval
```

`scripts/openssl-tamper.sh` is the negative counterpart: openssl encrypts or signs, the script
changes one octet of one field (an encryptedKey, a KDF or wrap OID, the originator key, the GCM tag,
nonce or icvLen, the CBC padding, the signature, a signed attribute, the digestAlgorithm; for `ts`,
a timestamp response's status, signature, imprint, nonce, time, policy, serial number, ESSCertIDv2
and eContentType; for `pkcs12`, a file's MAC, MAC salt and iteration count and, in a file without a
MAC, the ciphertext, salt, IV and iteration count of the encrypted safe and of the shrouded key),
and certval must refuse the message for the reason the case names, under every `--crypto` choice.
Nothing authenticates a PKCS #12 file without a MAC, so those cases show that a failed decryption
is reported, not that every change is caught. Each
case runs unbroken first, as a control. Each cell says whether the choice refused it alone (`ok`),
with software's help (`sw`), or declined (`no`), or whether certval accepted the broken message
(`ACCEPTED`) or refused it for another reason (`REASON`). It is not part of `cargo test`; `-h`
gives its options.

```sh
OPENSSL=$(command -v openssl) scripts/openssl-tamper.sh -c target/debug/certval
```

On Windows, both scripts run under Git for Windows' bash with a `certval.exe` built there, which
offers `cng` in place of `openssl` and `security-framework`. Git's own openssl is 3.1, which
leaves the ML-DSA and ML-KEM rows out; `-s` names a newer one, such as the OpenSSL that
`winget install ShiningLight.OpenSSL.Light` installs. The scripts leave the shell's conversion of
POSIX paths to Windows ones on, which the binary needs, and exclude `-subj`'s `/CN=...` from it.

```sh
cargo build
scripts/openssl-interop.sh -c target/debug/certval -s "/c/Program Files/OpenSSL-Win64/bin/openssl"
```

## License

Apache-2.0 OR MIT.
