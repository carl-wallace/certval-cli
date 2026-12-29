A TLS server certificate that carries an alternate certificate
(draft-davidben-lamps-turducken-certs), with what both chain to: `test/certs/turducken-chain-*.pem`
of <https://github.com/openssl/openssl/pull/34225> at `cc965201c0d8d7c296d8d266d50682314f6b1db1`,
under OpenSSL's Apache-2.0 license, converted from PEM to DER and otherwise unchanged. The pull
request was open at the time.

- `cert.der`: the server's certificate, for `turducken.example`, issued by the classical
  intermediate and carrying an alternate issued by the ML-DSA intermediate.
- `key.p8`: its private key, PKCS #8. A test key, published with the certificate.
- `classical-intermediate.der`, `root.der`: the certificate's own path.
- `mldsa-intermediate.der`, `mldsa-root.der`: the alternate's path.

Valid until 2036.
