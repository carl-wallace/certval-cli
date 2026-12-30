//! Runs the `certval` binary against rust-pki's example files and checks what it prints and how it
//! exits.
//!
//! The files are not carried here. `CERTVAL_CLI_EXAMPLES` names rust-pki's
//! `certval/tests/examples` directory; when it is unset each test says so and passes, so `cargo
//! test` is green on a machine without the checkout and covers what it says on one with it.
//! The files in `tests/examples` are carried here, and their tests always run. One of those makes
//! TLS handshakes over loopback.
//!
//! Exit codes: 0 for success (and for `verify`, a valid path), 1 for a `verify` that found no valid
//! path, 2 for an error such as an unreadable file or a missing argument.

use std::{
    io::{BufRead, BufReader, Read},
    path::PathBuf,
    process::{Child, ChildStdout, Command, Stdio},
};

const EXAMPLES: &str = "CERTVAL_CLI_EXAMPLES";

fn examples() -> Option<PathBuf> {
    match std::env::var(EXAMPLES) {
        Ok(dir) if !dir.trim().is_empty() => Some(PathBuf::from(dir)),
        _ => {
            println!("skipped, {EXAMPLES} is not set");
            None
        }
    }
}

fn pkits(examples: &std::path::Path, name: &str) -> String {
    examples
        .join("PKITS_data_2048/certs")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

/// Runs the binary and returns its exit code, standard output and standard error.
fn certval(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_certval"))
        .args(args)
        .output()
        .expect("the certval binary runs");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn x509_describes_a_ca_certificate() {
    let Some(ex) = examples() else { return };
    let (code, out, _) = certval(&["x509", &pkits(&ex, "GoodCACert.crt")]);
    assert_eq!(code, 0);
    assert!(
        out.contains("Subject:     CN=Good CA,O=Test Certificates 2011,C=US"),
        "{out}"
    );
    assert!(
        out.contains("RSA Encryption (1.2.840.113549.1.1.1), 2048 bits"),
        "{out}"
    );
    assert!(out.contains("CA: true"), "{out}");
    assert!(out.contains("KeyCertSign, CRLSign"), "{out}");
}

#[test]
fn x509_single_fields() {
    let Some(ex) = examples() else { return };
    let (_, subject, _) = certval(&["x509", "--subject", &pkits(&ex, "GoodCACert.crt")]);
    assert_eq!(subject.trim(), "CN=Good CA,O=Test Certificates 2011,C=US");
    let (_, issuer, _) = certval(&["x509", "--issuer", &pkits(&ex, "GoodCACert.crt")]);
    assert_eq!(
        issuer.trim(),
        "CN=Trust Anchor,O=Test Certificates 2011,C=US"
    );
    let (_, fp, _) = certval(&["x509", "--fingerprint", &pkits(&ex, "GoodCACert.crt")]);
    assert_eq!(fp.trim().split(':').count(), 32, "{fp}");
}

#[test]
fn x509_refuses_what_is_not_a_certificate() {
    let Some(ex) = examples() else { return };
    let crl = ex.join("PKITS_data_2048/crls/GoodCACRL.crl");
    let (code, _, err) = certval(&["x509", &crl.to_string_lossy()]);
    assert_eq!(code, 2);
    assert!(err.contains("not a certificate"), "{err}");
}

#[test]
fn crl_counts_and_lists_revoked_certificates() {
    let Some(ex) = examples() else { return };
    let crl = ex.join("PKITS_data_2048/crls/GoodCACRL.crl");
    let (code, out, _) = certval(&["crl", "--revoked", &crl.to_string_lossy()]);
    assert_eq!(code, 0);
    assert!(out.contains("Revoked:      2"), "{out}");
    assert!(out.contains("KeyCompromise"), "{out}");
}

#[test]
fn asn1parse_dumps_the_structure() {
    let Some(ex) = examples() else { return };
    let (code, out, _) = certval(&["asn1parse", &pkits(&ex, "GoodCACert.crt")]);
    assert_eq!(code, 0);
    let first = out.lines().next().unwrap_or_default();
    assert!(
        first.contains("0:d=0") && first.contains("cons: SEQUENCE"),
        "{first}"
    );
    assert!(out.contains("SHA256 with RSA Encryption"), "{out}");
    let (_, nested, _) = certval(&["asn1parse", "--nested", &pkits(&ex, "GoodCACert.crt")]);
    assert!(nested.lines().count() > out.lines().count());
}

#[test]
fn verify_accepts_a_valid_path() {
    let Some(ex) = examples() else { return };
    let (code, out, _) = certval(&[
        "verify",
        "--anchor",
        &pkits(&ex, "TrustAnchorRootCertificate.crt"),
        "--chain",
        &pkits(&ex, "GoodCACert.crt"),
        &pkits(&ex, "ValidCertificatePathTest1EE.crt"),
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("path 0: Valid"), "{out}");
    assert!(out.contains("intermediate  CN=Good CA"), "{out}");
}

#[test]
fn verify_names_the_check_that_failed() {
    let Some(ex) = examples() else { return };
    let (code, out, _) = certval(&[
        "verify",
        "--anchor",
        &pkits(&ex, "TrustAnchorRootCertificate.crt"),
        "--chain",
        &pkits(&ex, "GoodCACert.crt"),
        &pkits(&ex, "InvalidEESignatureTest3EE.crt"),
    ]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("SignatureVerificationFailure"), "{out}");
}

#[test]
fn verify_says_when_there_is_no_path() {
    let Some(ex) = examples() else { return };
    let (code, out, _) = certval(&[
        "verify",
        "--anchor",
        &pkits(&ex, "TrustAnchorRootCertificate.crt"),
        &pkits(&ex, "ValidCertificatePathTest1EE.crt"),
    ]);
    assert_eq!(code, 1);
    assert!(out.contains("no candidate paths"), "{out}");
}

#[test]
fn verify_finds_a_path_straight_from_an_anchor_without_chain() {
    let Some(ex) = examples() else { return };
    let (code, out, _) = certval(&[
        "verify",
        "--anchor",
        &pkits(&ex, "GoodCACert.crt"),
        &pkits(&ex, "ValidCertificatePathTest1EE.crt"),
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("anchor        CN=Good CA"), "{out}");
}

/// Runs `verify --check-revocation` on `target` beneath Good CA, with the PKITS CRLs named in `crls`.
fn verify_with_crls(ex: &std::path::Path, target: &str, crls: &[&str]) -> (i32, String, String) {
    let crl_paths: Vec<String> = crls
        .iter()
        .map(|name| {
            ex.join("PKITS_data_2048/crls")
                .join(name)
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let anchor = pkits(ex, "TrustAnchorRootCertificate.crt");
    let chain = pkits(ex, "GoodCACert.crt");
    let target = pkits(ex, target);
    let mut args = vec![
        "verify",
        "--check-revocation",
        "--anchor",
        &anchor,
        "--chain",
        &chain,
    ];
    for crl in &crl_paths {
        args.extend(["--crl", crl]);
    }
    args.push(&target);
    certval(&args)
}

#[test]
fn verify_checks_revocation_against_named_crls() {
    let Some(ex) = examples() else { return };
    let crls = ["TrustAnchorRootCRL.crl", "GoodCACRL.crl"];
    let (code, out, _) = verify_with_crls(&ex, "ValidCertificatePathTest1EE.crt", &crls);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("path 0: Valid"), "{out}");

    let (code, out, _) = verify_with_crls(&ex, "InvalidRevokedEETest3EE.crt", &crls);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("CertificateRevokedEndEntity"), "{out}");
}

#[test]
fn verify_rejects_a_crl_file_that_holds_no_crl() {
    let Some(ex) = examples() else { return };
    let not_a_crl = pkits(&ex, "GoodCACert.crt");
    let (code, _, err) = certval(&[
        "verify",
        "--crl",
        &not_a_crl,
        "--anchor",
        &pkits(&ex, "TrustAnchorRootCertificate.crt"),
        &pkits(&ex, "ValidCertificatePathTest1EE.crt"),
    ]);
    assert_eq!(code, 2);
    assert!(err.contains("not a CRL"), "{err}");
}

#[test]
fn verify_reads_a_pem_bundle() {
    let Some(ex) = examples() else { return };
    let mut bundle = String::new();
    for name in ["TrustAnchorRootCertificate.crt", "GoodCACert.crt"] {
        let der = std::fs::read(pkits(&ex, name)).unwrap();
        bundle.push_str(
            &pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &der).unwrap(),
        );
    }
    let path = std::env::temp_dir().join(format!("certval-cli-bundle-{}.pem", std::process::id()));
    std::fs::write(&path, bundle).unwrap();
    let bundle_path = path.to_string_lossy().into_owned();

    let (code, out, _) = certval(&[
        "verify",
        "--anchor",
        &bundle_path,
        "--chain",
        &bundle_path,
        &pkits(&ex, "ValidCertificatePathTest1EE.crt"),
    ]);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(code, 0, "{out}");
}

#[test]
fn verify_needs_anchors_or_a_store() {
    let Some(ex) = examples() else { return };
    let (code, _, err) = certval(&["verify", &pkits(&ex, "ValidCertificatePathTest1EE.crt")]);
    assert_eq!(code, 2);
    assert!(err.contains("--anchor"), "{err}");
}

#[test]
fn verify_lists_the_stores_it_contains() {
    let (code, out, _) = certval(&["verify", "--list-stores"]);
    assert_eq!(code, 0);
    assert!(out.contains("fpki"), "{out}");
    assert!(out.contains("webpki_root_certs"), "{out}");
}

#[test]
fn ocsp_describes_a_saved_response() {
    let Some(ex) = examples() else { return };
    let response = ex.join("amazon.com/2-ocsp.ocspResp");
    let (code, out, _) = certval(&["ocsp", "--response", &response.to_string_lossy()]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Status:        Successful"), "{out}");
    assert!(out.contains("status       good"), "{out}");
    assert!(out.contains("not verified"), "{out}");
}

#[test]
fn list_crypto_lists_the_implementations_built_in() {
    let (code, out, _) = certval(&["list-crypto"]);
    assert_eq!(code, 0);
    assert!(out.contains("software"), "{out}");
    assert!(out.contains("aws-lc"), "{out}");
    assert!(out.contains("pkcs11"), "{out}");
    #[cfg(target_os = "macos")]
    assert!(out.contains("security-framework"), "{out}");
    #[cfg(windows)]
    assert!(out.contains("cng"), "{out}");
    assert_eq!(
        out.contains("openssl"),
        cfg!(all(feature = "openssl", not(windows))),
        "{out}"
    );
}

/// The Ed25519 files carried in `tests/examples/ed25519`, unlike the rust-pki ones above.
fn ed25519(name: &str) -> String {
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/examples/ed25519/").to_owned() + name
}

#[test]
fn verify_validates_an_ed25519_path() {
    let (code, out, _) = certval(&[
        "verify",
        "--anchor",
        &ed25519("root.der"),
        &ed25519("signer.der"),
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("path 0: Valid"), "{out}");
}

#[test]
fn cms_verify_validates_an_ed25519_signer() {
    let (code, out, err) = certval(&[
        "cms",
        "verify",
        "--in",
        &ed25519("signed.der"),
        "--anchor",
        &ed25519("root.der"),
    ]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("certificate validated"), "{out}");
}

#[test]
fn cms_verify_fetch_needs_trust_anchors() {
    let (code, _, err) = certval(&["cms", "verify", "--in", &ed25519("signed.der"), "--fetch"]);
    assert_eq!(code, 2);
    assert!(err.contains("--fetch needs trust anchors"), "{err}");
}

#[test]
fn tls_client_needs_trust_anchors() {
    let (code, _, err) = certval(&["tls", "client", "localhost:1"]);
    assert_eq!(code, 2);
    assert!(err.contains("name trust anchors"), "{err}");
}

#[test]
fn tls_server_needs_trust_anchors() {
    let root = ed25519("root.der");
    let (code, _, err) = certval(&[
        "tls",
        "server",
        "127.0.0.1:0",
        "--cert",
        &root,
        "--key",
        &root,
    ]);
    assert_eq!(code, 2);
    assert!(err.contains("name trust anchors"), "{err}");
}

#[test]
fn tls_client_rejects_a_port_that_is_not_a_number() {
    let (code, _, err) = certval(&["tls", "client", "localhost:https", "--store", "fpki"]);
    assert_eq!(code, 2);
    assert!(err.contains("https is not a port"), "{err}");
}

/// The certificate that carries an alternate, and what it chains to, in `tests/examples/turducken`.
fn turducken(name: &str) -> String {
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/examples/turducken/").to_owned() + name
}

/// A `certval tls server` that is stopped when the test ends, however it ends, so that a failed
/// assertion does not leave it waiting for a connection. Its output is held open until then: a
/// server whose output has gone is ended by its next line.
struct TlsServer {
    process: Child,
    output: BufReader<ChildStdout>,
}

impl Drop for TlsServer {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Starts `certval tls server` on a port of its choosing, for one connection, with the certificate
/// that carries an alternate and the CA certificates of both its paths. `trust` is what it judges
/// a client's certificate with. Returns the server and the address it listens on.
fn turducken_server(trust: &[&str]) -> (TlsServer, String) {
    let mut server = Command::new(env!("CARGO_BIN_EXE_certval"))
        .args(["tls", "server", "127.0.0.1:0", "--connections", "1"])
        .args(["--cert", &turducken("cert.der")])
        .args(["--cert", &turducken("classical-intermediate.der")])
        .args(["--cert", &turducken("mldsa-intermediate.der")])
        .args(["--key", &turducken("key.p8")])
        .args(trust)
        .stdout(Stdio::piped())
        // The server reports a client that turns its certificate down, which one case here does.
        .stderr(Stdio::null())
        .spawn()
        .expect("the certval binary runs");
    let mut output = BufReader::new(server.stdout.take().expect("the server's output is piped"));
    let mut first_line = String::new();
    output
        .read_line(&mut first_line)
        .expect("the server's output is read");
    let server = TlsServer {
        process: server,
        output,
    };
    let address = first_line
        .trim()
        .strip_prefix("listening on ")
        .unwrap_or_else(|| panic!("the server did not say where it listens: {first_line}"))
        .to_string();
    (server, address)
}

/// Runs `certval tls client` against a new server that presents the certificate carrying an
/// alternate, trusting only `anchor`, with `extra` arguments. Returns its exit code and output.
fn tls_client_of_turducken_server(anchor: &str, extra: &[&str]) -> (i32, String) {
    // No client here presents a certificate for this anchor to judge.
    let (_server, address) = turducken_server(&["--anchor", &turducken("root.der")]);
    let anchor = turducken(anchor);
    let mut args = vec!["tls", "client", &address, "--anchor", &anchor];
    args.extend(["--servername", "turducken.example"]);
    args.extend(extra);
    let (code, out, err) = certval(&args);
    (code, out + &err)
}

#[test]
fn tls_server_presents_a_certificate_that_carries_an_alternate() {
    // Under the root of the certificate itself, the certificate is accepted.
    let (code, out) = tls_client_of_turducken_server("root.der", &["--alternates"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("accepted: the certificate the server sent"),
        "{out}"
    );
    assert!(
        out.contains("anchor        CN=Turducken Classical Root"),
        "{out}"
    );

    // Under the alternate's root, the alternate is accepted, when alternates are tried.
    let (code, out) = tls_client_of_turducken_server("mldsa-root.der", &["--alternates"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("accepted: an alternate certificate"), "{out}");
    assert!(
        out.contains("anchor        CN=Turducken ML-DSA Root"),
        "{out}"
    );
    assert!(
        out.contains("intermediate  CN=Turducken ML-DSA Intermediate"),
        "{out}"
    );

    // Under both roots, the order decides.
    let mldsa_root = turducken("mldsa-root.der");
    for (alternates, accepted) in [
        ("--alternates", "accepted: the certificate the server sent"),
        (
            "--alternates=outer-first",
            "accepted: the certificate the server sent",
        ),
        (
            "--alternates=inner-first",
            "accepted: an alternate certificate",
        ),
    ] {
        let extra = ["--anchor", &mldsa_root, alternates];
        let (code, out) = tls_client_of_turducken_server("root.der", &extra);
        assert_eq!(code, 0, "{alternates}: {out}");
        assert!(out.contains(accepted), "{alternates}: {out}");
    }

    // Under the alternate's root alone, the server is rejected when alternates are not tried.
    let (code, out) = tls_client_of_turducken_server("mldsa-root.der", &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("rejected: UnknownIssuer"), "{out}");
}

/// Runs `certval tls client` against a new server, presenting the server's own certificate and
/// key as the client's, with `extra` arguments. Returns its exit code and output.
fn tls_client_with_a_certificate(extra: &[&str]) -> (i32, String) {
    let (_server, address) = turducken_server(&["--anchor", &turducken("root.der")]);
    let (anchor, cert, key) = (
        turducken("root.der"),
        turducken("cert.der"),
        turducken("key.p8"),
    );
    let intermediate = turducken("classical-intermediate.der");
    let mut args = vec!["tls", "client", &address, "--anchor", &anchor];
    args.extend(["--servername", "turducken.example"]);
    args.extend(["--cert", &cert, "--key", &key, "--ca-cert", &intermediate]);
    args.extend(extra);
    let (code, out, err) = certval(&args);
    (code, out + &err)
}

#[test]
fn tls_client_presents_a_certificate_when_asked() {
    for version in ["--tls13", "--tls12"] {
        let (code, out) = tls_client_with_a_certificate(&[version]);
        assert_eq!(code, 0, "{version}: {out}");
        assert!(
            out.contains("client certificate: sent CN=turducken.example"),
            "{version}: {out}"
        );
        assert!(
            out.contains("the handshake signed with"),
            "{version}: {out}"
        );
    }
}

/// Runs a new server that trusts only the root of the alternate in the client's certificate, with
/// `extra` arguments, against a client that sends that certificate without any CA certificate, as
/// some browsers do. Returns the server's exit code and output.
fn tls_server_of_turducken_client(extra: &[&str]) -> (i32, String) {
    let (anchor, chain) = (
        turducken("mldsa-root.der"),
        turducken("mldsa-intermediate.der"),
    );
    let mut trust = vec!["--anchor", &anchor, "--chain", &chain];
    trust.extend(extra);
    let (mut server, address) = turducken_server(&trust);
    // What the client makes of it is not looked at: the verdict is the server's.
    certval(&[
        "tls",
        "client",
        &address,
        "--servername",
        "turducken.example",
        "--anchor",
        &turducken("root.der"),
        "--cert",
        &turducken("cert.der"),
        "--key",
        &turducken("key.p8"),
    ]);
    let mut out = String::new();
    server
        .output
        .read_to_string(&mut out)
        .expect("the server's output is read");
    let status = server.process.wait().expect("the server exits");
    (status.code().expect("the server was not killed"), out)
}

#[test]
fn tls_server_tries_the_alternates_of_a_clients_certificate_when_asked() {
    let (code, out) = tls_server_of_turducken_client(&["--alternates"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("client sent 1 certificate(s)"), "{out}");
    assert!(out.contains("accepted: an alternate certificate"), "{out}");
    assert!(
        out.contains("anchor        CN=Turducken ML-DSA Root"),
        "{out}"
    );

    // With the certificate's own root trusted too, the order decides.
    let root = turducken("root.der");
    let intermediate = turducken("classical-intermediate.der");
    for (alternates, accepted) in [
        ("--alternates", "accepted: the certificate the client sent"),
        (
            "--alternates=inner-first",
            "accepted: an alternate certificate",
        ),
    ] {
        let extra = ["--anchor", &root, "--chain", &intermediate, alternates];
        let (code, out) = tls_server_of_turducken_client(&extra);
        assert_eq!(code, 0, "{alternates}: {out}");
        assert!(out.contains(accepted), "{alternates}: {out}");
    }

    let (code, out) = tls_server_of_turducken_client(&[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("rejected: UnknownIssuer"), "{out}");
}

#[test]
fn tls_client_takes_ca_certificates_only_with_a_certificate() {
    let ca_cert = turducken("classical-intermediate.der");
    let (code, _, err) = certval(&[
        "tls",
        "client",
        "localhost:1",
        "--store",
        "fpki",
        "--ca-cert",
        &ca_cert,
    ]);
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("--ca-cert goes with a client certificate"),
        "{err}"
    );
}
