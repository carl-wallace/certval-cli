//! `certval pkcs12`: a file `create` writes is one `inspect` opens, with the certificates, names
//! and protection asked for; and, against openssl, each reads what the other writes.
//!
//! The first test needs nothing but the example key and certificates in `tests/examples`. The
//! others need `CERTVAL_CMS_OPENSSL` to name the `openssl` command, as the CMS tests do; when it is
//! unset each says so and passes. The `legacy` feature adds PKCS #12's own password-based schemes
//! and the HMAC-SHA-1 MAC.

mod common;

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use common::{certval, OpenSsl};

const PASSWORD: &str = "certval-cli pkcs12 test";

/// A directory of the test's own, removed when the test ends.
struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("certval-cli-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The path of a file among the turducken examples.
fn example(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/examples/turducken")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

/// Runs the certval binary in `dir`, which must exit with status 2, and returns its error output.
fn certval_fails(dir: &Path, args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_certval"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(2),
        "certval {}: expected to fail",
        args.join(" ")
    );
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Whether openssl, run in `dir` with `args`, succeeds.
fn openssl_accepts(openssl: &OpenSsl, dir: &Path, args: &[&str]) -> bool {
    Command::new(&openssl.command)
        .current_dir(dir)
        .env("OPENSSL_CONF", dir.join("openssl.cnf"))
        .args(args)
        .output()
        .unwrap()
        .status
        .success()
}

/// Has openssl make an RSA key, `key.pem`, and a self-signed certificate for it, `cert.pem`, in
/// `dir`. The certificate's common name is `common_name`.
fn openssl_credential(openssl: &OpenSsl, dir: &Path, common_name: &str) {
    std::fs::write(
        dir.join("openssl.cnf"),
        "[req]\ndistinguished_name = dn\n[dn]\n",
    )
    .unwrap();
    openssl.run(
        dir,
        &[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            "key.pem",
        ],
    );
    openssl.run(
        dir,
        &[
            "req",
            "-new",
            "-x509",
            "-key",
            "key.pem",
            "-subj",
            &format!("/CN={common_name}/O=certval-cli"),
            "-days",
            "30",
            "-out",
            "cert.pem",
        ],
    );
}

#[test]
fn a_file_it_writes_it_reads() {
    let scratch = Scratch::new("a_file_it_writes_it_reads");
    let dir = scratch.dir.as_path();
    let (cert, key) = (example("cert.der"), example("key.p8"));
    let (intermediate, root) = (example("classical-intermediate.der"), example("root.der"));

    certval(
        dir,
        &[
            "pkcs12",
            "create",
            "--cert",
            &cert,
            "--key",
            &key,
            "--ca-cert",
            &intermediate,
            "--ca-cert",
            &root,
            "--out",
            "default.p12",
            "--password",
            PASSWORD,
            "--iterations",
            "2048",
        ],
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("default.p12"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the file is its owner's alone");
    }

    let described = certval(
        dir,
        &["pkcs12", "inspect", "default.p12", "--password", PASSWORD],
    );
    for expected in [
        "MAC:             HMAC-SHA-256, 2048 iterations",
        "Encrypted safe:  PBES2: AES-256-CBC, PBKDF2 with HMAC-SHA-256, 2048 iterations",
        "Shrouded key:    PBES2: AES-256-CBC, PBKDF2 with HMAC-SHA-256, 2048 iterations",
        "MAC verified",
        "Subject:     CN=turducken.example",
        // The friendly name defaults to the subject's common name.
        "Name:        turducken.example",
        "Subject:     CN=Turducken Classical Intermediate",
        "Subject:     CN=Turducken Classical Root",
    ] {
        assert!(described.contains(expected), "{expected}:\n{described}");
    }
    assert_eq!(described.matches("Additional certificate:").count(), 2);
    // The certificate's bag and the key's carry the same localKeyID.
    let key_ids: Vec<&str> = described
        .lines()
        .filter(|line| line.trim_start().starts_with("Key ID:"))
        .collect();
    assert_eq!(key_ids.len(), 2, "{described}");
    assert_eq!(key_ids[0], key_ids[1]);

    // The password may come from the environment instead.
    let output = Command::new(env!("CARGO_BIN_EXE_certval"))
        .current_dir(dir)
        .env("CERTVAL_PKCS12_PASSWORD", PASSWORD)
        .args(["pkcs12", "inspect", "default.p12"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), described);

    let refused = certval_fails(
        dir,
        &["pkcs12", "inspect", "default.p12", "--password", "wrong"],
    );
    assert!(refused.contains("is the password right?"), "{refused}");

    // Each choice of key derivation, cipher and MAC is what the file then says of itself.
    for (kdf, enc, mac, prf_name, cipher_name, mac_name) in [
        (
            "pbkdf2-sha384",
            "aes128-cbc",
            "hmac-sha384",
            "HMAC-SHA-384",
            "AES-128-CBC",
            "HMAC-SHA-384",
        ),
        (
            "pbkdf2-sha512",
            "aes192-cbc",
            "hmac-sha512",
            "HMAC-SHA-512",
            "AES-192-CBC",
            "HMAC-SHA-512",
        ),
    ] {
        certval(
            dir,
            &[
                "pkcs12",
                "create",
                "--cert",
                &cert,
                "--key",
                &key,
                "--out",
                "chosen.p12",
                "--password",
                PASSWORD,
                "--iterations",
                "1000",
                "--kdf",
                kdf,
                "--enc",
                enc,
                "--mac",
                mac,
                "--friendly-name",
                "a name of its own",
            ],
        );
        let described = certval(
            dir,
            &["pkcs12", "inspect", "chosen.p12", "--password", PASSWORD],
        );
        for expected in [
            format!("MAC:             {mac_name}, 1000 iterations"),
            format!(
                "Encrypted safe:  PBES2: {cipher_name}, PBKDF2 with {prf_name}, 1000 iterations"
            ),
            format!(
                "Shrouded key:    PBES2: {cipher_name}, PBKDF2 with {prf_name}, 1000 iterations"
            ),
            "Name:        a name of its own".to_string(),
        ] {
            assert!(described.contains(&expected), "{expected}:\n{described}");
        }
        assert!(!described.contains("Additional certificate:"));
    }

    let refused = certval_fails(
        dir,
        &[
            "pkcs12",
            "create",
            "--cert",
            &cert,
            "--key",
            &key,
            "--out",
            "none.p12",
            "--password",
            PASSWORD,
            "--iterations",
            "0",
        ],
    );
    assert!(refused.contains("--iterations"), "{refused}");
    assert!(!dir.join("none.p12").exists());
}

#[test]
fn openssl_reads_what_it_writes() {
    let test = "openssl_reads_what_it_writes";
    let Some(openssl) = OpenSsl::from_env(test) else {
        return;
    };
    let scratch = Scratch::new(test);
    let dir = scratch.dir.as_path();
    openssl_credential(&openssl, dir, "it writes, openssl reads");
    let passin = format!("pass:{PASSWORD}");

    certval(
        dir,
        &[
            "pkcs12",
            "create",
            "--cert",
            "cert.pem",
            "--key",
            "key.pem",
            "--out",
            "certval.p12",
            "--password",
            PASSWORD,
            "--iterations",
            "2048",
        ],
    );
    openssl.run(
        dir,
        &["pkcs12", "-in", "certval.p12", "-noout", "-passin", &passin],
    );
    let certificates = openssl.run(
        dir,
        &[
            "pkcs12",
            "-in",
            "certval.p12",
            "-nokeys",
            "-clcerts",
            "-passin",
            &passin,
        ],
    );
    assert!(
        certificates.contains("it writes, openssl reads"),
        "{certificates}"
    );
    // The friendly name defaults to the subject's common name.
    assert!(
        certificates.contains("friendlyName: it writes, openssl reads"),
        "{certificates}"
    );
    let key = openssl.run(
        dir,
        &[
            "pkcs12",
            "-in",
            "certval.p12",
            "-nocerts",
            "-nodes",
            "-passin",
            &passin,
        ],
    );
    assert!(key.contains("BEGIN PRIVATE KEY"), "{key}");
    assert!(
        !openssl_accepts(
            &openssl,
            dir,
            &[
                "pkcs12",
                "-in",
                "certval.p12",
                "-noout",
                "-passin",
                "pass:wrong"
            ],
        ),
        "openssl opened the file with the wrong password"
    );

    certval(
        dir,
        &[
            "pkcs12",
            "create",
            "--cert",
            "cert.pem",
            "--key",
            "key.pem",
            "--out",
            "named.p12",
            "--password",
            PASSWORD,
            "--iterations",
            "2048",
            "--friendly-name",
            "a name of its own",
        ],
    );
    let certificates = openssl.run(
        dir,
        &[
            "pkcs12",
            "-in",
            "named.p12",
            "-nokeys",
            "-clcerts",
            "-passin",
            &passin,
        ],
    );
    assert!(
        certificates.contains("friendlyName: a name of its own"),
        "{certificates}"
    );
}

#[test]
fn it_reads_what_openssl_writes() {
    let test = "it_reads_what_openssl_writes";
    let Some(openssl) = OpenSsl::from_env(test) else {
        return;
    };
    let scratch = Scratch::new(test);
    let dir = scratch.dir.as_path();
    openssl_credential(&openssl, dir, "openssl writes, it reads");
    let passout = format!("pass:{PASSWORD}");

    openssl.run(
        dir,
        &[
            "pkcs12",
            "-export",
            "-in",
            "cert.pem",
            "-inkey",
            "key.pem",
            "-out",
            "openssl.p12",
            "-passout",
            &passout,
            "-keypbe",
            "AES-256-CBC",
            "-certpbe",
            "AES-256-CBC",
            "-macalg",
            "SHA256",
            "-iter",
            "2048",
        ],
    );
    let described = certval(
        dir,
        &["pkcs12", "inspect", "openssl.p12", "--password", PASSWORD],
    );
    for expected in [
        "MAC:             HMAC-SHA-256, 2048 iterations",
        "Encrypted safe:  PBES2: AES-256-CBC, PBKDF2 with HMAC-SHA-256, 2048 iterations",
        "Shrouded key:    PBES2: AES-256-CBC, PBKDF2 with HMAC-SHA-256, 2048 iterations",
        "MAC verified",
        "CN=openssl writes\\, it reads",
    ] {
        assert!(described.contains(expected), "{expected}:\n{described}");
    }
    let refused = certval_fails(
        dir,
        &["pkcs12", "inspect", "openssl.p12", "--password", "wrong"],
    );
    assert!(refused.contains("is the password right?"), "{refused}");
}

#[cfg(feature = "legacy")]
#[test]
fn legacy_schemes_with_openssl() {
    let test = "legacy_schemes_with_openssl";
    let Some(openssl) = OpenSsl::from_env(test) else {
        return;
    };
    let scratch = Scratch::new(test);
    let dir = scratch.dir.as_path();
    openssl_credential(&openssl, dir, "legacy schemes");
    let pass = format!("pass:{PASSWORD}");

    // What it writes. openssl reads triple DES with its default provider; RC2 needs its legacy
    // provider, which an installation may lack, so that file is only read back here.
    for (out, scheme, mac, openssl_reads) in [
        ("3des.p12", Some("sha-3des"), "hmac-sha1", true),
        ("rc2.p12", Some("sha-rc2-128"), "hmac-sha1", false),
        ("sha1-mac.p12", None, "hmac-sha1", true),
    ] {
        let mut args = vec![
            "pkcs12",
            "create",
            "--cert",
            "cert.pem",
            "--key",
            "key.pem",
            "--out",
            out,
            "--password",
            PASSWORD,
            "--iterations",
            "2048",
            "--mac",
            mac,
        ];
        if let Some(scheme) = scheme {
            args.extend(["--legacy-pbe", scheme]);
        }
        certval(dir, &args);
        if openssl_reads {
            openssl.run(dir, &["pkcs12", "-in", out, "-noout", "-passin", &pass]);
            assert!(
                !openssl_accepts(
                    &openssl,
                    dir,
                    &["pkcs12", "-in", out, "-noout", "-passin", "pass:wrong"],
                ),
                "openssl opened {out} with the wrong password"
            );
        }
        let described = certval(dir, &["pkcs12", "inspect", out, "--password", PASSWORD]);
        assert!(described.contains("MAC:             HMAC-SHA-1, 2048 iterations"));
        assert!(described.contains("CN=legacy schemes"), "{described}");
        let scheme_name = match scheme {
            Some("sha-3des") => "pbeWithSHAAnd3-KeyTripleDES-CBC, 2048 iterations",
            Some(_) => "pbeWithSHAAnd128BitRC2-CBC, 2048 iterations",
            None => "PBES2: AES-256-CBC",
        };
        assert!(
            described.contains(scheme_name),
            "{scheme_name}:\n{described}"
        );
    }

    // What openssl writes: a SHA-1 MAC over AES, triple DES throughout, and triple DES for the
    // certificates with AES for the key.
    for (out, keypbe, certpbe) in [
        ("openssl-sha1-mac.p12", "AES-256-CBC", "AES-256-CBC"),
        ("openssl-3des.p12", "PBE-SHA1-3DES", "PBE-SHA1-3DES"),
        ("openssl-mixed.p12", "AES-256-CBC", "PBE-SHA1-3DES"),
    ] {
        openssl.run(
            dir,
            &[
                "pkcs12", "-export", "-in", "cert.pem", "-inkey", "key.pem", "-out", out,
                "-passout", &pass, "-keypbe", keypbe, "-certpbe", certpbe, "-macalg", "SHA1",
                "-iter", "2048",
            ],
        );
        let described = certval(dir, &["pkcs12", "inspect", out, "--password", PASSWORD]);
        assert!(described.contains("MAC verified"), "{described}");
        assert!(described.contains("CN=legacy schemes"), "{described}");
    }

    // RC2-40 for the certificates, openssl's historical default, which it writes only with its
    // legacy provider.
    for (out, keypbe) in [
        ("openssl-rc2-40.p12", "PBE-SHA1-3DES"),
        ("openssl-rc2-40-both.p12", "PBE-SHA1-RC2-40"),
    ] {
        let written = openssl_accepts(
            &openssl,
            dir,
            &[
                "pkcs12",
                "-export",
                "-in",
                "cert.pem",
                "-inkey",
                "key.pem",
                "-out",
                out,
                "-passout",
                &pass,
                "-keypbe",
                keypbe,
                "-certpbe",
                "PBE-SHA1-RC2-40",
                "-macalg",
                "SHA1",
                "-iter",
                "2048",
                "-legacy",
            ],
        );
        if !written {
            println!("{test}: {out} skipped, openssl has no legacy provider");
            continue;
        }
        let described = certval(dir, &["pkcs12", "inspect", out, "--password", PASSWORD]);
        assert!(described.contains("CN=legacy schemes"), "{described}");
        let refused = certval_fails(dir, &["pkcs12", "inspect", out, "--password", "wrong"]);
        assert!(refused.contains("is the password right?"), "{refused}");
    }
}
