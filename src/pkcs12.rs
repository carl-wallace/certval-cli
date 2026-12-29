//! `certval pkcs12`: put a private key and its certificate in a PKCS #12 file, and describe one.
//!
//! `create` protects the certificates and the key with PBES2 and the whole with a password-based
//! MAC, through certval-pkcs12. `inspect` reports how a file is protected, which needs no password,
//! and then what it holds, which does. The password comes from `--password`, from the
//! `CERTVAL_PKCS12_PASSWORD` environment variable, or from a prompt when neither is given.

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{fs::OpenOptions, io::Write};

use getrandom::SysRng;
use rand_core::UnwrapErr;
use zeroize::Zeroizing;

use cms::encrypted_data::EncryptedData;
use const_oid::{
    db::{
        rfc5911::{ID_DATA, ID_ENCRYPTED_DATA},
        rfc5912::{ID_SHA_1, ID_SHA_256, ID_SHA_384, ID_SHA_512},
    },
    ObjectIdentifier,
};
use der::{
    asn1::{ContextSpecific, SetOfVec},
    Any, Decode, Encode,
};
use pkcs12::{
    pbe_params::{EncryptedPrivateKeyInfo, Pkcs12PbeParams},
    pfx::Pfx,
};
use pkcs5::pbes2::{EncryptionScheme, Kdf, Parameters, Pbkdf2Prf, PBES2_OID};
use pkcs8::PrivateKeyInfoRef;
use x509_cert::Certificate;

#[cfg(feature = "legacy")]
use certval_pkcs12::LegacyPbeAlgorithm;
use certval_pkcs12::{
    add_friendly_name_attr, add_key_id_attr,
    asn1_utils::{get_auth_safes, get_safe_bags},
    parse_pkcs12, CertAndAttributes, EncryptionAlgorithm, MacAlgorithm, MacDataBuilder,
    Pkcs12Builder, MAX_ITERATION_COUNT,
};

use crate::{display, input::read_der, Result};

/// The environment variable `--password` reads when it is not given.
const PASSWORD_VARIABLE: &str = "CERTVAL_PKCS12_PASSWORD";

#[derive(clap::Subcommand)]
pub enum Command {
    /// Put a private key, its certificate and any CA certificates in a PKCS #12 file
    Create(CreateArgs),
    /// Report how a PKCS #12 file is protected and what it holds
    Inspect(InspectArgs),
}

#[derive(clap::Args)]
pub struct CreateArgs {
    /// The certificate, DER or PEM
    #[arg(long, value_name = "FILE")]
    pub cert: String,

    /// The certificate's private key, PKCS #8, DER or PEM
    #[arg(long, value_name = "FILE")]
    pub key: String,

    /// A CA certificate to include, DER or PEM; repeatable
    #[arg(long, value_name = "FILE")]
    pub ca_cert: Vec<String>,

    /// Where to write the PKCS #12 file. On Unix it is created readable by its owner only
    #[arg(long, value_name = "FILE")]
    pub out: String,

    /// The PBKDF2 pseudorandom function that derives the encryption keys from the password
    #[arg(long, value_enum, default_value_t = Prf::Sha256)]
    pub kdf: Prf,

    /// The cipher that protects the certificates and the key
    #[arg(long, value_enum, default_value_t = Cipher::Aes256)]
    pub enc: Cipher,

    /// The MAC that protects the file's integrity
    #[arg(long, value_enum, default_value_t = Mac::HmacSha256)]
    pub mac: Mac,

    /// The iteration count, for the encryption keys and for the MAC key. The default is OWASP's
    /// 2023 minimum for PBKDF2 with HMAC-SHA-256
    #[arg(
        long,
        value_name = "COUNT",
        default_value_t = 600_000,
        value_parser = clap::value_parser!(u32).range(1..=MAX_ITERATION_COUNT as i64)
    )]
    pub iterations: u32,

    /// Protect the certificates and the key with one of PKCS #12's own password-based schemes in
    /// place of PBES2, for a reader that has no PBES2. --kdf and --enc do not apply then
    #[cfg(feature = "legacy")]
    #[arg(long, value_enum, value_name = "SCHEME")]
    pub legacy_pbe: Option<LegacyPbe>,

    /// The certificate's friendly name; its subject's common name when absent, if it has one
    #[arg(long, value_name = "NAME")]
    pub friendly_name: Option<String>,

    #[command(flatten)]
    pub password: PasswordArgs,
}

#[derive(clap::Args)]
pub struct InspectArgs {
    /// PKCS #12 file, DER or PEM
    pub file: String,

    #[command(flatten)]
    pub password: PasswordArgs,
}

#[derive(clap::Args)]
pub struct PasswordArgs {
    /// The file's password. Prompted for when absent. A password given here is visible in process
    /// listings and shell history; the environment variable and the prompt are not
    #[arg(
        long,
        value_name = "PASSWORD",
        env = PASSWORD_VARIABLE,
        hide_env_values = true
    )]
    pub password: Option<String>,
}

/// The PBKDF2 pseudorandom functions `--kdf` offers.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Prf {
    /// HMAC-SHA-256
    #[value(name = "pbkdf2-sha256")]
    Sha256,
    /// HMAC-SHA-384
    #[value(name = "pbkdf2-sha384")]
    Sha384,
    /// HMAC-SHA-512
    #[value(name = "pbkdf2-sha512")]
    Sha512,
}

/// The ciphers `--enc` offers.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Cipher {
    /// AES-128-CBC
    #[value(name = "aes128-cbc")]
    Aes128,
    /// AES-192-CBC
    #[value(name = "aes192-cbc")]
    Aes192,
    /// AES-256-CBC
    #[value(name = "aes256-cbc")]
    Aes256,
}

/// The MACs `--mac` offers.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Mac {
    /// HMAC-SHA-1, for a reader that has nothing newer
    #[cfg(feature = "legacy")]
    #[value(name = "hmac-sha1")]
    HmacSha1,
    /// HMAC-SHA-256
    #[value(name = "hmac-sha256")]
    HmacSha256,
    /// HMAC-SHA-384
    #[value(name = "hmac-sha384")]
    HmacSha384,
    /// HMAC-SHA-512
    #[value(name = "hmac-sha512")]
    HmacSha512,
}

/// The PKCS #12 password-based schemes `--legacy-pbe` offers.
#[cfg(feature = "legacy")]
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum LegacyPbe {
    /// pbeWithSHAAnd3-KeyTripleDES-CBC
    #[value(name = "sha-3des")]
    Sha3Des,
    /// pbeWithSHAAnd128BitRC2-CBC
    #[value(name = "sha-rc2-128")]
    ShaRc2128,
}

impl From<Prf> for Pbkdf2Prf {
    fn from(prf: Prf) -> Self {
        match prf {
            Prf::Sha256 => Pbkdf2Prf::HmacWithSha256,
            Prf::Sha384 => Pbkdf2Prf::HmacWithSha384,
            Prf::Sha512 => Pbkdf2Prf::HmacWithSha512,
        }
    }
}

impl From<Cipher> for EncryptionAlgorithm {
    fn from(cipher: Cipher) -> Self {
        match cipher {
            Cipher::Aes128 => EncryptionAlgorithm::Aes128Cbc,
            Cipher::Aes192 => EncryptionAlgorithm::Aes192Cbc,
            Cipher::Aes256 => EncryptionAlgorithm::Aes256Cbc,
        }
    }
}

impl From<Mac> for MacAlgorithm {
    fn from(mac: Mac) -> Self {
        match mac {
            #[cfg(feature = "legacy")]
            Mac::HmacSha1 => MacAlgorithm::HmacSha1,
            Mac::HmacSha256 => MacAlgorithm::HmacSha256,
            Mac::HmacSha384 => MacAlgorithm::HmacSha384,
            Mac::HmacSha512 => MacAlgorithm::HmacSha512,
        }
    }
}

#[cfg(feature = "legacy")]
impl From<LegacyPbe> for LegacyPbeAlgorithm {
    fn from(scheme: LegacyPbe) -> Self {
        match scheme {
            LegacyPbe::Sha3Des => LegacyPbeAlgorithm::ShaAnd3KeyTripleDesCbc,
            LegacyPbe::ShaRc2128 => LegacyPbeAlgorithm::ShaAnd128BitRc2Cbc,
        }
    }
}

/// Reads a line from the terminal without echoing it.
fn prompt(text: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(text).map_err(
        |e| format!("could not read the password: {e}; give --password or set {PASSWORD_VARIABLE}"),
    )?))
}

impl PasswordArgs {
    /// The password given, or the one typed at a prompt. A new file's password is asked for twice.
    fn read(&self, confirm: bool) -> Result<Zeroizing<String>> {
        if let Some(password) = &self.password {
            return Ok(Zeroizing::new(password.clone()));
        }
        loop {
            let password = prompt("PKCS #12 password: ")?;
            if !confirm || password == prompt("Confirm password:  ")? {
                return Ok(password);
            }
            eprintln!("certval: the passwords differ; try again");
        }
    }
}

/// Reads `path` as one certificate, DER or PEM.
fn read_certificate(path: &str) -> Result<Certificate> {
    Ok(Certificate::from_der(&read_der(path)?)
        .map_err(|e| format!("{path}: not a certificate: {e}"))?)
}

/// Writes `bytes` to `path`, which on Unix is created readable and writable by its owner only: the
/// file holds a private key behind nothing but a password.
fn write_private(path: &str, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path).map_err(|e| format!("{path}: {e}"))?;
    Ok(file.write_all(bytes).map_err(|e| format!("{path}: {e}"))?)
}

fn create(args: &CreateArgs) -> Result<()> {
    let certificate = read_certificate(&args.cert)?;
    let key = Zeroizing::new(read_der(&args.key)?);
    let password = args.password.read(true)?;
    if password.is_empty() {
        eprintln!(
            "certval: an empty password protects nothing, and some readers refuse such a file"
        );
    }

    // The same localKeyID on both bags is how a reader pairs the key with its certificate.
    let mut local_key_id = [0u8; 20];
    getrandom::fill(&mut local_key_id)
        .map_err(|e| format!("could not generate a key identifier: {e}"))?;
    let mut certificate_attributes = SetOfVec::new();
    add_key_id_attr(&mut certificate_attributes, &local_key_id)?;
    let mut key_attributes = SetOfVec::new();
    add_key_id_attr(&mut key_attributes, &local_key_id)?;

    let common_name = || {
        let subject = certificate.tbs_certificate().subject();
        subject.common_name().ok().flatten().map(String::from)
    };
    if let Some(friendly_name) = args.friendly_name.clone().or_else(common_name) {
        add_friendly_name_attr(&mut certificate_attributes, &friendly_name)?;
    }

    let mut mac_data_builder = MacDataBuilder::new(args.mac.into());
    mac_data_builder.iterations(Some(args.iterations))?;

    let mut builder = Pkcs12Builder::new();
    builder
        .iterations(Some(args.iterations))?
        .cert_attributes(Some(certificate_attributes))
        .key_attributes(Some(key_attributes))
        .mac_data_builder(Some(mac_data_builder));

    #[cfg(feature = "legacy")]
    let legacy_pbe = args.legacy_pbe;
    #[cfg(not(feature = "legacy"))]
    let legacy_pbe: Option<()> = None;
    match legacy_pbe {
        #[cfg(feature = "legacy")]
        Some(scheme) => {
            builder
                .cert_legacy_pbe_algorithm(Some(scheme.into()))
                .key_legacy_pbe_algorithm(Some(scheme.into()));
        }
        _ => {
            builder
                .cert_kdf_algorithm(Some(args.kdf.into()))
                .cert_enc_algorithm(Some(args.enc.into()))
                .key_kdf_algorithm(Some(args.kdf.into()))
                .key_enc_algorithm(Some(args.enc.into()));
        }
    }

    for path in &args.ca_cert {
        builder.additional_cert(read_certificate(path)?);
    }

    let mut rng = UnwrapErr(SysRng);
    let pfx = Zeroizing::new(builder.build_with_rng(&certificate, &key, &password, &mut rng)?);
    write_private(&args.out, &pfx)?;
    println!("wrote {}, {} bytes", args.out, pfx.len());
    Ok(())
}

/// The name of a MAC's digest.
fn digest_name(oid: &ObjectIdentifier) -> String {
    match *oid {
        ID_SHA_1 => "HMAC-SHA-1".to_string(),
        ID_SHA_256 => "HMAC-SHA-256".to_string(),
        ID_SHA_384 => "HMAC-SHA-384".to_string(),
        ID_SHA_512 => "HMAC-SHA-512".to_string(),
        _ => display::oid(oid),
    }
}

/// The name of one of PKCS #12's own password-based schemes.
fn legacy_pbe_name(oid: &ObjectIdentifier) -> Option<&'static str> {
    match *oid {
        pkcs12::PKCS_12_PBE_WITH_SHAAND3_KEY_TRIPLE_DES_CBC => {
            Some("pbeWithSHAAnd3-KeyTripleDES-CBC")
        }
        pkcs12::PKCS_12_PBE_WITH_SHAAND2_KEY_TRIPLE_DES_CBC => {
            Some("pbeWithSHAAnd2-KeyTripleDES-CBC")
        }
        pkcs12::PKCS_12_PBE_WITH_SHAAND128_BIT_RC2_CBC => Some("pbeWithSHAAnd128BitRC2-CBC"),
        pkcs12::PKCS_12_PBEWITH_SHAAND40_BIT_RC2_CBC => Some("pbeWithSHAAnd40BitRC2-CBC"),
        pkcs12::PKCS_12_PBE_WITH_SHAAND128_BIT_RC4 => Some("pbeWithSHAAnd128BitRC4"),
        pkcs12::PKCS_12_PBE_WITH_SHAAND40_BIT_RC4 => Some("pbeWithSHAAnd40BitRC4"),
        _ => None,
    }
}

/// Describes a password-based encryption algorithm: PBES2 with its key derivation and cipher, or
/// one of PKCS #12's own schemes.
fn encryption(oid: &ObjectIdentifier, parameters: &Option<Any>) -> String {
    let parameters_der = parameters.as_ref().and_then(|p| p.to_der().ok());
    if *oid == PBES2_OID {
        let Some(pbes2) = parameters_der
            .as_deref()
            .and_then(|der| Parameters::from_der(der).ok())
        else {
            return "PBES2, with parameters that could not be read".to_string();
        };
        let cipher = match pbes2.encryption {
            EncryptionScheme::Aes128Cbc { .. } => "AES-128-CBC",
            EncryptionScheme::Aes192Cbc { .. } => "AES-192-CBC",
            EncryptionScheme::Aes256Cbc { .. } => "AES-256-CBC",
            _ => "an unrecognized cipher",
        };
        return match &pbes2.kdf {
            Kdf::Pbkdf2(pbkdf2) => {
                let prf = match pbkdf2.prf {
                    Pbkdf2Prf::HmacWithSha1 => "HMAC-SHA-1",
                    Pbkdf2Prf::HmacWithSha224 => "HMAC-SHA-224",
                    Pbkdf2Prf::HmacWithSha256 => "HMAC-SHA-256",
                    Pbkdf2Prf::HmacWithSha384 => "HMAC-SHA-384",
                    Pbkdf2Prf::HmacWithSha512 => "HMAC-SHA-512",
                    _ => "an unrecognized function",
                };
                format!(
                    "PBES2: {cipher}, PBKDF2 with {prf}, {} iterations",
                    pbkdf2.iteration_count
                )
            }
            Kdf::Scrypt(_) => format!("PBES2: {cipher}, scrypt"),
            _ => format!("PBES2: {cipher}, an unrecognized key derivation"),
        };
    }
    let Some(name) = legacy_pbe_name(oid) else {
        return display::oid(oid);
    };
    match parameters_der
        .as_deref()
        .and_then(|der| Pkcs12PbeParams::from_der(der).ok())
    {
        Some(pbe) => format!("{name}, {} iterations", pbe.iterations),
        None => name.to_string(),
    }
}

/// Prints how the file is protected: its MAC, and the encryption of each safe and each key bag.
/// None of it needs the password. Returns whether any of it is a scheme only the `legacy` feature
/// opens: a SHA-1 MAC, or encryption other than PBES2.
fn print_protection(pfx: &Pfx) -> bool {
    let mut legacy = pfx
        .mac_data
        .as_ref()
        .is_some_and(|mac_data| mac_data.mac.algorithm.oid == ID_SHA_1);
    match &pfx.mac_data {
        Some(mac_data) => println!(
            "MAC:             {}, {} iterations, {}-byte salt",
            digest_name(&mac_data.mac.algorithm.oid),
            mac_data.iterations,
            mac_data.mac_salt.as_bytes().len()
        ),
        None => println!("MAC:             none"),
    }
    let Ok(authenticated_safe) = get_auth_safes(&pfx.auth_safe.content) else {
        return legacy;
    };
    for content_info in &authenticated_safe {
        if content_info.content_type == ID_ENCRYPTED_DATA {
            let encrypted_data = content_info
                .content
                .to_der()
                .ok()
                .and_then(|der| EncryptedData::from_der(&der).ok());
            if let Some(encrypted_data) = encrypted_data {
                let algorithm = &encrypted_data.enc_content_info.content_enc_alg;
                legacy |= algorithm.oid != PBES2_OID;
                println!(
                    "Encrypted safe:  {}",
                    encryption(&algorithm.oid, &algorithm.parameters)
                );
            }
        } else if content_info.content_type == ID_DATA {
            let Ok(safe_bags) = get_safe_bags(&content_info.content) else {
                continue;
            };
            let shrouded_keys = safe_bags
                .iter()
                .filter(|bag| bag.bag_id == pkcs12::PKCS_12_PKCS8_KEY_BAG_OID)
                .filter_map(|bag| {
                    ContextSpecific::<EncryptedPrivateKeyInfo>::from_der(&bag.bag_value).ok()
                });
            for shrouded_key in shrouded_keys {
                let algorithm = &shrouded_key.value.encryption_algorithm;
                legacy |= algorithm.oid != PBES2_OID;
                println!(
                    "Shrouded key:    {}",
                    encryption(&algorithm.oid, &algorithm.parameters)
                );
            }
        }
    }
    legacy
}

/// Prints one certificate from the file, with the attributes of its bag.
fn print_certificate(entry: &CertAndAttributes, indent: &str) -> Result<()> {
    let certificate = Certificate::from_der(&entry.der)
        .map_err(|e| format!("a certificate in the file could not be read: {e}"))?;
    let tbs = certificate.tbs_certificate();
    println!("{indent}Subject:     {}", display::name(tbs.subject()));
    println!("{indent}Issuer:      {}", display::name(tbs.issuer()));
    println!(
        "{indent}Serial:      {}",
        display::hex(tbs.serial_number().as_bytes())
    );
    println!(
        "{indent}Not before:  {}",
        display::time(&tbs.validity().not_before)
    );
    println!(
        "{indent}Not after:   {}",
        display::time(&tbs.validity().not_after)
    );
    println!(
        "{indent}Public key:  {}",
        display::public_key(tbs.subject_public_key_info())
    );
    if let Some(friendly_name) = &entry.friendly_name {
        println!("{indent}Name:        {friendly_name}");
    }
    if let Some(local_key_id) = &entry.local_key_id {
        println!("{indent}Key ID:      {}", display::hex(local_key_id));
    }
    Ok(())
}

fn inspect(args: &InspectArgs) -> Result<()> {
    let pfx_der = Zeroizing::new(read_der(&args.file)?);
    let pfx =
        Pfx::from_der(&pfx_der).map_err(|e| format!("{}: not a PKCS #12 file: {e}", args.file))?;
    let legacy = print_protection(&pfx);

    let password = args.password.read(false)?;
    let mac_is_hmac = pfx.mac_data.as_ref().is_none_or(|mac_data| {
        [ID_SHA_1, ID_SHA_256, ID_SHA_384, ID_SHA_512].contains(&mac_data.mac.algorithm.oid)
    });
    let contents = parse_pkcs12(&pfx_der, &password).map_err(|e| {
        if !mac_is_hmac {
            // PBMAC1, for one, which certval-pkcs12 does not verify.
            format!(
                "{}: could not be opened: {e}; no password is tried against a MAC of that kind",
                args.file
            )
        } else if legacy && cfg!(not(feature = "legacy")) {
            format!(
                "{}: could not be opened: {e}; it is protected by a scheme this build opens only \
                 with the legacy feature",
                args.file
            )
        } else {
            format!(
                "{}: could not be opened: {e}; is the password right?",
                args.file
            )
        }
    })?;
    if pfx.mac_data.is_some() && contents.mac_verified {
        println!("MAC verified");
    }
    // certval-pkcs12 hands back whatever the key bag decrypted to. Without a MAC nothing else says
    // the file is as it was written, so a key that is not a PKCS #8 structure is refused here.
    let private_key = PrivateKeyInfoRef::try_from(contents.key_der.as_slice()).map_err(|e| {
        format!(
            "{}: what its key bag holds is not a PKCS #8 private key: {e}",
            args.file
        )
    })?;

    println!();
    println!("Certificate:");
    print_certificate(&contents.certificate, "    ")?;
    println!();
    println!("Private key:");
    println!(
        "    Algorithm:   {}",
        display::oid(&private_key.algorithm.oid)
    );
    println!("    PKCS #8:     {} bytes", contents.key_der.len());
    if let Some(friendly_name) = &contents.friendly_name {
        println!("    Name:        {friendly_name}");
    }
    if let Some(local_key_id) = &contents.key_id {
        println!("    Key ID:      {}", display::hex(local_key_id));
    }
    for additional_certificate in &contents.additional_certificates {
        println!();
        println!("Additional certificate:");
        print_certificate(additional_certificate, "    ")?;
    }
    Ok(())
}

pub fn run(command: &Command) -> Result<bool> {
    match command {
        Command::Create(args) => create(args),
        Command::Inspect(args) => inspect(args),
    }
    .map(|()| true)
}
