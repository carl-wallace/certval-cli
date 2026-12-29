//! `certval cms`: encrypt, decrypt, sign and verify CMS messages with certval-cms, with the
//! cryptographic operations performed by the implementation `--crypto` chooses.
//!
//! Messages are read as DER or PEM and written as DER, or with `--outform pem` as PEM labelled
//! `CMS`, which `openssl cms` reads with `-inform DER` or `-inform PEM`. S/MIME is neither read nor
//! written. Private keys are PKCS #8, DER or PEM, unencrypted, or with `--crypto
//! security-framework`, `cng` or `pkcs11`, may instead be the keychain's, the certificate store's
//! or a token's, chosen by the message's recipient identifiers to decrypt and by `--cert`,
//! `--email` or `--skid` to sign.

use std::sync::Arc;

use certval_cms::{
    rsa_pss, AuthEnvelopedDataBuilder, CmsEnvironment, ContentEncryptionAlgorithm, DigestAlgorithm,
    EnvelopedDataBuilder, IncludeCertificates, KdfAlgorithm, KemRecipient, KeyAgreeRecipient,
    KeyAgreementAlgorithm, KeyTransRecipient, KeyTransportAlgorithm, KeyWrapAlgorithm,
    SharedSigningCredential, SignedDataBuilder, Signer, SignerCertificateSource, SignerPolicy,
    SigningCredential, SigningCredentialLookup, Vetting,
};
use clap::ValueEnum;
use cms::cert::IssuerAndSerialNumber;
use cms::content_info::ContentInfo;
use cms::enveloped_data::RecipientIdentifier;
use cms::signed_data::SignerIdentifier;
use const_oid::db::fips203::{ID_ALG_ML_KEM_1024, ID_ALG_ML_KEM_512, ID_ALG_ML_KEM_768};
use const_oid::db::rfc5911::ID_DATA;
use const_oid::db::rfc5912::{ID_EC_PUBLIC_KEY, RSA_ENCRYPTION};
use der::asn1::OctetString;
use der::{Decode, Encode};
use getrandom::SysRng;
use rand_core::UnwrapErr;
use x509_cert::ext::pkix::SubjectKeyIdentifier;
use x509_cert::Certificate;

use certval::{HttpCertificateFetcher, NoFetcher};

use crate::crypto::CryptoArgs;
use crate::display;
use crate::input::{read_certs, read_der};
use crate::trust;
use crate::Result;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Encrypt a file to one or more recipients' certificates
    Encrypt(EncryptArgs),
    /// Decrypt an EnvelopedData or AuthEnvelopedData with a recipient's key
    Decrypt(DecryptArgs),
    /// Sign a file
    Sign(SignArgs),
    /// Verify a SignedData, validating each signer's certificate when trust anchors are named
    Verify(VerifyArgs),
}

pub async fn run(command: &Command) -> Result<bool> {
    match command {
        Command::Encrypt(args) => encrypt(args),
        Command::Decrypt(args) => decrypt(args),
        Command::Sign(args) => sign(args),
        Command::Verify(args) => verify(args).await,
    }
}

// ---- options

/// A content encryption algorithm; GCM makes an AuthEnvelopedData, CBC an EnvelopedData.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Content {
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
}

impl From<Content> for ContentEncryptionAlgorithm {
    fn from(content: Content) -> Self {
        match content {
            Content::Aes128Cbc => ContentEncryptionAlgorithm::Aes128Cbc,
            Content::Aes192Cbc => ContentEncryptionAlgorithm::Aes192Cbc,
            Content::Aes256Cbc => ContentEncryptionAlgorithm::Aes256Cbc,
            Content::Aes128Gcm => ContentEncryptionAlgorithm::Aes128Gcm,
            Content::Aes192Gcm => ContentEncryptionAlgorithm::Aes192Gcm,
            Content::Aes256Gcm => ContentEncryptionAlgorithm::Aes256Gcm,
        }
    }
}

/// An RSA key transport algorithm.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum KeyTransport {
    Pkcs1v15,
    OaepSha1,
    OaepSha256,
    OaepSha384,
    OaepSha512,
}

impl From<KeyTransport> for KeyTransportAlgorithm {
    fn from(kt: KeyTransport) -> Self {
        match kt {
            KeyTransport::Pkcs1v15 => KeyTransportAlgorithm::RsaPkcs1v15,
            KeyTransport::OaepSha1 => KeyTransportAlgorithm::RsaOaepSha1,
            KeyTransport::OaepSha256 => KeyTransportAlgorithm::RsaOaepSha256,
            KeyTransport::OaepSha384 => KeyTransportAlgorithm::RsaOaepSha384,
            KeyTransport::OaepSha512 => KeyTransportAlgorithm::RsaOaepSha512,
        }
    }
}

/// A hash: the X9.63 KDF's for key agreement, HKDF's for a KEM, or the digest for signing.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn key_agreement(self) -> KeyAgreementAlgorithm {
        match self {
            Hash::Sha256 => KeyAgreementAlgorithm::EcdhSha256,
            Hash::Sha384 => KeyAgreementAlgorithm::EcdhSha384,
            Hash::Sha512 => KeyAgreementAlgorithm::EcdhSha512,
        }
    }

    fn kdf(self) -> KdfAlgorithm {
        match self {
            Hash::Sha256 => KdfAlgorithm::HkdfSha256,
            Hash::Sha384 => KdfAlgorithm::HkdfSha384,
            Hash::Sha512 => KdfAlgorithm::HkdfSha512,
        }
    }

    pub(crate) fn digest(self) -> DigestAlgorithm {
        match self {
            Hash::Sha256 => DigestAlgorithm::Sha256,
            Hash::Sha384 => DigestAlgorithm::Sha384,
            Hash::Sha512 => DigestAlgorithm::Sha512,
        }
    }
}

/// An AES key wrap.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Wrap {
    Aes128,
    Aes192,
    Aes256,
}

impl From<Wrap> for KeyWrapAlgorithm {
    fn from(wrap: Wrap) -> Self {
        match wrap {
            Wrap::Aes128 => KeyWrapAlgorithm::Aes128,
            Wrap::Aes192 => KeyWrapAlgorithm::Aes192,
            Wrap::Aes256 => KeyWrapAlgorithm::Aes256,
        }
    }
}

/// The encoding a message is written in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Form {
    Der,
    Pem,
}

/// Which certificates a SignedData contains.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Include {
    /// Each signer's certificate
    Signer,
    /// None
    None,
}

/// Which signers must verify for a SignedData to be accepted.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Policy {
    /// Every signer must verify; checking stops at the first that fails
    AllMustVerify,
    /// At least one signer must verify; checking stops at the first that does
    FirstValid,
    /// Every signer is checked and reported; the exit status is success only when every signer
    /// verified
    ReportAll,
}

// ---- encrypt

#[derive(clap::Args)]
pub struct EncryptArgs {
    /// Recipient certificate, DER or PEM; repeatable. Its key decides the recipient type: key
    /// transport for RSA, key agreement for EC, a KEM for ML-KEM
    #[arg(long = "recip", value_name = "FILE", required = true)]
    pub recipients: Vec<String>,

    /// File to encrypt
    #[arg(long = "in", value_name = "FILE")]
    pub input: String,

    /// File to write the message to
    #[arg(long, value_name = "FILE")]
    pub out: String,

    /// Content encryption algorithm
    #[arg(long, value_enum, default_value_t = Content::Aes256Gcm)]
    pub content: Content,

    /// Key transport algorithm, for an RSA recipient
    #[arg(long, value_enum, default_value_t = KeyTransport::OaepSha256)]
    pub key_transport: KeyTransport,

    /// Hash of the KDF: the X9.63 KDF for an EC recipient, HKDF for an ML-KEM recipient
    #[arg(long, value_enum, default_value_t = Hash::Sha256)]
    pub kdf: Hash,

    /// Key wrap, for an EC or ML-KEM recipient
    #[arg(long, value_enum, default_value_t = Wrap::Aes256)]
    pub wrap: Wrap,

    /// User keying material, as hex, for an EC or ML-KEM recipient
    #[arg(long, value_name = "HEX")]
    pub ukm: Option<String>,

    /// Encoding of the message written
    #[arg(long, value_enum, default_value_t = Form::Der)]
    pub outform: Form,

    #[command(flatten)]
    pub crypto: CryptoArgs,
}

type Rng = UnwrapErr<SysRng>;

/// Adds a recipient for each certificate to an EnvelopedData or AuthEnvelopedData builder, of the
/// type the certificate's key calls for.
macro_rules! add_recipients {
    ($builder:expr, $env:expr, $certs:expr, $args:expr, $ukm:expr) => {
        for (file, cert) in $certs {
            match cert
                .tbs_certificate()
                .subject_public_key_info()
                .algorithm
                .oid
            {
                RSA_ENCRYPTION => $builder.add_recipient(KeyTransRecipient::from_certificate(
                    $env,
                    cert,
                    None,
                    $args.key_transport.into(),
                )?),
                ID_EC_PUBLIC_KEY => $builder.add_recipient(KeyAgreeRecipient::from_certificate(
                    $env,
                    cert,
                    None,
                    $args.kdf.key_agreement(),
                    $args.wrap.into(),
                    $ukm.clone(),
                )?),
                ID_ALG_ML_KEM_512 | ID_ALG_ML_KEM_768 | ID_ALG_ML_KEM_1024 => $builder
                    .add_recipient(KemRecipient::from_certificate(
                        $env,
                        cert,
                        None,
                        $args.kdf.kdf(),
                        $args.wrap.into(),
                        $ukm.clone(),
                    )?),
                oid => {
                    return Err(format!(
                        "{file}: no recipient type for a {} key",
                        display::oid(&oid)
                    )
                    .into())
                }
            };
        }
    };
}

fn encrypt(args: &EncryptArgs) -> Result<bool> {
    let content = std::fs::read(&args.input).map_err(|e| format!("{}: {e}", args.input))?;
    let env = args.crypto.cms_environment(args.crypto.pki_environment()?);
    let certs = args
        .recipients
        .iter()
        .map(|file| Ok((file, read_certificate(file)?)))
        .collect::<Result<Vec<_>>>()?;
    let ukm = args.ukm.as_deref().map(from_hex).transpose()?;
    let alg = ContentEncryptionAlgorithm::from(args.content);
    let mut rng: Rng = UnwrapErr(SysRng);
    let content_info = if alg.is_authenticated() {
        let mut builder = AuthEnvelopedDataBuilder::new(&content, alg)?;
        add_recipients!(builder, &env, &certs, args, ukm);
        builder.build_content_info(&env, &mut rng)?
    } else {
        let mut builder = EnvelopedDataBuilder::new(&content, alg)?;
        add_recipients!(builder, &env, &certs, args, ukm);
        builder.build_content_info(&env, &mut rng)?
    };
    write_message(&args.out, &content_info, args.outform)?;
    Ok(true)
}

// ---- decrypt

#[derive(clap::Args)]
pub struct DecryptArgs {
    /// The message, DER or PEM
    #[arg(long = "in", value_name = "FILE")]
    pub input: String,

    /// The recipient's certificate, DER or PEM
    #[arg(long, value_name = "FILE", requires = "key")]
    pub cert: Option<String>,

    /// The recipient's private key, PKCS #8, DER or PEM. When absent, the key is the one the
    /// --crypto implementation holds for a recipient the message names
    #[arg(long, value_name = "FILE", requires = "cert")]
    pub key: Option<String>,

    /// File to write the content to; standard output when absent
    #[arg(long, value_name = "FILE")]
    pub out: Option<String>,

    #[command(flatten)]
    pub crypto: CryptoArgs,
}

fn decrypt(args: &DecryptArgs) -> Result<bool> {
    let content_info = read_message(&args.input)?;
    let mut env = args.crypto.cms_environment(args.crypto.pki_environment()?);
    let decrypted = match (&args.cert, &args.key) {
        (Some(cert), Some(key)) => {
            let credential = args
                .crypto
                .recipient_credential(read_certificate(cert)?, &read_der(key)?)?;
            env.decrypt_enveloped_data(&content_info, Some(credential.as_ref()))?
        }
        _ => {
            let store = args.crypto.store()?;
            store.register(&mut env);
            let decrypted = env
                .decrypt_enveloped_data(&content_info, None)
                .map_err(|e| format!("with a key from {}: {e}", store.description()))?;
            eprintln!(
                "decrypted with the key from {} for {}",
                store.description(),
                recipient_identifier(&decrypted.recipient)
            );
            decrypted
        }
    };
    if decrypted.content_type != ID_DATA {
        eprintln!(
            "the content is of type {}",
            display::oid(&decrypted.content_type)
        );
    }
    write_content(args.out.as_deref(), &decrypted.content)?;
    Ok(true)
}

// ---- sign

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("signer").required(true).multiple(false)))]
pub struct SignArgs {
    /// File to sign
    #[arg(long = "in", value_name = "FILE")]
    pub input: String,

    /// The signer's certificate, DER or PEM. Without --key, it chooses the key the --crypto
    /// implementation holds for it
    #[arg(long, value_name = "FILE", group = "signer")]
    pub cert: Option<String>,

    /// The signer's private key, PKCS #8, DER or PEM. When absent, the key is one the --crypto
    /// implementation holds, chosen by --cert, --email or --skid
    #[arg(long, value_name = "FILE", requires = "cert")]
    pub key: Option<String>,

    /// Sign with the key the --crypto implementation holds for a certificate containing this
    /// email address and permitting signing
    #[arg(long, value_name = "ADDRESS", group = "signer")]
    pub email: Option<String>,

    /// Sign with the key the --crypto implementation holds for the certificate with this subject
    /// key identifier, as hex, which `certval cred list` shows
    #[arg(long, value_name = "HEX", group = "signer")]
    pub skid: Option<String>,

    /// File to write the message to
    #[arg(long, value_name = "FILE")]
    pub out: String,

    /// Digest algorithm
    #[arg(long, value_enum, default_value_t = Hash::Sha256)]
    pub digest: Hash,

    /// Sign with RSASSA-PSS rather than PKCS #1 v1.5, for an RSA key
    #[arg(long)]
    pub pss: bool,

    /// Leave the content out of the message
    #[arg(long)]
    pub detached: bool,

    /// Leave out the signing-certificate-v2 attribute, which binds the signer's certificate
    #[arg(long)]
    pub no_ess_cert_id: bool,

    /// Which certificates the message contains
    #[arg(long, value_enum, default_value_t = Include::Signer)]
    pub include: Include,

    /// More certificates for the message to contain, e.g. intermediates, DER or PEM; repeatable
    #[arg(long, value_name = "FILE")]
    pub certfile: Vec<String>,

    /// Encoding of the message written
    #[arg(long, value_enum, default_value_t = Form::Der)]
    pub outform: Form,

    #[command(flatten)]
    pub crypto: CryptoArgs,
}

/// How a signer is identified: a certificate with its key file, or a certificate, an email address or
/// a subject key identifier that chooses a key the --crypto implementation holds.
pub struct SignerChoice<'a> {
    pub cert: Option<&'a str>,
    pub key: Option<&'a str>,
    pub email: Option<&'a str>,
    pub skid: Option<&'a str>,
    pub crypto: &'a CryptoArgs,
}

/// The signing credential `args` choose: from a key file, or held by a store, which is then
/// registered on `env`.
pub fn signer_credential(
    args: &SignerChoice<'_>,
    env: &mut CmsEnvironment,
) -> Result<SharedSigningCredential> {
    if let (Some(cert), Some(key)) = (args.cert, args.key) {
        return Ok(Arc::from(
            args.crypto
                .signing_credential(read_certificate(cert)?, &read_der(key)?)?,
        ));
    }
    let store = args.crypto.store()?;
    store.register(env);
    let sid;
    let (lookup, what) = if let Some(cert) = args.cert {
        let cert = read_certificate(cert)?;
        let tbs = cert.tbs_certificate();
        sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: tbs.issuer().clone(),
            serial_number: tbs.serial_number().clone(),
        });
        (
            SigningCredentialLookup::Identifier(&sid),
            format!("the certificate {}", display::name(tbs.subject())),
        )
    } else if let Some(skid) = args.skid {
        sid = SignerIdentifier::SubjectKeyIdentifier(SubjectKeyIdentifier(OctetString::new(
            from_hex(skid)?,
        )?));
        (
            SigningCredentialLookup::Identifier(&sid),
            format!("subject key identifier {skid}"),
        )
    } else if let Some(email) = args.email {
        (
            SigningCredentialLookup::EmailAddress(email),
            format!("the email address {email}"),
        )
    } else {
        return Err("no signer: one of --cert, --email and --skid is required".into());
    };
    let mut found = env.find_signing_credentials(lookup)?;
    match found.len() {
        0 => Err(format!(
            "{} holds no key permitting signing for {what}",
            store.description()
        )
        .into()),
        1 => {
            let (credential, _) = found.remove(0);
            eprintln!(
                "signing with the key from {} for {}",
                store.description(),
                display::name(credential.certificate().tbs_certificate().subject())
            );
            Ok(credential)
        }
        n => {
            let mut message = format!(
                "{} holds {n} keys permitting signing for {what}; choose one with --skid:",
                store.description()
            );
            for (credential, _) in &found {
                message.push_str(&format!(
                    "\n    {}",
                    describe_briefly(credential.certificate())
                ));
            }
            Err(message.into())
        }
    }
}

/// A certificate's subject on one line and, as a list below it, its issuer, its notAfter, and its
/// subject key identifier, or serial number without one: enough to choose between certificates for
/// the same address.
fn describe_briefly(cert: &Certificate) -> String {
    let tbs = cert.tbs_certificate();
    let mut subject = display::name(tbs.subject());
    if subject.is_empty() {
        subject = String::from("(empty subject)");
    }
    let id = match certval_cms::signer_identifier(cert) {
        Ok(SignerIdentifier::SubjectKeyIdentifier(skid)) => {
            format!("subject key identifier {}", display::hex(skid.0.as_bytes()))
        }
        _ => format!("serial {}", display::hex(tbs.serial_number().as_bytes())),
    };
    format!(
        "{subject}\n        - issuer {}\n        - expires {}\n        - {id}",
        display::name(tbs.issuer()),
        display::time(&tbs.validity().not_after)
    )
}

fn sign(args: &SignArgs) -> Result<bool> {
    let content = std::fs::read(&args.input).map_err(|e| format!("{}: {e}", args.input))?;
    let mut env = args.crypto.cms_environment(args.crypto.pki_environment()?);
    let held = signer_credential(
        &SignerChoice {
            cert: args.cert.as_deref(),
            key: args.key.as_deref(),
            email: args.email.as_deref(),
            skid: args.skid.as_deref(),
            crypto: &args.crypto,
        },
        &mut env,
    )?;
    let credential: &dyn SigningCredential = held.as_ref();

    let digest = args.digest.digest();
    let mut signer = Signer::explicit(credential).digest(digest);
    if args.pss {
        signer = signer.signature_algorithm(rsa_pss(digest)?);
    }
    if args.no_ess_cert_id {
        signer = signer.without_ess_cert_id();
    }

    let mut builder = SignedDataBuilder::new(&content);
    builder.add_signer(signer);
    builder.include_certificates(match args.include {
        Include::Signer => IncludeCertificates::Signers,
        Include::None => IncludeCertificates::None,
    });
    for file in &args.certfile {
        for der in read_certs(file)? {
            builder
                .add_certificate(Certificate::from_der(&der).map_err(|e| format!("{file}: {e}"))?);
        }
    }
    if args.detached {
        builder.detached();
    }
    let built = builder.build(&env)?;
    write_message(&args.out, &built.content_info, args.outform)?;
    Ok(true)
}

// ---- verify

#[derive(clap::Args)]
pub struct VerifyArgs {
    /// The message, DER or PEM
    #[arg(long = "in", value_name = "FILE")]
    pub input: String,

    /// The content of a detached signature
    #[arg(long, value_name = "FILE")]
    pub content: Option<String>,

    /// File to write the content to
    #[arg(long, value_name = "FILE")]
    pub out: Option<String>,

    /// Which signers must verify
    #[arg(long, value_enum, default_value_t = Policy::AllMustVerify)]
    pub policy: Policy,

    /// Trust anchor certificate, DER, or PEM holding one or more; repeatable. With this, --ta-cbor
    /// or --store, each signer's certificate is validated; with none of them, only the signatures
    /// are verified
    #[arg(long, value_name = "FILE", conflicts_with = "store")]
    pub anchor: Vec<String>,

    /// Store compiled into this binary to take anchors and CA certificates from; see
    /// `certval verify --list-stores`
    #[arg(long)]
    pub store: Option<String>,

    /// Trust anchor store, CBOR, as pittv3 writes it (--generate --cbor-ta-store) or a certval trust
    /// store provider serializes it. Combines with --anchor; used instead of --store
    #[arg(long, value_name = "FILE", conflicts_with = "store")]
    pub ta_cbor: Option<String>,

    /// CA store, CBOR: CA certificates and their partial paths, as pittv3 writes it (--generate
    /// --cbor) or a certval-stores crate carries it. With --store, its certificates join the
    /// store's; otherwise it is used with the anchors named by --anchor or --ta-cbor. Needs one of
    /// them
    #[arg(long, value_name = "FILE")]
    pub cbor: Option<String>,

    /// Certificate to consider, DER, or PEM holding one or more; repeatable: an intermediate CA
    /// beyond those the message contains, or a signer's certificate the message does not carry
    #[arg(long, value_name = "FILE")]
    pub chain: Vec<String>,

    /// JSON certification path validation settings (policy, time of interest, revocation)
    #[arg(long, value_name = "FILE")]
    pub settings: Option<String>,

    /// Check revocation status: against --crl and the CRLs and OCSP responses the message carries,
    /// then over the network (CRLs and OCSP). Off unless asked for, as with openssl cms -verify; a
    /// settings file can also turn it on
    #[arg(long)]
    pub check_revocation: bool,

    /// CRL to consult when checking revocation, DER or PEM; repeatable. Consulted before any CRL or
    /// OCSP responder a certificate names
    #[arg(long, value_name = "FILE")]
    pub crl: Vec<String>,

    /// Fetch issuers a signer's path needs and the trust sources lack, from the URIs in the
    /// certificates' authority and subject information access extensions
    #[arg(long)]
    pub fetch: bool,

    #[command(flatten)]
    pub crypto: CryptoArgs,
}

async fn verify(args: &VerifyArgs) -> Result<bool> {
    let content_info = read_message(&args.input)?;
    let detached = args
        .content
        .as_ref()
        .map(|file| std::fs::read(file).map_err(|e| format!("{file}: {e}")))
        .transpose()?;

    let vet = !args.anchor.is_empty() || args.ta_cbor.is_some() || args.store.is_some();
    if args.cbor.is_some() && !vet {
        return Err("--cbor needs trust anchors: --anchor, --ta-cbor or --store".into());
    }
    if args.fetch && !vet {
        return Err("--fetch needs trust anchors: --anchor, --ta-cbor or --store".into());
    }
    let mut cps = trust::settings(args.settings.as_deref())?;
    if args.check_revocation {
        cps.set_check_revocation_status(true);
    }
    let mut pe = args.crypto.pki_environment()?;
    if vet {
        trust::add_trust(
            &mut pe,
            &cps,
            &args.anchor,
            args.ta_cbor.as_deref(),
            args.store.as_deref(),
            args.cbor.as_deref(),
            &args.chain,
            &args.crl,
        )?;
    }
    let mut env: CmsEnvironment = args.crypto.cms_environment(pe);
    // --chain certificates are also where a signer's certificate is found when the message does
    // not carry it, as when it was signed with --include none.
    add_chain_signers(&mut env, &args.chain)?;
    let policy = match args.policy {
        Policy::AllMustVerify => SignerPolicy::AllMustVerify,
        Policy::FirstValid => SignerPolicy::FirstValid,
        Policy::ReportAll => SignerPolicy::ReportAll,
    };
    // Each signer's path is built and validated by certval's build_and_validate: the message's CA
    // certificates join the trust sources, issuers are fetched with --fetch, and revocation, when
    // checked, comes from --crl, the message's CRLs and OCSP responses, and the network.
    let settings = vet.then_some(&cps);
    let verified = if args.fetch {
        let mut fetcher = HttpCertificateFetcher::new(&cps);
        env.verify_signed_data_async(
            &content_info,
            detached.as_deref(),
            settings,
            policy,
            &mut fetcher,
        )
        .await?
    } else {
        env.verify_signed_data_async(
            &content_info,
            detached.as_deref(),
            settings,
            policy,
            &mut NoFetcher,
        )
        .await?
    };

    for signer in &verified.verified_signers {
        let validated = match &signer.vetting {
            Vetting::Validated(_) => "certificate validated",
            _ => "certificate not validated",
        };
        println!(
            "signer {}: signature verified, {validated}",
            display::name(signer.certificate.tbs_certificate().subject())
        );
    }
    for (sid, e) in &verified.failed {
        println!("signer {}: {e}", signer_identifier(sid));
    }
    for sid in &verified.unchecked {
        println!("signer {}: not checked", signer_identifier(sid));
    }
    // Under report-all the library returns a report, not a verdict, even when no signer verified:
    // nothing is written out then, and the exit status says whether every signer verified.
    let accepted = match args.policy {
        Policy::ReportAll => verified.failed.is_empty(),
        _ => true,
    };
    if accepted {
        if let Some(out) = &args.out {
            write_content(Some(out), &verified.content)?;
        }
    }
    Ok(accepted)
}

/// Offers the certificates in `chain`'s files as signers' certificates, for a message that does
/// not carry its signer's certificate.
pub(crate) fn add_chain_signers(env: &mut CmsEnvironment, chain: &[String]) -> Result<()> {
    if chain.is_empty() {
        return Ok(());
    }
    let mut certificates = vec![];
    for file in chain {
        for bytes in read_certs(file)? {
            certificates.push(
                Certificate::from_der(&bytes)
                    .map_err(|e| format!("{file}: not a certificate: {e}"))?,
            );
        }
    }
    env.add_signer_certificate_source(ChainCertificates(certificates));
    Ok(())
}

/// The --chain certificates as a source of signers' certificates.
struct ChainCertificates(Vec<Certificate>);

impl SignerCertificateSource for ChainCertificates {
    fn find_signer_certificate(
        &self,
        _env: &CmsEnvironment,
        sid: &SignerIdentifier,
    ) -> certval_cms::Result<Option<Certificate>> {
        Ok(self
            .0
            .iter()
            .find(|cert| certval_cms::signer_matches(sid, cert))
            .cloned())
    }
}

// ---- files

pub(crate) fn read_certificate(file: &str) -> Result<Certificate> {
    Ok(Certificate::from_der(&read_der(file)?)
        .map_err(|e| format!("{file}: not a certificate: {e}"))?)
}

fn read_message(file: &str) -> Result<ContentInfo> {
    Ok(ContentInfo::from_ber(&read_der(file)?)
        .map_err(|e| format!("{file}: not a CMS message: {e}"))?)
}

fn write_message(file: &str, content_info: &ContentInfo, form: Form) -> Result<()> {
    let der = content_info.to_der()?;
    let bytes = match form {
        Form::Der => der,
        Form::Pem => pem_rfc7468::encode_string("CMS", pem_rfc7468::LineEnding::LF, &der)
            .map_err(|e| format!("{file}: {e}"))?
            .into_bytes(),
    };
    std::fs::write(file, bytes).map_err(|e| format!("{file}: {e}"))?;
    Ok(())
}

fn write_content(file: Option<&str>, content: &[u8]) -> Result<()> {
    match file {
        Some(file) => std::fs::write(file, content).map_err(|e| format!("{file}: {e}"))?,
        None => {
            use std::io::Write;
            std::io::stdout().write_all(content)?;
        }
    }
    Ok(())
}

/// Bytes from hex digits, which may be separated by colons, as `display::hex` writes them.
pub(crate) fn from_hex(hex: &str) -> Result<Vec<u8>> {
    let hex = &hex.replace(':', "");
    if !hex.len().is_multiple_of(2) {
        return Err(format!("{hex}: an odd number of hex digits").into());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| format!("{hex}: not hex").into())
        })
        .collect()
}

fn recipient_identifier(rid: &RecipientIdentifier) -> String {
    match rid {
        RecipientIdentifier::IssuerAndSerialNumber(iasn) => format!(
            "issuer {}, serial {}",
            display::name(&iasn.issuer),
            display::hex(iasn.serial_number.as_bytes())
        ),
        RecipientIdentifier::SubjectKeyIdentifier(skid) => {
            format!("subject key identifier {}", display::hex(skid.0.as_bytes()))
        }
    }
}

fn signer_identifier(sid: &SignerIdentifier) -> String {
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(iasn) => format!(
            "issuer {}, serial {}",
            display::name(&iasn.issuer),
            display::hex(iasn.serial_number.as_bytes())
        ),
        SignerIdentifier::SubjectKeyIdentifier(skid) => {
            format!("subject key identifier {}", display::hex(skid.0.as_bytes()))
        }
    }
}
