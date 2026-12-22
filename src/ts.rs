//! `certval ts`: request a timestamp from a timestamp authority (RFC 3161) and verify the response,
//! or verify a timestamp kept from earlier.
//!
//! Requests are built, sent and verified by certval-tsp. Data is hashed by the `--crypto` choice's
//! hash providers, and the authority's certificate is validated as `verify` validates a certificate,
//! from the trust anchors named.

use std::time::Duration;

use const_oid::db::{
    fips202::{ID_SHAKE_128, ID_SHAKE_256},
    rfc5912::{ID_SHA_224, ID_SHA_256, ID_SHA_384, ID_SHA_512},
};
use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::Decode;
use spki::AlgorithmIdentifier;
use x509_tsp::{MessageImprint, TimeStampToken};

use certval::{CertificateFetcher, CertificationPathSettings, HttpCertificateFetcher, NoFetcher};
use certval_cms::CmsEnvironment;
use certval_tsp::{
    imprint_algorithm, token_from_attribute_value, verify_timestamp, verify_timestamp_imprint,
    verify_timestamp_response, Nonce, TimestampAuthority, TimestampRequest, VerifiedTimestamp,
};

use crate::crypto::CryptoArgs;
use crate::display;
use crate::input::read_der;
use crate::trust;
use crate::Result;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Request a timestamp over a file from a timestamp authority, and verify the response
    Request(RequestArgs),
    /// Write a timestamp request over a file (a .tsq file) without sending it, for an authority
    /// reached some other way. `ts verify --query` checks the response
    Query(QueryArgs),
    /// Verify a timestamp kept from earlier: over a file, over a digest, or as the answer to a
    /// saved request
    Verify(VerifyArgs),
}

/// The digest algorithms `--hash` names. Whether one can be used depends on the `--crypto`
/// choice's hash providers; certval's software computes all of these (the SHAKEs with RFC 8702's
/// output lengths).
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum ImprintHash {
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Shake128,
    Shake256,
}

impl ImprintHash {
    /// The algorithm identifier, with parameters absent.
    fn algorithm(self) -> AlgorithmIdentifier<Any> {
        let oid = match self {
            ImprintHash::Sha224 => ID_SHA_224,
            ImprintHash::Sha256 => ID_SHA_256,
            ImprintHash::Sha384 => ID_SHA_384,
            ImprintHash::Sha512 => ID_SHA_512,
            ImprintHash::Shake128 => ID_SHAKE_128,
            ImprintHash::Shake256 => ID_SHAKE_256,
        };
        AlgorithmIdentifier {
            oid,
            parameters: None,
        }
    }
}

/// What the authority's certificate is validated against, shared by both subcommands.
#[derive(clap::Args)]
pub struct TrustArgs {
    /// Trust anchor certificate for the authority, DER, or PEM holding one or more; repeatable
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
    /// store's; otherwise it is used with the anchors named by --anchor or --ta-cbor
    #[arg(long, value_name = "FILE")]
    pub cbor: Option<String>,

    /// Certificate to consider, DER, or PEM holding one or more; repeatable: an intermediate CA, or
    /// the authority's certificate when the token does not carry it
    #[arg(long, value_name = "FILE")]
    pub chain: Vec<String>,

    /// JSON certification path validation settings (time of interest, revocation)
    #[arg(long, value_name = "FILE")]
    pub settings: Option<String>,

    /// Check the authority's revocation status over the network (CRLs and OCSP). Off unless asked
    /// for; a settings file can also turn it on
    #[arg(long)]
    pub check_revocation: bool,

    /// CRL to consult when checking revocation, DER or PEM; repeatable
    #[arg(long, value_name = "FILE")]
    pub crl: Vec<String>,

    /// Fetch issuers of the authority's certificate the trust sources lack, from the URIs in the
    /// certificates' authority and subject information access extensions
    #[arg(long)]
    pub fetch: bool,

    #[command(flatten)]
    pub crypto: CryptoArgs,
}

/// What a request asks for, shared by `request` and `query`.
#[derive(clap::Args)]
pub struct RequestOptions {
    /// The file to timestamp
    #[arg(long = "in", value_name = "FILE")]
    pub input: String,

    /// The digest algorithm the file is hashed with
    #[arg(long, value_enum, default_value_t = ImprintHash::Sha256)]
    pub hash: ImprintHash,

    /// The policy to ask the authority to timestamp under, as an OID. The response must name it
    #[arg(long, value_name = "OID")]
    pub policy: Option<String>,

    /// Send no nonce. The response is then fresh only by its time
    #[arg(long)]
    pub no_nonce: bool,

    /// Do not ask the authority to include its certificate. Its certificate must then be given
    /// with --chain or come from the trust sources when the response is verified
    #[arg(long)]
    pub no_cert_req: bool,
}

#[derive(clap::Args)]
pub struct RequestArgs {
    #[command(flatten)]
    pub options: RequestOptions,

    /// The timestamp authority's URL
    #[arg(long)]
    pub url: String,

    /// Seconds to wait for the authority
    #[arg(long, value_name = "SECONDS", default_value_t = certval_tsp::DEFAULT_TIMEOUT.as_secs())]
    pub timeout: u64,

    /// File to write the request to, DER (a .tsq file)
    #[arg(long, value_name = "FILE")]
    pub query_out: Option<String>,

    /// File to write the response to, DER (a .tsr file). Written before it is verified
    #[arg(long, value_name = "FILE")]
    pub out: Option<String>,

    #[command(flatten)]
    pub trust: TrustArgs,
}

#[derive(clap::Args)]
pub struct QueryArgs {
    #[command(flatten)]
    pub options: RequestOptions,

    /// File to write the request to, DER (a .tsq file)
    #[arg(long, value_name = "FILE")]
    pub out: String,

    #[command(flatten)]
    pub crypto: CryptoArgs,
}

#[derive(clap::Args)]
#[group(id = "target", required = true, args = ["data", "digest", "query"])]
pub struct VerifyArgs {
    /// The timestamp: a response (a .tsr file) or the token alone, DER or PEM
    #[arg(long = "in", value_name = "FILE")]
    pub input: String,

    /// The file the timestamp covers, hashed with the algorithm the token names
    #[arg(long, value_name = "FILE")]
    pub data: Option<String>,

    /// The digest the timestamp covers, in hex, computed with the algorithm the token names
    #[arg(long, value_name = "HEX")]
    pub digest: Option<String>,

    /// The request the timestamp answers (a .tsq file). The response must then carry its imprint,
    /// its nonce and any policy it named. Needs a response, not a token alone
    #[arg(long, value_name = "FILE")]
    pub query: Option<String>,

    #[command(flatten)]
    pub trust: TrustArgs,
}

/// What a verification is to check the timestamp against.
enum TimestampVerificationTarget {
    Data(Vec<u8>),
    Imprint(MessageImprint),
    Request(TimestampRequest),
}

/// The request `options` describe, its file hashed by `pe`'s hash providers.
fn build_request(
    options: &RequestOptions,
    pe: &certval::PkiEnvironment,
) -> Result<TimestampRequest> {
    let data = std::fs::read(&options.input).map_err(|e| format!("{}: {e}", options.input))?;
    let nonce = if options.no_nonce {
        Nonce::Omitted
    } else {
        Nonce::default()
    };
    let mut request = TimestampRequest::new(pe, options.hash.algorithm(), &data, nonce)?
        .with_cert_req(!options.no_cert_req);
    if let Some(policy) = &options.policy {
        let policy =
            ObjectIdentifier::new(policy).map_err(|e| format!("--policy {policy}: {e}"))?;
        request = request.with_policy(policy);
    }
    Ok(request)
}

/// A `PkiEnvironment` from `args`'s `--crypto` choice with the trust anchors, intermediates and CRLs
/// it names, and the path validation settings.
fn trust_environment(
    args: &TrustArgs,
) -> Result<(certval::PkiEnvironment, CertificationPathSettings)> {
    if args.anchor.is_empty() && args.ta_cbor.is_none() && args.store.is_none() {
        return Err(
            "name trust anchors for the authority with --anchor or --ta-cbor, or a store with --store"
                .into(),
        );
    }
    let mut cps = trust::settings(args.settings.as_deref())?;
    if args.check_revocation {
        cps.set_check_revocation_status(true);
    }
    let mut pe = args.crypto.pki_environment()?;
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
    Ok((pe, cps))
}

/// Verifies `token` (with `response`, its whole `TimeStampResp`, when it came in one) against
/// `target`.
async fn verify_token<F: CertificateFetcher>(
    env: &mut CmsEnvironment,
    cps: &CertificationPathSettings,
    token: &TimeStampToken,
    response: &[u8],
    target: &TimestampVerificationTarget,
    fetcher: &mut F,
) -> std::result::Result<VerifiedTimestamp, certval_tsp::Error> {
    match target {
        TimestampVerificationTarget::Data(data) => {
            verify_timestamp(env, cps, token, data, None, fetcher).await
        }
        TimestampVerificationTarget::Imprint(imprint) => {
            verify_timestamp_imprint(env, cps, token, imprint, None, fetcher).await
        }
        TimestampVerificationTarget::Request(request) => {
            verify_timestamp_response(env, cps, request, response, fetcher).await
        }
    }
}

/// Prints the outcome of a verification, and whether it succeeded.
fn report(
    verified: std::result::Result<VerifiedTimestamp, certval_tsp::Error>,
    nonce: &str,
) -> bool {
    match verified {
        Ok(verified) => {
            println!("Verified");
            print_verified(&verified, nonce);
            true
        }
        Err(e) => {
            println!("Not verified: {e}");
            false
        }
    }
}

/// Prints what a verified timestamp establishes.
fn print_verified(verified: &VerifiedTimestamp, nonce: &str) {
    let gen_time = der::DateTime::from_unix_duration(verified.gen_time.to_unix_duration())
        .map(|t| t.to_string())
        .unwrap_or_else(|_| format!("{:?}", verified.gen_time));
    let tst_info = &verified.tst_info;
    println!("Time:        {gen_time}");
    println!("Policy:      {}", display::oid(&tst_info.policy));
    println!(
        "Serial:      {}",
        display::hex(tst_info.serial_number.as_bytes())
    );
    println!(
        "Authority:   {}",
        display::name(verified.authority.tbs_certificate().subject())
    );
    if let Some(tsa) = &tst_info.tsa {
        println!("TSA name:    {}", display::general_name(tsa));
    }
    println!("Nonce:       {nonce}");
}

async fn request(args: &RequestArgs) -> Result<bool> {
    let (pe, cps) = trust_environment(&args.trust)?;
    let request = build_request(&args.options, &pe)?;
    if let Some(file) = &args.query_out {
        std::fs::write(file, request.to_der()?).map_err(|e| format!("{file}: {e}"))?;
    }

    println!("Authority URL: {}", args.url);
    let tsa = TimestampAuthority::new(reqwest::Client::new(), args.url.clone())
        .with_timeout(Duration::from_secs(args.timeout));
    let response = tsa.request(&request).await?;
    if let Some(file) = &args.out {
        std::fs::write(file, &response).map_err(|e| format!("{file}: {e}"))?;
    }

    let mut env = args.trust.crypto.cms_environment(pe);
    crate::cms::add_chain_signers(&mut env, &args.trust.chain)?;
    let verified = if args.trust.fetch {
        let mut fetcher = HttpCertificateFetcher::new(&cps);
        verify_timestamp_response(&mut env, &cps, &request, &response, &mut fetcher).await
    } else {
        verify_timestamp_response(&mut env, &cps, &request, &response, &mut NoFetcher).await
    };
    let nonce = if args.options.no_nonce {
        "none sent"
    } else {
        "echoed"
    };
    Ok(report(verified, nonce))
}

fn query(args: &QueryArgs) -> Result<bool> {
    let pe = args.crypto.pki_environment()?;
    let request = build_request(&args.options, &pe)?;
    std::fs::write(&args.out, request.to_der()?).map_err(|e| format!("{}: {e}", args.out))?;
    Ok(true)
}

async fn verify(args: &VerifyArgs) -> Result<bool> {
    let response = read_der(&args.input)?;
    // A TimeStampResp or a bare token, as token_from_attribute_value reads an attribute value.
    let token = token_from_attribute_value(
        &Any::from_der(&response).map_err(|e| format!("{}: not DER: {e}", args.input))?,
    )
    .map_err(|e| format!("{}: {e}", args.input))?;

    let target = if let Some(file) = &args.data {
        TimestampVerificationTarget::Data(std::fs::read(file).map_err(|e| format!("{file}: {e}"))?)
    } else if let Some(hex) = &args.digest {
        let digest = crate::cms::from_hex(hex)?;
        TimestampVerificationTarget::Imprint(MessageImprint {
            hash_algorithm: imprint_algorithm(&token)?,
            hashed_message: OctetString::new(digest)?,
        })
    } else if let Some(file) = &args.query {
        if cms::content_info::ContentInfo::from_der(&response).is_ok() {
            return Err("--query needs a response (a .tsr file), not a token alone".into());
        }
        TimestampVerificationTarget::Request(
            TimestampRequest::from_der(&read_der(file)?).map_err(|e| format!("{file}: {e}"))?,
        )
    } else {
        return Err("give one of --data, --digest or --query".into());
    };
    let (pe, cps) = trust_environment(&args.trust)?;
    let mut env = args.trust.crypto.cms_environment(pe);
    crate::cms::add_chain_signers(&mut env, &args.trust.chain)?;
    let verified = if args.trust.fetch {
        let mut fetcher = HttpCertificateFetcher::new(&cps);
        verify_token(&mut env, &cps, &token, &response, &target, &mut fetcher).await
    } else {
        verify_token(&mut env, &cps, &token, &response, &target, &mut NoFetcher).await
    };
    let nonce = match (&target, &verified) {
        (TimestampVerificationTarget::Request(request), _)
            if request.freshness().nonce.is_some() =>
        {
            "matches the request"
        }
        (TimestampVerificationTarget::Request(_), _) => "none in the request",
        (_, Ok(v)) if v.tst_info.nonce.is_some() => "present, not checked without --query",
        _ => "none",
    };
    Ok(report(verified, nonce))
}

pub async fn run(command: &Command) -> Result<bool> {
    match command {
        Command::Request(args) => request(args).await,
        Command::Query(args) => query(args),
        Command::Verify(args) => verify(args).await,
    }
}
