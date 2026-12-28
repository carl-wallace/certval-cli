//! `certval verify`: validate a certification path to a target certificate.
//!
//! Trust anchors come either from files named with `--anchor` or from a store compiled into the
//! binary (`--store`). Intermediates come from `--chain`, for a store that includes one from the
//! store's own CA certificates, and with `--fetch` from the network. CRLs named with `--crl` are
//! consulted when revocation is checked, before the network. Every path the sources can assemble is
//! validated and reported, and the command succeeds when at least one is valid.

use crate::crypto::CryptoArgs;
use crate::display;
use crate::input::read_der;
use crate::trust;
use crate::Result;
use certval::*;

#[derive(clap::Args)]
pub struct Args {
    /// Certificate to validate, DER or PEM
    pub target: Option<String>,

    /// Trust anchor certificate, DER, or PEM holding one or more; repeatable. Used instead of --store
    #[arg(long, value_name = "FILE", conflicts_with = "store")]
    pub anchor: Vec<String>,

    /// Store compiled into this binary to take anchors and CA certificates from; see --list-stores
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

    /// Intermediate CA certificate to consider, DER, or PEM holding one or more; repeatable
    #[arg(long, value_name = "FILE")]
    pub chain: Vec<String>,

    /// JSON certification path validation settings (policy, time of interest, revocation)
    #[arg(long, value_name = "FILE")]
    pub settings: Option<String>,

    /// Check revocation status over the network (CRLs and OCSP). Off unless asked for, as with
    /// openssl verify; a settings file can also turn it on
    #[arg(long)]
    pub check_revocation: bool,

    /// CRL to consult when checking revocation, DER or PEM; repeatable. Consulted before any CRL or
    /// OCSP responder a certificate names
    #[arg(long, value_name = "FILE")]
    pub crl: Vec<String>,

    /// Fetch issuers the trust sources lack, from the URIs in the certificates' authority and
    /// subject information access extensions, until a fetch turns up nothing new
    #[arg(long)]
    pub fetch: bool,

    /// List the stores this binary contains, then exit
    #[arg(long)]
    pub list_stores: bool,

    #[command(flatten)]
    pub crypto: CryptoArgs,
}

pub async fn run(args: &Args) -> Result<bool> {
    if args.list_stores {
        trust::list_stores();
        return Ok(true);
    }

    let Some(target) = &args.target else {
        return Err("a target certificate is required unless --list-stores is given".into());
    };
    if args.anchor.is_empty() && args.ta_cbor.is_none() && args.store.is_none() {
        return Err(
            "name trust anchors with --anchor or --ta-cbor, or a store with --store".into(),
        );
    }

    let mut cps = trust::settings(args.settings.as_deref())?;
    if args.check_revocation {
        cps.set_check_revocation_status(true);
    }
    let toi = cps.get_time_of_interest();

    let mut pe = args.crypto.pki_environment()?;
    let anchors_only = trust::add_trust(
        &mut pe,
        &cps,
        &args.anchor,
        args.ta_cbor.as_deref(),
        args.store.as_deref(),
        args.cbor.as_deref(),
        &args.chain,
        &args.crl,
    )?;

    let mut target_cert = PDVCertificate::try_from(read_der(target)?.as_slice())
        .map_err(|e| format!("{target}: not a certificate: {e:?}"))?;
    target_cert.parse_extensions(EXTS_OF_INTEREST);

    // Every path the sources can assemble, not just the first that validates: in a cross-certified
    // community there is often more than one, and they need not reach the same verdict. With
    // --fetch, fetching goes on until a fetch turns up nothing new. Revocation is checked for each
    // path as the settings ask, from --crl and then over the network.
    let outcome = if args.fetch {
        let mut fetcher = HttpCertificateFetcher::new(&cps);
        build_and_validate(
            &mut pe,
            &cps,
            &target_cert,
            StopAt::Exhausted,
            &mut NoStapler,
            &mut fetcher,
        )
        .await
    } else {
        build_and_validate(
            &mut pe,
            &cps,
            &target_cert,
            StopAt::Exhausted,
            &mut NoStapler,
            &mut NoFetcher,
        )
        .await
    };

    if let (true, Some(summary)) = (args.fetch, &outcome.summary) {
        println!(
            "fetched {} URI(s) over {} pass(es), adding {} certificate(s)",
            summary.uris_requested, summary.attempts, summary.certificates_added
        );
    }
    if outcome.target_rejected.is_some() {
        println!("target is not valid at the time of interest ({toi})");
        return Ok(false);
    }
    if outcome.tried.is_empty() {
        println!("no candidate paths to a trust anchor");
        if let Some(e) = &outcome.no_paths {
            println!("the builder reported: {e:?}");
        }
        if anchors_only && args.chain.is_empty() && !args.fetch {
            println!(
                "the store includes anchors only; name intermediates with --chain, or use --fetch"
            );
        }
        return Ok(false);
    }

    for (i, tried) in outcome.tried.iter().enumerate() {
        let status = tried
            .results
            .get_validation_status()
            .map(|s| format!("{s:?}"))
            .unwrap_or_else(|| format!("{:?}", tried.outcome));
        println!("path {i}: {status}");
        print_path(&tried.path);
    }
    Ok(outcome.is_valid())
}

/// Prints a path from its anchor down to the target, one subject per line.
pub fn print_path(path: &CertificationPath) {
    if let Ok(name) = get_trust_anchor_name(path.trust_anchor.decoded()) {
        println!("    anchor        {}", display::name(name));
    }
    for ca in &path.intermediates {
        println!(
            "    intermediate  {}",
            display::name(ca.decoded().tbs_certificate().subject())
        );
    }
    println!(
        "    target        {}",
        display::name(path.target.decoded().tbs_certificate().subject())
    );
}
