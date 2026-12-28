//! `certval tls`: connect to a TLS server and report how certval-rustls judged its certificate.
//!
//! The verdict is given inside the handshake by certval-rustls's `CertvalServerVerifier`, as it
//! would be in an application: nothing is fetched, and the path runs through the trust sources and
//! the certificates the server sent. Trust anchors, intermediates, settings and CRLs are named as
//! for `verify`. The connection is closed once the handshake ends; no application data is sent.
//!
//! What the server sent is printed whether or not it was accepted. `RUST_LOG=certval_rustls=debug`
//! adds why a certificate, or an alternate certificate, was rejected.

use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, ServerName, UnixTime},
    version::{TLS12, TLS13},
    ClientConfig, DigitallySignedStruct, SignatureScheme, DEFAULT_VERSIONS,
};
use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};
use tokio_rustls::TlsConnector;

use der::Decode;
use x509_cert::{
    ext::pkix::{name::GeneralName, SubjectAltName},
    Certificate,
};

use certval::{CertificationPath, CertificationPathResults, RevocationSource};
use certval_rustls::{set_revocation_checking, CertvalServerVerifier, RevocationChecking};

use crate::{crypto::CryptoArgs, display, input::read_der, trust, verify::print_path, Result};

/// How long to wait for the connection, and then for the handshake.
const TIMEOUT: Duration = Duration::from_secs(15);

/// What is done about a certificate whose revocation status cannot be determined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Revocation {
    /// Every certificate's status must be determined
    Required,
    /// The server certificate's status must be determined; a CA certificate's may be unknown
    RequiredForEndEntity,
    /// Status is checked where data is at hand; a certificate with none is accepted
    WhenAvailable,
    /// Revocation is not checked
    Off,
}

#[derive(clap::Args)]
pub struct Args {
    /// Server to connect to, as host or host:port; the port is 443 when none is given
    pub server: String,

    /// Name the certificate must be valid for, and the name sent to the server, when it is not the
    /// host connected to
    #[arg(long, value_name = "NAME")]
    pub servername: Option<String>,

    /// Offer TLS 1.2 only
    #[arg(long, conflicts_with = "tls13")]
    pub tls12: bool,

    /// Offer TLS 1.3 only
    #[arg(long)]
    pub tls13: bool,

    /// Also try the alternate certificates embedded in the server's certificate, when the
    /// certificate itself has no valid path. Experimental: it follows
    /// draft-davidben-lamps-turducken-certs and will change with it
    #[arg(long)]
    pub alternates: bool,

    /// Trust anchor certificate, DER, or PEM holding one or more; repeatable. Used instead of
    /// --store
    #[arg(long, value_name = "FILE", conflicts_with = "store")]
    pub anchor: Vec<String>,

    /// Store compiled into this binary to take anchors and CA certificates from; `verify
    /// --list-stores` prints them
    #[arg(long)]
    pub store: Option<String>,

    /// Trust anchor store, CBOR. Combines with --anchor; used instead of --store
    #[arg(long, value_name = "FILE", conflicts_with = "store")]
    pub ta_cbor: Option<String>,

    /// CA store, CBOR: CA certificates and their partial paths
    #[arg(long, value_name = "FILE")]
    pub cbor: Option<String>,

    /// Intermediate CA certificate to consider beside the ones the server sends, DER, or PEM
    /// holding one or more; repeatable
    #[arg(long, value_name = "FILE")]
    pub chain: Vec<String>,

    /// JSON certification path validation settings (policy, revocation)
    #[arg(long, value_name = "FILE")]
    pub settings: Option<String>,

    /// How revocation is checked, from --crl and a stapled OCSP response: nothing is fetched in a
    /// handshake. Without it revocation is as the settings have it, which is off when no
    /// --settings file is given
    #[arg(long, value_enum, value_name = "LEVEL")]
    pub revocation: Option<Revocation>,

    /// CRL to consult when checking revocation, DER or PEM; repeatable
    #[arg(long, value_name = "FILE")]
    pub crl: Vec<String>,

    #[command(flatten)]
    pub crypto: CryptoArgs,
}

/// What the server sent for the verifier to judge.
struct Sent {
    certificates: Vec<Vec<u8>>,
    ocsp_response: Vec<u8>,
}

/// Records what the server sent, which rustls does not keep when the certificate is rejected, and
/// leaves every decision to the verifier it wraps.
#[derive(Debug)]
struct Recorder {
    verifier: CertvalServerVerifier,
    sent: Arc<Mutex<Option<Sent>>>,
}

impl std::fmt::Debug for Sent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} certificate(s)", self.certificates.len())
    }
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut sent) = self.sent.lock() {
            *sent = Some(Sent {
                certificates: std::iter::once(end_entity)
                    .chain(intermediates)
                    .map(|certificate| certificate.to_vec())
                    .collect(),
                ocsp_response: ocsp_response.to_vec(),
            });
        }
        self.verifier
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

/// The host and port named by `server`, the port 443 when it names none. An IPv6 address with a
/// port is written in brackets.
fn host_and_port(server: &str) -> Result<(String, u16)> {
    let (host, port) = match server.rsplit_once(':') {
        // A colon inside an unbracketed IPv6 address is not a port separator.
        Some((host, _)) if host.contains(':') && !host.ends_with(']') => (server, None),
        Some((host, port)) => (host, Some(port)),
        None => (server, None),
    };
    let port = match port {
        Some(port) => port
            .parse()
            .map_err(|_| format!("{server}: {port} is not a port"))?,
        None => 443,
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err(format!("{server}: no host").into());
    }
    Ok((host.to_string(), port))
}

/// Prints each certificate the server sent, the server's own first.
fn print_sent(sent: &Sent) {
    let stapled = match sent.ocsp_response.len() {
        0 => "no stapled OCSP response".to_string(),
        len => format!("a stapled OCSP response of {len} bytes"),
    };
    println!(
        "server sent {} certificate(s) and {stapled}",
        sent.certificates.len()
    );
    for (i, der) in sent.certificates.iter().enumerate() {
        match Certificate::from_der(der) {
            Ok(certificate) => {
                let tbs = certificate.tbs_certificate();
                println!("  {i} subject  {}", display::name(tbs.subject()));
                println!("    issuer   {}", display::name(tbs.issuer()));
            }
            Err(e) => println!("  {i} does not decode: {e}"),
        }
    }
}

/// Prints the DNS names and IP addresses the accepted certificate is valid for, which are what the
/// server's name was matched against. Which of them matched is the verifier's to say, and it does
/// not, so all are listed.
fn print_names(path: &CertificationPath) {
    let names: Vec<String> = path
        .target
        .decoded()
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .ok()
        .flatten()
        .map(|(_critical, names)| {
            names
                .0
                .iter()
                .filter(|name| matches!(name, GeneralName::DnsName(_) | GeneralName::IpAddress(_)))
                .map(display::general_name)
                .collect()
        })
        .unwrap_or_default();
    match names.is_empty() {
        true => println!("    names         none"),
        false => println!("    names         {}", names.join(", ")),
    }
}

/// Prints what certval's results say of the path a certificate was accepted through: what settled
/// each certificate's revocation status, when revocation was checked, and the policies the path
/// is valid for.
fn print_results(path: &CertificationPath, results: &CertificationPathResults, revocation: bool) {
    if let (true, Some(sources)) = (revocation, results.get_revocation_source()) {
        // One for each certificate beneath the anchor, the target's last.
        let subjects = path
            .intermediates
            .iter()
            .map(|ca| ca.decoded().tbs_certificate().subject())
            .chain([path.target.decoded().tbs_certificate().subject()]);
        for (subject, source) in subjects.zip(sources) {
            let source = match source {
                RevocationSource::None => "not determined".to_string(),
                source => format!("{source:?}"),
            };
            println!("    revocation    {}: {source}", display::name(subject));
        }
    }
    let policies: Vec<String> = results
        .get_final_valid_policy_graph()
        .as_ref()
        .and_then(|tree| tree.last())
        .map(|row| {
            row.iter()
                .map(|node| display::oid(&node.valid_policy))
                .collect()
        })
        .unwrap_or_default();
    match policies.is_empty() {
        true => println!("    policies      none"),
        false => println!("    policies      {}", policies.join(", ")),
    }
}

/// certval-rustls's error for this command to report. Its text for one of certval's errors begins
/// "certval:", as this command's own error line does, so certval's error is reported itself.
fn setup_error(e: certval_rustls::Error) -> Box<dyn std::error::Error> {
    match e {
        certval_rustls::Error::Certval(e) => e.into(),
        e => e.into(),
    }
}

/// The certificate error inside a failed handshake's I/O error, if that is why it failed.
fn certificate_error(e: &io::Error) -> Option<&rustls::CertificateError> {
    match e.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::InvalidCertificate(e) => Some(e),
        _ => None,
    }
}

pub async fn run(args: &Args) -> Result<bool> {
    if args.anchor.is_empty() && args.ta_cbor.is_none() && args.store.is_none() {
        return Err(
            "name trust anchors with --anchor or --ta-cbor, or a store with --store".into(),
        );
    }
    let (host, port) = host_and_port(&args.server)?;
    let name = args.servername.as_deref().unwrap_or(&host);
    let server_name = ServerName::try_from(name.to_string())
        .map_err(|_| format!("{name}: not a DNS name or an IP address"))?;

    let mut settings = trust::settings(args.settings.as_deref())?;
    let mut pe = args.crypto.pki_environment()?;
    // With a level, the CRLs are registered by set_revocation_checking, with the level; without
    // one, as `verify` registers them.
    let (crls_for_level, crls_for_settings): (&[String], &[String]) = match args.revocation {
        Some(_) => (&args.crl, &[]),
        None => (&[], &args.crl),
    };
    trust::add_trust(
        &mut pe,
        &settings,
        &args.anchor,
        args.ta_cbor.as_deref(),
        args.store.as_deref(),
        args.cbor.as_deref(),
        &args.chain,
        crls_for_settings,
    )?;
    if let Some(revocation) = args.revocation {
        let crls = crls_for_level
            .iter()
            .map(|file| read_der(file))
            .collect::<Result<Vec<Vec<u8>>>>()?;
        let revocation = match revocation {
            Revocation::Required => RevocationChecking::Required,
            Revocation::RequiredForEndEntity => RevocationChecking::RequiredForEndEntity,
            Revocation::WhenAvailable => RevocationChecking::WhenAvailable,
            Revocation::Off => RevocationChecking::Off,
        };
        set_revocation_checking(&mut pe, &mut settings, revocation, &crls, None)
            .map_err(setup_error)?;
    }

    // The path a certificate was accepted through and certval's results for it, from the
    // verifier's observer.
    let checks_revocation = settings.get_check_revocation_status();
    let accepted: Arc<Mutex<Option<(CertificationPath, CertificationPathResults)>>> =
        Arc::default();
    let observed = accepted.clone();
    let mut verifier = CertvalServerVerifier::new(Arc::new(pe), settings)
        .map_err(setup_error)?
        .with_observer(move |path, results| {
            if let Ok(mut accepted) = observed.lock() {
                *accepted = Some((path.clone(), results.clone()));
            }
        });
    if args.alternates {
        verifier = verifier.with_alternates();
    }
    let sent: Arc<Mutex<Option<Sent>>> = Arc::default();
    let recorder = Recorder {
        verifier,
        sent: sent.clone(),
    };

    let versions = match (args.tls12, args.tls13) {
        (true, _) => &[&TLS12][..],
        (_, true) => &[&TLS13][..],
        _ => DEFAULT_VERSIONS,
    };
    // AWS-LC performs the handshake's key exchange and record protection. The server's
    // certificates and its handshake signature are verified by the --crypto implementation.
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(versions)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(recorder))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    println!("connecting to {host}:{port} as {name}");
    let socket = timeout(TIMEOUT, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| format!("{host}:{port}: the connection timed out"))?
        .map_err(|e| format!("{host}:{port}: {e}"))?;
    // The handshake, in which the verifier is called. A certificate it rejects fails the
    // handshake with the verifier's error.
    let handshake = timeout(TIMEOUT, connector.connect(server_name, socket))
        .await
        .map_err(|_| format!("{host}:{port}: the handshake timed out"))?;

    if let Ok(Some(sent)) = sent.lock().as_deref() {
        print_sent(sent);
    }
    let mut stream = match handshake {
        Ok(stream) => stream,
        Err(e) => {
            return match certificate_error(&e) {
                Some(e) => {
                    println!("rejected: {e:?}");
                    Ok(false)
                }
                None => Err(format!("the handshake failed: {e}").into()),
            }
        }
    };
    let (_socket, connection) = stream.get_ref();

    let version = connection
        .protocol_version()
        .map(|version| format!("{version:?}"));
    let suite = connection
        .negotiated_cipher_suite()
        .map(|suite| format!("{:?}", suite.suite()));
    let group = connection
        .negotiated_key_exchange_group()
        .map(|group| format!("{:?}", group.name()));
    println!(
        "{}, {}, {}",
        version.as_deref().unwrap_or("unknown version"),
        suite.as_deref().unwrap_or("unknown cipher suite"),
        group.as_deref().unwrap_or("unknown key exchange group"),
    );

    if let Ok(Some((path, results))) = accepted.lock().as_deref() {
        let sent = sent.lock();
        let server_certificate = sent
            .as_deref()
            .ok()
            .and_then(Option::as_ref)
            .and_then(|sent| sent.certificates.first());
        match server_certificate.is_some_and(|sent| sent == path.target.as_bytes()) {
            true => println!("accepted: the certificate the server sent"),
            false => {
                let tbs = path.target.decoded().tbs_certificate();
                println!(
                    "accepted: an alternate certificate, serial number {}",
                    display::hex(tbs.serial_number().as_bytes())
                );
            }
        }
        print_path(path);
        print_names(path);
        print_results(path, results, checks_revocation);
    }

    // The verdict is in; a server that has already gone away is not an error.
    let _ = stream.shutdown().await;
    Ok(true)
}
