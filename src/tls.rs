//! `certval tls`: make a TLS handshake and report how certval-rustls judged the peer's certificate.
//!
//! `tls client` connects to a server and reports on the server's certificate, judged by
//! certval-rustls's `CertvalServerVerifier`. `tls server` listens, asks the client that connects
//! for a certificate, and reports on it, judged by `CertvalClientVerifier`. Either verdict is given
//! inside the handshake, as it would be in an application: nothing is fetched, and the path runs
//! through the trust sources and the certificates the peer sent. Trust anchors, intermediates,
//! settings and CRLs are named as for `verify`. The connection is closed once the handshake ends;
//! no application data is sent.
//!
//! What the peer sent is printed whether or not it was accepted. `RUST_LOG=certval_rustls=debug`
//! adds why a certificate, or an alternate certificate, was rejected.

use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        ResolvesClientCert,
    },
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    version::{TLS12, TLS13},
    ClientConfig, CommonState, DigitallySignedStruct, DistinguishedName, ServerConfig,
    SignatureScheme, SupportedProtocolVersion, DEFAULT_VERSIONS,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{error::Elapsed, timeout},
};
use tokio_rustls::{server::TlsStream, TlsAcceptor, TlsConnector};

use der::Decode;
use x509_cert::{
    ext::pkix::{name::GeneralName, SubjectAltName},
    Certificate,
};

use certval::{
    CertificationPath, CertificationPathResults, CertificationPathSettings, PkiEnvironment,
    RevocationSource,
};
use certval_rustls::{
    set_revocation_checking, AlternateChecking, CertvalClientVerifier, CertvalServerVerifier,
    RevocationChecking,
};

use crate::{
    cms::{signer_credential, SignerChoice},
    crypto::CryptoArgs,
    display,
    input::{read_certs, read_der},
    tls_identity::{client_identity, ClientAuthState},
    trust,
    verify::print_path,
    Result,
};

/// How long to wait for the connection, and then for the handshake.
const TIMEOUT: Duration = Duration::from_secs(15);

/// How long `tls client` waits, after presenting a certificate, for the server to refuse it.
const SERVER_REACTION: Duration = Duration::from_secs(2);

/// The versions `--tls12` offers.
static ONLY_TLS12: [&SupportedProtocolVersion; 1] = [&TLS12];

/// The versions `--tls13` offers.
static ONLY_TLS13: [&SupportedProtocolVersion; 1] = [&TLS13];

#[derive(clap::Subcommand)]
pub enum Command {
    /// Connect to a TLS server and report how its certificate was judged
    Client(ClientArgs),
    /// Listen for a TLS client, ask it for a certificate and report how that was judged
    Server(ServerArgs),
}

/// What is done about a certificate whose revocation status cannot be determined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Revocation {
    /// Every certificate's status must be determined
    Required,
    /// The peer's own certificate's status must be determined; a CA certificate's may be unknown
    RequiredForEndEntity,
    /// Status is checked where data is at hand; a certificate with none is accepted
    WhenAvailable,
    /// Revocation is not checked
    Off,
}

/// When the alternate certificates embedded in the peer's certificate are tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Alternates {
    /// After the peer's certificate itself, when that has no valid path
    OuterFirst,
    /// Before the peer's certificate itself
    InnerFirst,
}

impl From<Alternates> for AlternateChecking {
    fn from(alternates: Alternates) -> Self {
        match alternates {
            Alternates::OuterFirst => AlternateChecking::OuterFirst,
            Alternates::InnerFirst => AlternateChecking::InnerFirst,
        }
    }
}

/// What both sides take: the versions offered, and what the peer's certificate is judged with.
#[derive(clap::Args)]
pub struct CommonArgs {
    /// Offer TLS 1.2 only
    #[arg(long, conflicts_with = "tls13")]
    pub tls12: bool,

    /// Offer TLS 1.3 only
    #[arg(long)]
    pub tls13: bool,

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

    /// Intermediate CA certificate to consider beside the ones the peer sends, DER, or PEM
    /// holding one or more; repeatable
    #[arg(long, value_name = "FILE")]
    pub chain: Vec<String>,

    /// JSON certification path validation settings (policy, revocation)
    #[arg(long, value_name = "FILE")]
    pub settings: Option<String>,

    /// How revocation is checked, from --crl and, for a server's certificate, a stapled OCSP
    /// response: nothing is fetched in a handshake. Without it revocation is as the settings have
    /// it, which is off when no --settings file is given
    #[arg(long, value_enum, value_name = "LEVEL")]
    pub revocation: Option<Revocation>,

    /// CRL to consult when checking revocation, DER or PEM; repeatable
    #[arg(long, value_name = "FILE")]
    pub crl: Vec<String>,

    #[command(flatten)]
    pub crypto: CryptoArgs,
}

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("identity").multiple(false)))]
pub struct ClientArgs {
    /// Server to connect to, as host or host:port; the port is 443 when none is given
    pub server: String,

    /// Name the certificate must be valid for, and the name sent to the server, when it is not the
    /// host connected to
    #[arg(long, value_name = "NAME")]
    pub servername: Option<String>,

    /// Also try the alternate certificates embedded in the server's certificate, after that
    /// certificate itself unless the order says otherwise. Experimental: it follows
    /// draft-davidben-lamps-turducken-certs and will change with it
    #[arg(long, value_enum, value_name = "ORDER", num_args = 0..=1, require_equals = true,
        default_missing_value = "outer-first")]
    pub alternates: Option<Alternates>,

    /// The certificate to present when the server asks for one, DER or PEM. Without --key, it
    /// chooses the key the --crypto implementation holds for it
    #[arg(long, value_name = "FILE", group = "identity")]
    pub cert: Option<String>,

    /// The private key for --cert, PKCS #8, DER or PEM, which the --crypto implementation signs
    /// the handshake with. When absent, the key is one that implementation holds, chosen by
    /// --cert, --email or --skid
    #[arg(long, value_name = "FILE", requires = "cert")]
    pub key: Option<String>,

    /// Present the certificate, and sign with the key, that the --crypto implementation holds for
    /// a certificate containing this email address and permitting signing
    #[arg(long, value_name = "ADDRESS", group = "identity")]
    pub email: Option<String>,

    /// Present the certificate, and sign with the key, that the --crypto implementation holds for
    /// the certificate with this subject key identifier, as hex, which `certval cred list` shows
    #[arg(long, value_name = "HEX", group = "identity")]
    pub skid: Option<String>,

    /// CA certificate to send after the client's own, DER, or PEM holding one or more; repeatable
    #[arg(long, value_name = "FILE")]
    pub ca_cert: Vec<String>,

    #[command(flatten)]
    pub common: CommonArgs,
}

#[derive(clap::Args)]
pub struct ServerArgs {
    /// Address to listen on, as host:port. Port 0 takes any free port; the one taken is printed
    pub listen: String,

    /// The server's own certificate, DER, or PEM holding it and then its CA certificates;
    /// repeatable, the server's own first
    #[arg(long, value_name = "FILE", required = true)]
    pub cert: Vec<String>,

    /// The server's private key, PKCS #8, DER or PEM. The handshake is signed with it by AWS-LC,
    /// whatever --crypto says
    #[arg(long, value_name = "FILE")]
    pub key: String,

    /// Exit after this many connections, with success if every client was accepted. Without it
    /// the server takes connections, one at a time, until it is interrupted
    #[arg(long, value_name = "COUNT")]
    pub connections: Option<usize>,

    /// Also try the alternate certificates embedded in a client's certificate, after that
    /// certificate itself unless the order says otherwise. No CA names are then sent to clients as
    /// hints, since they could name an alternate's issuer and not that of the certificate the
    /// client holds. Experimental: it follows draft-davidben-lamps-turducken-certs and will change
    /// with it
    #[arg(long, value_enum, value_name = "ORDER", num_args = 0..=1, require_equals = true,
        default_missing_value = "outer-first")]
    pub alternates: Option<Alternates>,

    #[command(flatten)]
    pub common: CommonArgs,
}

/// The certificates the peer sent for the verifier to judge, with a server's stapled OCSP
/// response.
struct PeerCertificates {
    end_entity: Vec<u8>,
    intermediates: Vec<Vec<u8>>,
    ocsp_response: Vec<u8>,
}

impl PeerCertificates {
    fn new(
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        ocsp_response: &[u8],
    ) -> Self {
        PeerCertificates {
            end_entity: end_entity.to_vec(),
            intermediates: intermediates
                .iter()
                .map(|certificate| certificate.to_vec())
                .collect(),
            ocsp_response: ocsp_response.to_vec(),
        }
    }
}

impl std::fmt::Debug for PeerCertificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} certificate(s)", 1 + self.intermediates.len())
    }
}

/// The path a certificate was accepted through and certval's results for it, from a verifier's
/// observer.
type Accepted = Arc<Mutex<Option<(CertificationPath, CertificationPathResults)>>>;

/// Keeps what the server sent, which rustls does not keep when the certificate is rejected, and
/// leaves every decision to the verifier it wraps.
#[derive(Debug)]
struct CertvalServerVerifierPlus {
    verifier: CertvalServerVerifier,
    peer_certificates: Arc<Mutex<Option<PeerCertificates>>>,
}

impl ServerCertVerifier for CertvalServerVerifierPlus {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut peer_certificates) = self.peer_certificates.lock() {
            *peer_certificates = Some(PeerCertificates::new(
                end_entity,
                intermediates,
                ocsp_response,
            ));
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

/// Keeps what the client sent, which rustls does not keep when the certificate is rejected, and
/// leaves every decision to the verifier it wraps: whether a certificate is required, and the names
/// sent as hints, are the verifier's too.
#[derive(Debug)]
struct CertvalClientVerifierPlus {
    verifier: CertvalClientVerifier,
    peer_certificates: Arc<Mutex<Option<PeerCertificates>>>,
}

impl ClientCertVerifier for CertvalClientVerifierPlus {
    fn client_auth_mandatory(&self) -> bool {
        self.verifier.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.verifier.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        if let Ok(mut peer_certificates) = self.peer_certificates.lock() {
            *peer_certificates = Some(PeerCertificates::new(end_entity, intermediates, &[]));
        }
        self.verifier
            .verify_client_cert(end_entity, intermediates, now)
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

impl CommonArgs {
    /// The versions to offer.
    fn versions(&self) -> &'static [&'static SupportedProtocolVersion] {
        match (self.tls12, self.tls13) {
            (true, _) => &ONLY_TLS12,
            (_, true) => &ONLY_TLS13,
            _ => DEFAULT_VERSIONS,
        }
    }

    /// The environment and settings a verifier judges the peer's certificate with: the trust
    /// anchors, intermediates and CRLs named, verifying with the --crypto choice.
    fn environment(&self) -> Result<(PkiEnvironment, CertificationPathSettings)> {
        if self.anchor.is_empty() && self.ta_cbor.is_none() && self.store.is_none() {
            return Err(
                "name trust anchors with --anchor or --ta-cbor, or a store with --store".into(),
            );
        }
        let mut settings = trust::settings(self.settings.as_deref())?;
        let mut pe = self.crypto.pki_environment()?;
        // With a level, the CRLs are registered by set_revocation_checking, with the level;
        // without one, as `verify` registers them.
        let (crls_for_level, crls_for_settings): (&[String], &[String]) = match self.revocation {
            Some(_) => (&self.crl, &[]),
            None => (&[], &self.crl),
        };
        trust::add_trust(
            &mut pe,
            &settings,
            &self.anchor,
            self.ta_cbor.as_deref(),
            self.store.as_deref(),
            self.cbor.as_deref(),
            &self.chain,
            crls_for_settings,
        )?;
        if let Some(revocation) = self.revocation {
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
        Ok((pe, settings))
    }
}

/// A client's identity: the resolver that presents it, what the handshake did with it, and the
/// subject of its certificate.
type Identity = (
    Arc<dyn ResolvesClientCert>,
    Arc<Mutex<ClientAuthState>>,
    String,
);

impl ClientArgs {
    /// The identity to present when the server asks for a certificate, when one is named: a
    /// credential of the --crypto implementation, from a key file or one it holds, as `cms sign`
    /// chooses its signer.
    fn identity(&self) -> Result<Option<Identity>> {
        if self.cert.is_none() && self.email.is_none() && self.skid.is_none() {
            if !self.ca_cert.is_empty() {
                return Err(
                    "--ca-cert goes with a client certificate, named with --cert, --email or --skid"
                        .into(),
                );
            }
            return Ok(None);
        }
        let crypto = &self.common.crypto;
        let mut env = crypto.cms_environment(crypto.pki_environment()?);
        let credential = signer_credential(
            &SignerChoice {
                cert: self.cert.as_deref(),
                key: self.key.as_deref(),
                email: self.email.as_deref(),
                skid: self.skid.as_deref(),
                crypto,
            },
            &mut env,
        )?;
        let subject = display::name(credential.certificate().tbs_certificate().subject());
        let mut ca_certificates = vec![];
        for file in &self.ca_cert {
            ca_certificates.extend(read_certs(file)?);
        }
        let client_auth: Arc<Mutex<ClientAuthState>> = Arc::default();
        let resolver = client_identity(
            credential,
            Arc::new(env),
            ca_certificates,
            client_auth.clone(),
        )?;
        Ok(Some((resolver, client_auth, subject)))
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

/// Prints each certificate the peer, a `server` or a `client`, sent, its own first.
fn print_peer_certificates(peer: &str, peer_certificates: &PeerCertificates) {
    // Only a server's stapled response reaches a verifier.
    let stapled = match (peer, peer_certificates.ocsp_response.len()) {
        ("server", 0) => " and no stapled OCSP response".to_string(),
        ("server", len) => format!(" and a stapled OCSP response of {len} bytes"),
        _ => String::new(),
    };
    println!(
        "{peer} sent {} certificate(s){stapled}",
        1 + peer_certificates.intermediates.len()
    );
    let certificates =
        std::iter::once(&peer_certificates.end_entity).chain(&peer_certificates.intermediates);
    for (i, der) in certificates.enumerate() {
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

/// Prints the protocol version, cipher suite and key exchange group a handshake settled on.
fn print_connection(connection: &CommonState) {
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

/// rustls's error inside a failed handshake's I/O error, if it holds one.
fn rustls_error(e: &io::Error) -> Option<&rustls::Error> {
    e.get_ref()?.downcast_ref::<rustls::Error>()
}

/// Prints which certificate of the peer's, a `server` or a `client`, was accepted: the one it sent,
/// or an alternate embedded in that one.
fn print_accepted(
    peer: &str,
    peer_certificates: Option<&PeerCertificates>,
    path: &CertificationPath,
) {
    let accepted = path.target.as_bytes();
    match peer_certificates.is_some_and(|certificates| certificates.end_entity == accepted) {
        true => println!("accepted: the certificate the {peer} sent"),
        false => {
            let tbs = path.target.decoded().tbs_certificate();
            println!(
                "accepted: an alternate certificate, serial number {}",
                display::hex(tbs.serial_number().as_bytes())
            );
        }
    }
}

/// Prints how a client's handshake went: what it sent, and the verdict on its certificate, with the
/// path when it was accepted. Returns whether it was. A handshake that failed for another reason
/// is reported as an error and the client counted as not accepted, for the server to carry on.
async fn report_client(
    handshake: std::result::Result<io::Result<TlsStream<TcpStream>>, Elapsed>,
    peer_certificates: Option<PeerCertificates>,
    accepted: Option<(CertificationPath, CertificationPathResults)>,
    checks_revocation: bool,
) -> bool {
    if let Some(peer_certificates) = &peer_certificates {
        print_peer_certificates("client", peer_certificates);
    }
    let mut stream = match handshake {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            match rustls_error(&e) {
                Some(rustls::Error::InvalidCertificate(e)) => println!("rejected: {e:?}"),
                Some(rustls::Error::NoCertificatesPresented) => {
                    println!("rejected: the client sent no certificate")
                }
                _ => eprintln!("certval: the handshake failed: {e}"),
            }
            return false;
        }
        Err(_) => {
            eprintln!("certval: the handshake timed out");
            return false;
        }
    };
    let (_socket, connection) = stream.get_ref();
    print_connection(connection);
    if let Some((path, results)) = &accepted {
        print_accepted("client", peer_certificates.as_ref(), path);
        print_path(path);
        print_results(path, results, checks_revocation);
    }
    // The verdict is in; a client that has already gone away is not an error.
    let _ = stream.shutdown().await;
    true
}

async fn client(args: &ClientArgs) -> Result<bool> {
    let (pe, settings) = args.common.environment()?;
    let (host, port) = host_and_port(&args.server)?;
    let name = args.servername.as_deref().unwrap_or(&host);
    let server_name = ServerName::try_from(name.to_string())
        .map_err(|_| format!("{name}: not a DNS name or an IP address"))?;

    let checks_revocation = settings.get_check_revocation_status();
    let accepted = Accepted::default();
    let observed = accepted.clone();
    let mut verifier = CertvalServerVerifier::new(Arc::new(pe), settings)
        .map_err(setup_error)?
        .with_observer(move |path, results| {
            if let Ok(mut accepted) = observed.lock() {
                *accepted = Some((path.clone(), results.clone()));
            }
        });
    if let Some(alternates) = args.alternates {
        verifier = verifier.with_alternates(alternates.into());
    }
    let peer_certificates: Arc<Mutex<Option<PeerCertificates>>> = Arc::default();
    let server_verifier_plus = CertvalServerVerifierPlus {
        verifier,
        peer_certificates: peer_certificates.clone(),
    };

    // AWS-LC performs the handshake's key exchange and record protection. The server's
    // certificates and its handshake signature are verified by the --crypto implementation.
    let builder = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(args.common.versions())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(server_verifier_plus));
    let identity = args.identity()?;
    let config = match &identity {
        Some((resolver, _, _)) => builder.with_client_cert_resolver(resolver.clone()),
        None => builder.with_no_client_auth(),
    };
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

    if let Ok(Some(peer_certificates)) = peer_certificates.lock().as_deref() {
        print_peer_certificates("server", peer_certificates);
    }
    let mut stream = match handshake {
        Ok(stream) => stream,
        Err(e) => {
            return match rustls_error(&e) {
                Some(rustls::Error::InvalidCertificate(e)) => {
                    println!("rejected: {e:?}");
                    Ok(false)
                }
                _ => Err(format!("the handshake failed: {e}").into()),
            }
        }
    };
    let (_socket, connection) = stream.get_ref();
    print_connection(connection);

    if let Ok(Some((path, results))) = accepted.lock().as_deref() {
        let peer_certificates = peer_certificates.lock();
        let peer_certificates = peer_certificates.as_deref().ok().and_then(Option::as_ref);
        print_accepted("server", peer_certificates, path);
        print_path(path);
        print_names(path);
        print_results(path, results, checks_revocation);
    }

    if let Some((_, client_auth, subject)) = &identity {
        // Copied out, so that the lock is not held while the server's reaction is awaited.
        let (cert_requested, signed_with) = client_auth
            .lock()
            .map(|state| (state.cert_requested, state.signed_with))
            .unwrap_or_default();
        match (cert_requested, signed_with) {
            (false, _) => println!("client certificate: the server did not ask for one"),
            (true, Some(scheme)) => {
                println!(
                    "client certificate: sent {subject}, the handshake signed with {scheme:?}"
                );
                // Under TLS 1.3 the server judges the client's certificate after the client's
                // handshake is complete, and a refusal arrives as an alert. A server that says
                // nothing in this time has not refused it.
                let mut octet = [0u8; 1];
                if let Ok(Err(e)) = timeout(SERVER_REACTION, stream.read(&mut octet)).await {
                    println!("client certificate: refused by the server: {e}");
                    return Ok(false);
                }
            }
            (true, None) => println!(
                "client certificate: not sent, the server offering no signature scheme the key \
                 for {subject} signs with"
            ),
        }
    }

    // The verdict is in; a server that has already gone away is not an error.
    let _ = stream.shutdown().await;
    Ok(true)
}

async fn server(args: &ServerArgs) -> Result<bool> {
    let (pe, settings) = args.common.environment()?;
    let mut certificates: Vec<CertificateDer<'static>> = vec![];
    for file in &args.cert {
        certificates.extend(read_certs(file)?.into_iter().map(CertificateDer::from));
    }
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(read_der(&args.key)?));

    let checks_revocation = settings.get_check_revocation_status();
    let accepted = Accepted::default();
    let observed = accepted.clone();
    // A client certificate is required, and the names of the environment's CAs that issue
    // clients' certificates are sent as hints: the verifier's defaults.
    let mut verifier = CertvalClientVerifier::new(Arc::new(pe), settings)
        .map_err(setup_error)?
        .with_observer(move |path, results| {
            if let Ok(mut accepted) = observed.lock() {
                *accepted = Some((path.clone(), results.clone()));
            }
        });
    if let Some(alternates) = args.alternates {
        // Without hints: those from the environment could name an alternate's issuer only, and a
        // client that chooses by them would not offer the certificate that carries it.
        verifier = verifier
            .with_alternates(alternates.into())
            .with_root_hint_subjects(vec![])
            .map_err(setup_error)?;
    }
    let peer_certificates: Arc<Mutex<Option<PeerCertificates>>> = Arc::default();
    let client_verifier_plus = CertvalClientVerifierPlus {
        verifier,
        peer_certificates: peer_certificates.clone(),
    };

    // AWS-LC performs the handshake's key exchange and record protection, and signs the handshake
    // with the server's key. The client's certificates and its handshake signature are verified
    // by the --crypto implementation.
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(args.common.versions())?
        .with_client_cert_verifier(Arc::new(client_verifier_plus))
        .with_single_cert(certificates, key)
        .map_err(|e| format!("the server's certificate and key: {e}"))?;
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind(&args.listen)
        .await
        .map_err(|e| format!("{}: {e}", args.listen))?;
    println!("listening on {}", listener.local_addr()?);
    // One connection at a time: rustls tells a verifier nothing of the connection it is verifying
    // for, so what was kept is the current connection's only while there is just the one.
    let mut all_accepted = true;
    let mut connections = 0;
    while args.connections.is_none_or(|limit| connections < limit) {
        let (socket, peer) = listener.accept().await?;
        connections += 1;
        println!("connection from {peer}");
        // The handshake, in which the verifier is called. A certificate it rejects fails the
        // handshake with the verifier's error.
        let handshake = timeout(TIMEOUT, acceptor.accept(socket)).await;
        let peer_certificates = peer_certificates
            .lock()
            .ok()
            .and_then(|mut peer_certificates| peer_certificates.take());
        let accepted = accepted
            .lock()
            .ok()
            .and_then(|mut accepted| accepted.take());
        all_accepted &=
            report_client(handshake, peer_certificates, accepted, checks_revocation).await;
    }
    Ok(all_accepted)
}

pub async fn run(command: &Command) -> Result<bool> {
    match command {
        Command::Client(args) => client(args).await,
        Command::Server(args) => server(args).await,
    }
}
