//! A TLS client's own certificate and key, for `tls client`: a certval-cms signing credential,
//! which any `--crypto` implementation provides from a key file, a keychain, a certificate store
//! or a token, given to rustls as the key that signs the handshake.
//!
//! rustls asks a [`SigningKey`] to choose one of the signature schemes the server offers, and then
//! asks the [`Signer`] it returns to sign the handshake transcript. A credential is not asked what
//! it can sign, so the scheme is chosen by the kind of its key alone: RSASSA-PSS ahead of PKCS #1
//! v1.5 for an RSA key, the curve's own hash for an EC key, and the key's one scheme for Ed25519
//! and ML-DSA. A credential that declines the scheme chosen, as a card without RSASSA-PSS does,
//! fails the handshake.

use std::sync::{Arc, Mutex};

use rustls::{
    client::ResolvesClientCert,
    pki_types::CertificateDer,
    sign::{CertifiedKey, Signer, SigningKey},
    SignatureAlgorithm, SignatureScheme,
};

use const_oid::{
    db::{
        fips204::{ID_ML_DSA_44, ID_ML_DSA_65, ID_ML_DSA_87},
        rfc5912::{
            ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, ECDSA_WITH_SHA_512, ID_EC_PUBLIC_KEY,
            RSA_ENCRYPTION, SECP_256_R_1, SECP_384_R_1, SECP_521_R_1, SHA_256_WITH_RSA_ENCRYPTION,
            SHA_384_WITH_RSA_ENCRYPTION, SHA_512_WITH_RSA_ENCRYPTION,
        },
        rfc8410::ID_ED_25519,
    },
    ObjectIdentifier,
};
use der::{asn1::Any, Encode};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use certval_cms::{rsa_pss, CmsEnvironment, DigestAlgorithm, SharedSigningCredential};

use crate::Result;

/// The X.509 signature algorithm a TLS signature scheme names, and the digest it signs: `None`
/// for a scheme that signs the message itself.
fn algorithm(
    scheme: SignatureScheme,
) -> Option<(AlgorithmIdentifierOwned, Option<DigestAlgorithm>)> {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    use SignatureScheme as S;
    let bare = |oid: ObjectIdentifier| AlgorithmIdentifierOwned {
        oid,
        parameters: None,
    };
    let with_null = |oid: ObjectIdentifier| AlgorithmIdentifierOwned {
        oid,
        parameters: Some(Any::null()),
    };
    Some(match scheme {
        S::RSA_PSS_SHA256 => (rsa_pss(Sha256).ok()?, Some(Sha256)),
        S::RSA_PSS_SHA384 => (rsa_pss(Sha384).ok()?, Some(Sha384)),
        S::RSA_PSS_SHA512 => (rsa_pss(Sha512).ok()?, Some(Sha512)),
        S::RSA_PKCS1_SHA256 => (with_null(SHA_256_WITH_RSA_ENCRYPTION), Some(Sha256)),
        S::RSA_PKCS1_SHA384 => (with_null(SHA_384_WITH_RSA_ENCRYPTION), Some(Sha384)),
        S::RSA_PKCS1_SHA512 => (with_null(SHA_512_WITH_RSA_ENCRYPTION), Some(Sha512)),
        S::ECDSA_NISTP256_SHA256 => (bare(ECDSA_WITH_SHA_256), Some(Sha256)),
        S::ECDSA_NISTP384_SHA384 => (bare(ECDSA_WITH_SHA_384), Some(Sha384)),
        S::ECDSA_NISTP521_SHA512 => (bare(ECDSA_WITH_SHA_512), Some(Sha512)),
        S::ED25519 => (bare(ID_ED_25519), None),
        S::ML_DSA_44 => (bare(ID_ML_DSA_44), None),
        S::ML_DSA_65 => (bare(ID_ML_DSA_65), None),
        S::ML_DSA_87 => (bare(ID_ML_DSA_87), None),
        _ => return None,
    })
}

/// The schemes a key of `public_key`'s kind signs with, the preferred first, and the TLS 1.2 name
/// for the kind. Empty for a key TLS has no scheme for.
fn schemes(public_key: &SubjectPublicKeyInfoOwned) -> (Vec<SignatureScheme>, SignatureAlgorithm) {
    use SignatureScheme as S;
    let curve = || {
        public_key
            .algorithm
            .parameters
            .as_ref()
            .and_then(|parameters| parameters.decode_as::<ObjectIdentifier>().ok())
    };
    match public_key.algorithm.oid {
        RSA_ENCRYPTION => (
            vec![
                S::RSA_PSS_SHA256,
                S::RSA_PSS_SHA384,
                S::RSA_PSS_SHA512,
                S::RSA_PKCS1_SHA256,
                S::RSA_PKCS1_SHA384,
                S::RSA_PKCS1_SHA512,
            ],
            SignatureAlgorithm::RSA,
        ),
        ID_EC_PUBLIC_KEY => (
            match curve() {
                Some(SECP_256_R_1) => vec![S::ECDSA_NISTP256_SHA256],
                Some(SECP_384_R_1) => vec![S::ECDSA_NISTP384_SHA384],
                Some(SECP_521_R_1) => vec![S::ECDSA_NISTP521_SHA512],
                _ => vec![],
            },
            SignatureAlgorithm::ECDSA,
        ),
        ID_ED_25519 => (vec![S::ED25519], SignatureAlgorithm::ED25519),
        // TLS 1.2 has no name for ML-DSA, which is signed with under TLS 1.3 only.
        ID_ML_DSA_44 => (vec![S::ML_DSA_44], SignatureAlgorithm::Unknown(0)),
        ID_ML_DSA_65 => (vec![S::ML_DSA_65], SignatureAlgorithm::Unknown(0)),
        ID_ML_DSA_87 => (vec![S::ML_DSA_87], SignatureAlgorithm::Unknown(0)),
        _ => (vec![], SignatureAlgorithm::Unknown(0)),
    }
}

/// What the handshake did with the client's certificate, for `tls client` to report.
#[derive(Debug, Default)]
pub struct ClientAuthState {
    /// Whether the server requested a certificate.
    pub cert_requested: bool,
    /// The scheme the handshake was signed with, when the certificate was sent and the key signed.
    pub signed_with: Option<SignatureScheme>,
}

/// A signing credential and the environment it signs in, as rustls's key.
struct CredentialKey {
    credential: SharedSigningCredential,
    env: Arc<CmsEnvironment>,
    schemes: Vec<SignatureScheme>,
    algorithm: SignatureAlgorithm,
    client_auth: Arc<Mutex<ClientAuthState>>,
}

impl std::fmt::Debug for CredentialKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialKey")
            .field("schemes", &self.schemes)
            .finish_non_exhaustive()
    }
}

impl SigningKey for CredentialKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = *self
            .schemes
            .iter()
            .find(|scheme| offered.contains(scheme))?;
        let (algorithm, digest) = algorithm(scheme)?;
        Some(Box::new(CredentialSigner {
            credential: self.credential.clone(),
            env: self.env.clone(),
            scheme,
            algorithm,
            digest,
            client_auth: self.client_auth.clone(),
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}

/// The credential signing with one scheme.
struct CredentialSigner {
    credential: SharedSigningCredential,
    env: Arc<CmsEnvironment>,
    scheme: SignatureScheme,
    algorithm: AlgorithmIdentifierOwned,
    digest: Option<DigestAlgorithm>,
    client_auth: Arc<Mutex<ClientAuthState>>,
}

impl std::fmt::Debug for CredentialSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialSigner")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl CredentialSigner {
    /// Signs `message` as certval-cms signs: the message itself where the credential takes one,
    /// and its digest, calculated through the environment, where the credential declines that.
    fn sign_with_credential(&self, message: &[u8]) -> certval_cms::Result<Vec<u8>> {
        match self
            .credential
            .sign_message(&self.env, &self.algorithm, message)
        {
            Err(certval_cms::Error::Unrecognized) => {}
            result => return result,
        }
        let digest = self.digest.ok_or(certval_cms::Error::Unrecognized)?;
        let pe = self
            .env
            .pki_environment()
            .ok_or(certval_cms::Error::NoPkiEnvironment)?;
        let hashed = pe
            .calculate_hash(pe, &digest.algorithm_identifier(), message)
            .map_err(certval_cms::Error::Certval)?;
        self.credential
            .sign_digest(&self.env, &self.algorithm, &hashed)
    }
}

impl Signer for CredentialSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        let signature = self.sign_with_credential(message).map_err(|e| {
            rustls::Error::General(format!(
                "the client's key did not sign with {:?}: {e}",
                self.scheme
            ))
        })?;
        if let Ok(mut state) = self.client_auth.lock() {
            state.signed_with = Some(self.scheme);
        }
        Ok(signature)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// Answers a server's request for a certificate with the one identity, when its key has a scheme
/// among those the server offers; with none, no certificate is sent.
#[derive(Debug)]
struct OneIdentity {
    certified_key: Arc<CertifiedKey>,
    client_auth: Arc<Mutex<ClientAuthState>>,
}

impl ResolvesClientCert for OneIdentity {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        if let Ok(mut state) = self.client_auth.lock() {
            state.cert_requested = true;
        }
        self.certified_key
            .key
            .choose_scheme(sigschemes)
            .map(|_| self.certified_key.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The resolver that presents `credential`'s certificate, followed by `ca_certificates`, and signs
/// the handshake with its key in `env`, recording in `client_auth` what the handshake did with it.
pub fn client_identity(
    credential: SharedSigningCredential,
    env: Arc<CmsEnvironment>,
    ca_certificates: Vec<Vec<u8>>,
    client_auth: Arc<Mutex<ClientAuthState>>,
) -> Result<Arc<dyn ResolvesClientCert>> {
    let certificate = credential.certificate();
    let (schemes, algorithm) = schemes(certificate.tbs_certificate().subject_public_key_info());
    if schemes.is_empty() {
        return Err("TLS has no signature scheme for the client certificate's key".into());
    }
    let mut chain = vec![CertificateDer::from(certificate.to_der()?)];
    chain.extend(ca_certificates.into_iter().map(CertificateDer::from));
    let key = CredentialKey {
        credential,
        env,
        schemes,
        algorithm,
        client_auth: client_auth.clone(),
    };
    let identity = OneIdentity {
        certified_key: Arc::new(CertifiedKey::new(chain, Arc::new(key))),
        client_auth,
    };
    Ok(Arc::new(identity))
}
