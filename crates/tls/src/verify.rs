//! Certificate checks by key pin, for both ends of a connection

use std::collections::HashSet;
use std::sync::{Arc, PoisonError, RwLock};

use aws_lc_rs::digest;
use oversight_core::key::{KeyAlgorithm, KeyPin, PIN_DIGEST_LEN};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, PeerMisbehaved, SignatureScheme};

/// The keys a connection's peer may use. Shared, so the allowlist can change while connections
/// are being accepted.
#[derive(Debug, Clone, Default)]
pub struct AllowedKeys(Arc<RwLock<HashSet<KeyPin>>>);

impl AllowedKeys {
    pub fn new(pins: impl IntoIterator<Item = KeyPin>) -> Self {
        Self(Arc::new(RwLock::new(pins.into_iter().collect())))
    }

    /// Replace the allowlist; connections already open aren't affected
    pub fn replace(&self, pins: impl IntoIterator<Item = KeyPin>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = pins.into_iter().collect();
    }

    pub fn contains(&self, pin: &KeyPin) -> bool {
        self.0.read().unwrap_or_else(PoisonError::into_inner).contains(pin)
    }
}

/// The pin of a certificate's key
pub fn pin_of_certificate(cert: &CertificateDer<'_>) -> Result<KeyPin, Error> {
    let parsed = ParsedCertificate::try_from(cert)?;
    let spki = parsed.subject_public_key_info();
    let algorithm = crate::der::spki_algorithm(spki.as_ref())
        .ok_or(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure))?;
    let mut pin = KeyPin { algorithm, digest: [0; PIN_DIGEST_LEN] };
    pin.digest.copy_from_slice(digest::digest(&digest::SHA384, spki.as_ref()).as_ref());
    Ok(pin)
}

/// The one TLS 1.3 signature scheme each key algorithm signs with
fn scheme(algorithm: KeyAlgorithm) -> SignatureScheme {
    match algorithm {
        KeyAlgorithm::Mldsa87 => SignatureScheme::ML_DSA_87,
        KeyAlgorithm::P384 => SignatureScheme::ECDSA_NISTP384_SHA384,
    }
}

/// Accepts a peer whose single certificate holds an allowed key of an accepted algorithm, and
/// handshake signatures only by that algorithm's scheme
#[derive(Debug)]
pub(crate) struct PinVerifier {
    algorithms: Vec<KeyAlgorithm>,
    allowed: AllowedKeys,
    signatures: WebPkiSupportedAlgorithms,
}

impl PinVerifier {
    pub(crate) fn new(algorithms: &[KeyAlgorithm], allowed: AllowedKeys, provider: &CryptoProvider) -> Self {
        Self { algorithms: algorithms.to_vec(), allowed, signatures: provider.signature_verification_algorithms }
    }

    fn check_certificate(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), Error> {
        if !intermediates.is_empty() {
            return Err(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
        }
        let pin = pin_of_certificate(end_entity)?;
        if !self.algorithms.contains(&pin.algorithm) {
            return Err(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
        }
        if !self.allowed.contains(&pin) {
            return Err(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
        }
        Ok(())
    }

    fn check_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let pin = pin_of_certificate(cert)?;
        if !self.algorithms.contains(&pin.algorithm) || dss.scheme != scheme(pin.algorithm) {
            return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        }
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.signatures)
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.iter().copied().map(scheme).collect()
    }
}

/// TLS 1.2 isn't compiled in, so this is never reached
fn no_tls12() -> Result<HandshakeSignatureValid, Error> {
    Err(Error::General("TLS 1.2 is not allowed".into()))
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check_certificate(end_entity, intermediates)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

impl ClientCertVerifier for PinVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check_certificate(end_entity, intermediates)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}
