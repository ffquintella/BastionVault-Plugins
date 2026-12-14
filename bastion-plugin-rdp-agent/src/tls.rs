//! TLS to the target, on the `ring` provider with the worker's own verifier.
//! An RDP host's certificate is usually self-signed, so the profile's pin
//! (SHA-256 of the DER leaf) is the only authentication of its TLS identity;
//! it is checked inside the handshake, so a mismatch ends the connection
//! before CredSSP and before the password is even released.

// Without a pin the leaf is accepted unauthenticated, as the vault documents
// (§7.5 "What Is Not Yet Implemented"); NLA then keeps the password itself
// from an impostor. Either way the handshake signature is verified, so the
// peer holds the key of the certificate it presented, which CredSSP binds to.

use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::error::{Code, WorkerError};

/// SHA-256 of `der`.
pub fn sha256(der: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, der);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Accepts the leaf only when it matches the pin (any leaf without one), and
/// always verifies the handshake signature with the provider's algorithms.
#[derive(Debug)]
struct PinVerifier {
    pin: Option<[u8; 32]>,
    provider: Arc<CryptoProvider>,
    /// The thumbprint of a leaf that did not match: the caller turns the
    /// handshake error into `tls_pin_mismatch`.
    mismatch: Arc<Mutex<Option<[u8; 32]>>>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let observed = sha256(end_entity.as_ref());
        match self.pin {
            Some(pin) if observed != pin => {
                *self.mismatch.lock().unwrap_or_else(|p| p.into_inner()) = Some(observed);
                Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure))
            }
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// rustls' `ring` provider, the one this workspace's plugins use (as the
/// host's `bv-dynamic`). rustls 0.23.48 (the minimum sspi accepts)
/// deprecates it for lacking post-quantum key exchange, which RDP hosts'
/// TLS stacks do not negotiate today; revisit with the workspace provider.
#[allow(deprecated)]
fn ring_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// The client config: ring, TLS 1.2 and 1.3, no resumption, no key log, no
/// client certificate, the pin verifier.
fn client_config(
    pin: Option<[u8; 32]>,
    mismatch: Arc<Mutex<Option<[u8; 32]>>>,
) -> Result<rustls::ClientConfig, WorkerError> {
    let provider = Arc::new(ring_provider());
    let verifier = Arc::new(PinVerifier { pin, provider: provider.clone(), mismatch });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| WorkerError::new(Code::Internal, format!("TLS configuration: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// The TLS handshake over `stream`, with `server_name` as SNI (none for an
/// address). Returns the stream and the DER leaf the target presented.
pub async fn upgrade<S>(
    stream: S,
    server_name: &str,
    pin: Option<[u8; 32]>,
) -> Result<(TlsStream<S>, Vec<u8>), WorkerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mismatch = Arc::new(Mutex::new(None));
    let config = client_config(pin, mismatch.clone())?;
    let name = ServerName::try_from(server_name.to_string())
        .map_err(|_| WorkerError::bad_request("`target.server_name` is not a TLS server name"))?;
    let tls = match TlsConnector::from(Arc::new(config)).connect(name, stream).await {
        Ok(tls) => tls,
        Err(e) => {
            return Err(match *mismatch.lock().unwrap_or_else(|p| p.into_inner()) {
                Some(observed) => pin_mismatch(observed),
                None => WorkerError::new(Code::TlsFailed, format!("TLS handshake with the target failed: {e}")),
            })
        }
    };
    let leaf = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| WorkerError::new(Code::TlsFailed, "the target presented no certificate"))?;
    // The verifier already decided; this is the same rule on the bytes the
    // connection actually holds.
    if let Some(expected) = pin {
        let observed = sha256(&leaf);
        if observed != expected {
            return Err(pin_mismatch(observed));
        }
    }
    Ok((tls, leaf))
}

/// The observed thumbprint is public and tells an operator what to re-pin
/// after a legitimate certificate rotation.
fn pin_mismatch(observed: [u8; 32]) -> WorkerError {
    WorkerError::new(
        Code::TlsPinMismatch,
        format!(
            "the target's TLS certificate (sha256:{}) is not the one the profile pins; no login was released or sent",
            hex(&observed)
        ),
    )
}

/// The leaf's subjectPublicKey (the BIT STRING contents), which CredSSP's
/// public-key binding is computed over.
pub fn server_public_key(leaf_der: &[u8]) -> Result<Vec<u8>, WorkerError> {
    use x509_cert::der::Decode as _;
    let cert = x509_cert::Certificate::from_der(leaf_der)
        .map_err(|_| WorkerError::new(Code::TlsFailed, "the target's TLS certificate does not parse"))?;
    cert.tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .map(<[u8]>::to_vec)
        .ok_or_else(|| WorkerError::new(Code::TlsFailed, "the target's TLS certificate has no usable public key"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_a_known_vector() {
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    /// The verifier refuses a leaf that is not the pinned one and records
    /// why; any leaf passes without a pin.
    #[test]
    fn the_verifier_enforces_the_pin() {
        let leaf = CertificateDer::from(b"not really a certificate".to_vec());
        let name = ServerName::try_from("win-01").unwrap();
        let provider = Arc::new(ring_provider());
        let verify = |pin| {
            let mismatch = Arc::new(Mutex::new(None));
            let v = PinVerifier { pin, provider: provider.clone(), mismatch: mismatch.clone() };
            let ok = v.verify_server_cert(&leaf, &[], &name, &[], UnixTime::now()).is_ok();
            let seen = *mismatch.lock().unwrap();
            (ok, seen)
        };
        assert_eq!(verify(Some(sha256(leaf.as_ref()))), (true, None));
        assert_eq!(verify(Some([0u8; 32])), (false, Some(sha256(leaf.as_ref()))));
        assert_eq!(verify(None), (true, None));
    }

    #[test]
    fn a_config_builds_without_a_process_default_provider() {
        assert!(client_config(None, Arc::default()).is_ok());
    }

    #[test]
    fn a_leaf_that_does_not_parse_has_no_public_key() {
        assert_eq!(server_public_key(b"junk").unwrap_err().code, Code::TlsFailed);
    }
}
