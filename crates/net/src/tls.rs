//! TLS for `https://` onion services (plan §7.1).
//!
//! `rustls` with the `aws-lc-rs` provider and the Mozilla root set from
//! `webpki-roots`. Certificate checks are always on: there is no switch to
//! turn them off. Session resumption is off, so one response cannot be linked
//! to the next by a ticket.
//!
//! One exception, for the certificate report only: [`probe`] reads the chain of a server whose
//! certificate may fail the checks, and sends nothing after the handshake.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use onion_researcher_core::cert::{MAX_CHAIN, Trust};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
pub use tokio_rustls::client::TlsStream;

/// Why a TLS connection failed. The text is fixed and never holds peer data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsError {
    Config,
    BadName,
    CertificateUntrusted,
    CertificateNameMismatch,
    CertificateExpired,
    CertificateInvalid,
    Handshake,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Config => "tls configuration failed",
            Self::BadName => "host is not a valid TLS server name",
            Self::CertificateUntrusted => "certificate is not trusted",
            Self::CertificateNameMismatch => "certificate does not match the host",
            Self::CertificateExpired => "certificate is expired or not yet valid",
            Self::CertificateInvalid => "certificate is invalid",
            Self::Handshake => "tls handshake failed",
        })
    }
}

impl std::error::Error for TlsError {}

/// A connector that trusts the Mozilla root set.
pub fn connector() -> Result<TlsConnector, TlsError> {
    connector_with_roots(mozilla_roots())
}

/// The Mozilla root set.
pub fn mozilla_roots() -> RootCertStore {
    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

/// A connector with a caller-supplied trust set. Tests use this with a
/// throwaway CA. Verification is still on.
pub fn connector_with_roots(roots: RootCertStore) -> Result<TlsConnector, TlsError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| TlsError::Config)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Runs the handshake with `host` as the server name.
pub async fn connect<S>(
    connector: &TlsConnector,
    host: &str,
    stream: S,
) -> Result<TlsStream<S>, TlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let name = ServerName::try_from(host.to_owned()).map_err(|_| TlsError::BadName)?;
    connector
        .connect(name, stream)
        .await
        .map_err(|e| classify(&e))
}

fn classify(e: &std::io::Error) -> TlsError {
    let Some(inner @ rustls::Error::InvalidCertificate(_)) =
        e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>())
    else {
        return TlsError::Handshake;
    };
    match trust_of(inner) {
        Trust::UntrustedIssuer => TlsError::CertificateUntrusted,
        Trust::NameMismatch => TlsError::CertificateNameMismatch,
        Trust::Expired | Trust::NotYetValid => TlsError::CertificateExpired,
        Trust::Trusted | Trust::Invalid | Trust::ChainOnly => TlsError::CertificateInvalid,
    }
}

/// The verdict a verification error stands for.
fn trust_of(e: &rustls::Error) -> Trust {
    let rustls::Error::InvalidCertificate(c) = e else {
        return Trust::Invalid;
    };
    match c {
        CertificateError::UnknownIssuer | CertificateError::UnhandledCriticalExtension => {
            Trust::UntrustedIssuer
        }
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
            Trust::NameMismatch
        }
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => Trust::Expired,
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
            Trust::NotYetValid
        }
        _ => Trust::Invalid,
    }
}

/// What a certificate probe saw.
#[derive(Debug)]
pub struct Probe {
    /// DER of the first [`MAX_CHAIN`] certificates the server sent, in order.
    pub chain: Vec<Vec<u8>>,
    /// How many it sent.
    pub chain_len: usize,
    /// The verdict of the root set on the chain, with the host as the name.
    pub trust: Trust,
    /// The handshake ended well, so the server proved that it holds the key of the first
    /// certificate. When false the server sent these certificates and nothing more is known.
    pub complete: bool,
}

#[derive(Debug, Default)]
struct Seen {
    chain: Vec<Vec<u8>>,
    len: usize,
    trust: Option<Trust>,
}

/// Judges a chain like the normal verifier and keeps what it was shown. It then lets the
/// handshake go on whatever the verdict, so a certificate that is not trusted can still be
/// read. The handshake signature is always checked by the normal verifier, so a server cannot
/// show a certificate whose key it does not hold. Only [`probe`] builds it.
#[derive(Debug)]
struct Recorder {
    inner: Arc<WebPkiServerVerifier>,
    seen: Mutex<Seen>,
}

impl Recorder {
    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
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
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verdict = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        let mut seen = self.seen();
        seen.len = intermediates.len().saturating_add(1);
        seen.chain = std::iter::once(end_entity)
            .chain(intermediates)
            .take(MAX_CHAIN)
            .map(|c| c.as_ref().to_vec())
            .collect();
        seen.trust = Some(match &verdict {
            Ok(_) => Trust::Trusted,
            Err(e) => trust_of(e),
        });
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Runs a handshake with `host` as the server name to read the certificates, and sends nothing
/// after it: no request, no byte of application data. The caller drops the stream at once.
/// This is the one place where a certificate that fails the checks does not end the
/// connection, and it is only for the certificate report. [`connect`] and [`connector`] keep
/// the checks on and have no switch. A server that shows no certificate is a handshake failure.
pub async fn probe<S>(roots: RootCertStore, host: &str, stream: S) -> Result<Probe, TlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|_| TlsError::Config)?;
    let recorder = Arc::new(Recorder {
        inner,
        seen: Mutex::new(Seen::default()),
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| TlsError::Config)?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    let name = ServerName::try_from(host.to_owned()).map_err(|_| TlsError::BadName)?;
    let connected = TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await;
    let complete = connected.is_ok();
    drop(connected);
    let mut seen = recorder.seen();
    match seen.trust {
        Some(trust) if !seen.chain.is_empty() => Ok(Probe {
            chain: std::mem::take(&mut seen.chain),
            chain_len: seen.len,
            trust,
            complete,
        }),
        _ => Err(TlsError::Handshake),
    }
}
