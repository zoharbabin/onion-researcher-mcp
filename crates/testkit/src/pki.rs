#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Throwaway certificates for TLS tests. Built in memory, never written to disk.

use std::sync::Arc;

use std::sync::atomic::{AtomicU32, Ordering};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A name no other test certificate has, so two CAs never share an issuer name.
fn unique_name(kind: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        format!("{kind} {}", NEXT.fetch_add(1, Ordering::Relaxed)),
    );
    dn
}

pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivatePkcs8KeyDer<'static>,
}

pub struct Pki {
    params: CertificateParams,
    key: KeyPair,
    pub ca_der: CertificateDer<'static>,
}

impl Pki {
    pub fn new() -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name = unique_name("test ca");
        let key = KeyPair::generate().unwrap();
        let ca_der = params.self_signed(&key).unwrap().der().clone();
        Self {
            params,
            key,
            ca_der,
        }
    }

    /// A leaf for `name`, signed by this CA.
    pub fn leaf(&self, name: &str) -> Identity {
        let leaf_key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&leaf_key, &issuer).unwrap();
        Identity {
            chain: vec![cert.der().clone(), self.ca_der.clone()],
            key: PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
        }
    }

    /// A leaf with these parameters (validity, names, subject), signed by this CA.
    pub fn leaf_with(&self, params: CertificateParams) -> Identity {
        let leaf_key = KeyPair::generate().unwrap();
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&leaf_key, &issuer).unwrap();
        Identity {
            chain: vec![cert.der().clone(), self.ca_der.clone()],
            key: PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
        }
    }

    /// A leaf for `name` whose subject has this organization text, signed by this CA.
    pub fn leaf_with_org(&self, name: &str, org: &str) -> Identity {
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params
            .distinguished_name
            .push(DnType::OrganizationName, org);
        self.leaf_with(params)
    }

    pub fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca_der.clone()).unwrap();
        roots
    }
}

impl Default for Pki {
    fn default() -> Self {
        Self::new()
    }
}

/// A certificate signed by its own key, trusted by nobody.
pub fn self_signed(name: &str) -> Identity {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    Identity {
        chain: vec![cert.der().clone()],
        key: PrivatePkcs8KeyDer::from(key.serialize_der()),
    }
}

/// Like [`self_signed`], with these parameters.
pub fn self_signed_with(params: CertificateParams) -> Identity {
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    Identity {
        chain: vec![cert.der().clone()],
        key: PrivatePkcs8KeyDer::from(key.serialize_der()),
    }
}

pub fn server_config(id: Identity) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(id.chain, id.key.into())
        .unwrap();
    Arc::new(cfg)
}

/// Serves the chain of `shown` with the key of `key_from`: a server that replays a certificate
/// it holds no key for. The chain is fine and the handshake cannot finish.
pub fn server_config_with_foreign_key(
    shown: Identity,
    key_from: &Identity,
) -> Arc<rustls::ServerConfig> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let key = provider
        .key_provider
        .load_private_key(key_from.key.clone_key().into())
        .unwrap();
    let certified = Arc::new(rustls::sign::CertifiedKey::new(shown.chain, key));
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Fixed(certified))),
    )
}

/// Gives one certified key to every client, with no check that the key fits the chain.
#[derive(Debug)]
struct Fixed(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for Fixed {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}
