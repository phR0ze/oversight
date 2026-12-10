//! mTLS for agents and clients: identity keys, key pins and rustls configs that allow only the
//! algorithms in [`TlsConfig`]. See "Transport" and "Identity and trust" in `docs/design.md`.
//!
//! Both sides present a self-signed certificate and check only that its key is pinned: nothing
//! expires and there is no CA. Everything else follows from the config:
//! - TLS 1.3 only. TLS 1.2 isn't compiled in.
//! - Key exchange and cipher suites from the config, which can only name post-quantum groups and
//!   256-bit ciphers.
//! - Handshake signatures only by the pinned key's algorithm, from the accepted ones.
//! - No session resumption or early data, so every connection checks its peer's key afresh and
//!   removing a key from the allowlist takes effect for the next connection.

use std::sync::Arc;

use oversight_core::config::{CipherSuite, KeyExchange, TlsConfig};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ServerConfig};

mod der;
mod identity;
mod verify;

#[cfg(test)]
mod tests;

pub use identity::Identity;
pub use verify::{AllowedKeys, pin_of_certificate};

/// Name every certificate is issued for and every client asks for. Peers are told apart by their
/// key pins, not by names.
pub const SERVER_NAME: &str = "oversight";

/// The name clients connect to, see [`SERVER_NAME`]
pub fn server_name() -> ServerName<'static> {
    ServerName::try_from(SERVER_NAME).expect("SERVER_NAME is a valid DNS name")
}

/// aws-lc-rs with only the configured key exchange groups and cipher suites
pub fn crypto_provider(tls: &TlsConfig) -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = tls
        .key_exchange
        .iter()
        .map(|k| match k {
            KeyExchange::Mlkem1024 => kx_group::MLKEM1024,
            KeyExchange::X25519Mlkem768 => kx_group::X25519MLKEM768,
        })
        .collect();
    provider.cipher_suites = tls
        .cipher_suites
        .iter()
        .map(|c| match c {
            CipherSuite::Aes256GcmSha384 => cipher_suite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::Chacha20Poly1305Sha256 => cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        })
        .collect();
    provider
}

/// Config for accepting connections: clients must present a key in `allowed`
pub fn server_config(
    tls: &TlsConfig,
    identity: &Identity,
    allowed: AllowedKeys,
) -> Result<ServerConfig, rustls::Error> {
    server_config_with(Arc::new(crypto_provider(tls)), tls, identity, allowed)
}

/// Config for connecting: the server must present a key in `allowed`
pub fn client_config(
    tls: &TlsConfig,
    identity: &Identity,
    allowed: AllowedKeys,
) -> Result<ClientConfig, rustls::Error> {
    client_config_with(Arc::new(crypto_provider(tls)), tls, identity, allowed)
}

fn server_config_with(
    provider: Arc<CryptoProvider>,
    tls: &TlsConfig,
    identity: &Identity,
    allowed: AllowedKeys,
) -> Result<ServerConfig, rustls::Error> {
    let verifier = Arc::new(verify::PinVerifier::new(&tls.key_algorithms, allowed, &provider));
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.certificate()], identity.private_key())?;
    config.ignore_client_order = true;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.max_early_data_size = 0;
    Ok(config)
}

fn client_config_with(
    provider: Arc<CryptoProvider>,
    tls: &TlsConfig,
    identity: &Identity,
    allowed: AllowedKeys,
) -> Result<ClientConfig, rustls::Error> {
    let verifier = Arc::new(verify::PinVerifier::new(&tls.key_algorithms, allowed, &provider));
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![identity.certificate()], identity.private_key())?;
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_sni = false;
    config.enable_early_data = false;
    Ok(config)
}

/// Pin of the key the peer authenticated with, once the handshake is done
pub fn peer_pin(conn: &rustls::CommonState) -> Option<oversight_core::KeyPin> {
    conn.peer_certificates()?.first().and_then(|cert| pin_of_certificate(cert).ok())
}
