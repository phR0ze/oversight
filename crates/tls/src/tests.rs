use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use oversight_core::config::{CipherSuite, KeyExchange, TlsConfig};
use oversight_core::key::KeyAlgorithm;
use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
use rustls::{ClientConfig, ClientConnection, NamedGroup, ServerConfig, ServerConnection};

use super::*;

/// Run a handshake in memory, returning the first error either side raises
fn handshake(
    client: ClientConfig,
    server: ServerConfig,
) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
    let mut c = ClientConnection::new(Arc::new(client), server_name())?;
    let mut s = ServerConnection::new(Arc::new(server))?;
    for _ in 0..20 {
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            s.read_tls(&mut rd).unwrap();
            s.process_new_packets()?;
        }
        buf.clear();
        while s.wants_write() {
            s.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            c.read_tls(&mut rd).unwrap();
            c.process_new_packets()?;
        }
        if !c.is_handshaking() && !s.is_handshaking() && !c.wants_write() && !s.wants_write() {
            return Ok((c, s));
        }
    }
    panic!("handshake didn't finish");
}

struct Pair {
    client: Identity,
    server: Identity,
}

impl Pair {
    fn new(algorithm: KeyAlgorithm) -> Self {
        Self { client: Identity::generate(algorithm).unwrap(), server: Identity::generate(algorithm).unwrap() }
    }

    fn client_config(&self, tls: &TlsConfig) -> ClientConfig {
        client_config(tls, &self.client, AllowedKeys::new([self.server.pin()])).unwrap()
    }

    fn server_config(&self, tls: &TlsConfig) -> ServerConfig {
        server_config(tls, &self.server, AllowedKeys::new([self.client.pin()])).unwrap()
    }
}

#[test]
fn defaults_negotiate_cnsa_2() {
    let tls = TlsConfig::default();
    let pair = Pair::new(KeyAlgorithm::Mldsa87);
    let (c, s) = handshake(pair.client_config(&tls), pair.server_config(&tls)).unwrap();

    assert_eq!(c.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(c.negotiated_key_exchange_group().map(|g| g.name()), Some(NamedGroup::MLKEM1024));
    assert_eq!(c.negotiated_cipher_suite().map(|cs| cs.suite()), Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384));
    assert_eq!(peer_pin(&c), Some(pair.server.pin()));
    assert_eq!(peer_pin(&s), Some(pair.client.pin()));
    assert_eq!(pair.client.pin().algorithm, KeyAlgorithm::Mldsa87);
}

#[test]
fn configured_alternatives_work() {
    let tls = TlsConfig {
        key_exchange: vec![KeyExchange::X25519Mlkem768],
        cipher_suites: vec![CipherSuite::Chacha20Poly1305Sha256],
        key_algorithms: vec![KeyAlgorithm::P384],
    };
    let pair = Pair::new(KeyAlgorithm::P384);
    let (c, _) = handshake(pair.client_config(&tls), pair.server_config(&tls)).unwrap();
    assert_eq!(c.negotiated_key_exchange_group().map(|g| g.name()), Some(NamedGroup::X25519MLKEM768));
    assert_eq!(peer_pin(&c).unwrap().algorithm, KeyAlgorithm::P384);
}

#[test]
fn unknown_keys_are_rejected_both_ways() {
    let tls = TlsConfig::default();
    let pair = Pair::new(KeyAlgorithm::Mldsa87);
    let stranger = Identity::generate(KeyAlgorithm::Mldsa87).unwrap();

    // The server doesn't know the client
    let client = client_config(&tls, &stranger, AllowedKeys::new([pair.server.pin()])).unwrap();
    let err = handshake(client, pair.server_config(&tls)).unwrap_err();
    assert!(matches!(err, rustls::Error::InvalidCertificate(_)), "{err:?}");

    // The client doesn't know the server
    let server = server_config(&tls, &stranger, AllowedKeys::new([pair.client.pin()])).unwrap();
    let err = handshake(pair.client_config(&tls), server).unwrap_err();
    assert!(matches!(err, rustls::Error::InvalidCertificate(_)), "{err:?}");
}

#[test]
fn removed_keys_are_rejected_on_the_next_connection() {
    let tls = TlsConfig::default();
    let pair = Pair::new(KeyAlgorithm::Mldsa87);
    let allowed = AllowedKeys::new([pair.client.pin()]);
    let server = server_config(&tls, &pair.server, allowed.clone()).unwrap();
    handshake(pair.client_config(&tls), server.clone()).unwrap();

    allowed.replace([]);
    assert!(handshake(pair.client_config(&tls), server).is_err());
}

#[test]
fn keys_of_other_algorithms_are_rejected() {
    // Pinned, but the server accepts only ML-DSA-87
    let tls = TlsConfig::default();
    let p384 = Identity::generate(KeyAlgorithm::P384).unwrap();
    let server_id = Identity::generate(KeyAlgorithm::Mldsa87).unwrap();
    let client_tls = TlsConfig { key_algorithms: vec![KeyAlgorithm::Mldsa87, KeyAlgorithm::P384], ..tls.clone() };
    let client = client_config(&client_tls, &p384, AllowedKeys::new([server_id.pin()])).unwrap();
    let server = server_config(&tls, &server_id, AllowedKeys::new([p384.pin()])).unwrap();
    assert!(handshake(client, server).is_err());
}

/// A client built outside our config, offering only what the server mustn't accept
fn weak_client(pair: &Pair, tls: &TlsConfig, change: impl FnOnce(&mut rustls::crypto::CryptoProvider)) -> ClientConfig {
    let mut provider = crypto_provider(tls);
    change(&mut provider);
    client_config_with(Arc::new(provider), tls, &pair.client, AllowedKeys::new([pair.server.pin()])).unwrap()
}

#[test]
fn classical_key_exchange_is_refused() {
    let tls = TlsConfig::default();
    let pair = Pair::new(KeyAlgorithm::Mldsa87);
    for group in [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1] {
        let client = weak_client(&pair, &tls, |p| p.kx_groups = vec![group]);
        let err = handshake(client, pair.server_config(&tls)).unwrap_err();
        assert!(matches!(err, rustls::Error::PeerIncompatible(_)), "{:?}: {err:?}", group.name());
    }
}

#[test]
fn hybrid_is_refused_when_only_mlkem1024_is_configured() {
    let tls = TlsConfig::default();
    let pair = Pair::new(KeyAlgorithm::Mldsa87);
    let client = weak_client(&pair, &tls, |p| p.kx_groups = vec![kx_group::X25519MLKEM768]);
    assert!(handshake(client, pair.server_config(&tls)).is_err());
}

#[test]
fn aes_128_is_refused() {
    let tls = TlsConfig::default();
    let pair = Pair::new(KeyAlgorithm::Mldsa87);
    let client = weak_client(&pair, &tls, |p| p.cipher_suites = vec![cipher_suite::TLS13_AES_128_GCM_SHA256]);
    assert!(handshake(client, pair.server_config(&tls)).is_err());
}

#[test]
fn identity_is_created_once_and_kept_private() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let tls = TlsConfig::default();

    let (first, created) = Identity::load_or_create(&path, &tls).unwrap();
    assert!(created);
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(std::fs::read_to_string(&path).unwrap().starts_with("-----BEGIN PRIVATE KEY-----"));
    assert!(!dir.path().join("identity.key.tmp").exists());

    let (again, created) = Identity::load_or_create(&path, &tls).unwrap();
    assert!(!created);
    assert_eq!(again.pin(), first.pin());
    assert!(first.save_new(&path).is_err(), "an existing key must not be replaced");

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let err = Identity::load(&path).unwrap_err().to_string();
    assert!(err.contains("may be read by other users"), "{err}");
}

#[test]
fn identity_of_an_unaccepted_algorithm_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    Identity::generate(KeyAlgorithm::P384).unwrap().save_new(&path).unwrap();
    let err = Identity::load_or_create(&path, &TlsConfig::default()).unwrap_err().to_string();
    assert!(err.contains("doesn't accept"), "{err}");
}

#[test]
fn other_key_types_are_not_identities() {
    let ed25519 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap().serialize_pem();
    let p256 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap().serialize_pem();
    for pem in [ed25519, p256, "not a key".to_owned()] {
        assert!(Identity::from_pem(pem.as_bytes()).is_err());
    }
}

#[test]
fn ed25519_and_p256_peers_are_refused() {
    let tls = TlsConfig::default();
    let pair = Pair::new(KeyAlgorithm::Mldsa87);
    for alg in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ECDSA_P256_SHA256] {
        let key = rcgen::KeyPair::generate_for(alg).unwrap();
        let cert = rcgen::CertificateParams::new(vec![SERVER_NAME.to_owned()]).unwrap().self_signed(&key).unwrap();
        let provider = Arc::new(crypto_provider(&tls));
        let verifier = Arc::new(verify::PinVerifier::new(
            &[KeyAlgorithm::Mldsa87],
            AllowedKeys::new([pair.server.pin()]),
            &provider,
        ));
        let client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![cert.der().clone()], key.serialize_der().try_into().unwrap())
            .unwrap();
        assert!(pin_of_certificate(cert.der()).is_err(), "{alg:?} has no pin");
        assert!(handshake(client, pair.server_config(&tls)).is_err(), "{alg:?} was accepted");
    }
}
