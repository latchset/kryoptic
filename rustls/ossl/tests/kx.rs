use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, ServerConfig, ServerConnection,
};
use std::process::Command;
use std::sync::{Arc, OnceLock};

mod common;

/// Self-signed P-256 certificate and its key, in PEM format
fn cert_and_key() -> &'static [u8] {
    static PEM: OnceLock<Vec<u8>> = OnceLock::new();
    PEM.get_or_init(|| {
        let output = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                "-",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
            ])
            .output()
            .expect("failed to run openssl req");
        assert!(output.status.success());
        output.stdout
    })
}

/// Runs a TLS 1.3 handshake in memory, with this provider on both sides, and
/// returns the negotiated group.
fn handshake(provider: CryptoProvider) -> NamedGroup {
    let provider = Arc::new(provider);
    let mut pem = cert_and_key();
    let cert = rustls_pemfile::certs(&mut pem).next().unwrap().unwrap();
    let mut pem = cert_and_key();
    let key = rustls_pemfile::private_key(&mut pem).unwrap().unwrap();

    let server_config = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let client_config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(
            common::PinnedSelfSignedVerifier::new(cert),
        ))
        .with_no_client_auth();

    let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
    let mut client = ClientConnection::new(
        Arc::new(client_config),
        "localhost".try_into().unwrap(),
    )
    .unwrap();

    while client.is_handshaking() || server.is_handshaking() {
        let mut to_server = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut to_server).unwrap();
        }
        let mut to_server = to_server.as_slice();
        while !to_server.is_empty() {
            server.read_tls(&mut to_server).unwrap();
            server.process_new_packets().expect("server");
        }

        let mut to_client = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut to_client).unwrap();
        }
        let mut to_client = to_client.as_slice();
        while !to_client.is_empty() {
            client.read_tls(&mut to_client).unwrap();
            client.process_new_packets().expect("client");
        }
    }

    let group = client.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(
        group,
        server.negotiated_key_exchange_group().unwrap().name()
    );
    group
}

#[test]
fn handshake_with_default_groups() {
    let provider = rustls_ossl::default_provider();
    let preferred = provider.kx_groups[0].name();
    assert_eq!(handshake(provider), preferred);
}

#[test]
fn handshake_with_each_group() {
    for group in rustls_ossl::default_provider().kx_groups {
        let mut provider = rustls_ossl::default_provider();
        provider.kx_groups = vec![group];
        assert_eq!(handshake(provider), group.name());
    }
}

#[test]
fn kem_rejects_invalid_client_share() {
    let kems: Vec<&dyn SupportedKxGroup> = rustls_ossl::default_provider()
        .kx_groups
        .into_iter()
        .filter(|g| {
            matches!(g.name(), NamedGroup::MLKEM768 | NamedGroup::MLKEM1024)
        })
        .collect();
    for kem in kems {
        let share = kem.start().unwrap().pub_key().to_vec();
        assert!(kem.start_and_complete(&share).is_ok());
        assert!(kem.start_and_complete(&share[1..]).is_err());
        assert!(kem.start_and_complete(&[]).is_err());
        // coefficients that are not reduced modulo q
        assert!(kem.start_and_complete(&vec![0xff; share.len()]).is_err());
    }
}
