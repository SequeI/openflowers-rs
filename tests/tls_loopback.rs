#[path = "support/tls.rs"]
mod tls;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use rustls::client::{KeyShareSelection, KeyShareSelector};
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::cipher_suite::{TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, CommonState, HandshakeKind, NamedGroup,
    ProtocolVersion, RootCertStore, ServerConfig, ServerConnection, StreamOwned, version,
};
use tls::Capture;

#[test]
fn binds_a_hybrid_tls13_handshake_over_tcp() {
    static CLIENT: LazyLock<Capture> = LazyLock::new(|| Capture::new(TLS13_AES_128_GCM_SHA256));
    static SERVER: LazyLock<Capture> = LazyLock::new(|| Capture::new(TLS13_AES_128_GCM_SHA256));

    run_handshake(&CLIENT, &SERVER, HandshakeKind::Full);
}

#[test]
fn binds_a_hybrid_tls13_handshake_after_retry() {
    static CLIENT: LazyLock<Capture> = LazyLock::new(|| Capture::new(TLS13_AES_128_GCM_SHA256));
    static SERVER: LazyLock<Capture> = LazyLock::new(|| Capture::new(TLS13_AES_128_GCM_SHA256));

    run_handshake(&CLIENT, &SERVER, HandshakeKind::FullWithHelloRetryRequest);
}

#[test]
fn binds_a_hybrid_tls13_handshake_after_sha384_retry() {
    static CLIENT: LazyLock<Capture> = LazyLock::new(|| Capture::new(TLS13_AES_256_GCM_SHA384));
    static SERVER: LazyLock<Capture> = LazyLock::new(|| Capture::new(TLS13_AES_256_GCM_SHA384));

    run_handshake(&CLIENT, &SERVER, HandshakeKind::FullWithHelloRetryRequest);
}

fn run_handshake(
    client_capture: &'static Capture,
    server_capture: &'static Capture,
    kind: HandshakeKind,
) {
    let certified_key =
        rcgen::generate_simple_self_signed(vec![String::from("localhost")]).unwrap();
    let certificate = certified_key.cert.der().clone();
    let private_key = PrivatePkcs8KeyDer::from(certified_key.signing_key.serialize_der());

    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let retried = kind == HandshakeKind::FullWithHelloRetryRequest;
    let mut client_config =
        ClientConfig::builder_with_provider(Arc::new(client_capture.provider()))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    if retried {
        client_config.kx_selector = &DeferKeyShare;
    }
    let mut server_config =
        ServerConfig::builder_with_provider(Arc::new(server_capture.provider()))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key.into())
            .unwrap();
    server_config.send_tls13_tickets = 0;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client_socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server_socket, _) = listener.accept().unwrap();
    let mut client = StreamOwned::new(
        ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap(),
        with_timeouts(client_socket),
    );
    let mut server = StreamOwned::new(
        ServerConnection::new(Arc::new(server_config)).unwrap(),
        with_timeouts(server_socket),
    );

    let peer = std::thread::spawn(move || {
        while server.conn.is_handshaking() {
            server.conn.complete_io(&mut server.sock).unwrap();
        }
        assert_hybrid_tls13(&server.conn, kind, server_capture.suite());
        let binding = server_capture.bind(retried);

        let mut request = [0; 4];
        server.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");
        server.write_all(b"pong").unwrap();
        server.flush().unwrap();
        binding
    });

    while client.conn.is_handshaking() {
        client.conn.complete_io(&mut client.sock).unwrap();
    }
    assert_hybrid_tls13(&client.conn, kind, client_capture.suite());
    let binding = client_capture.bind(retried);

    client.write_all(b"ping").unwrap();
    client.flush().unwrap();
    let mut response = [0; 4];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    assert!(
        binding.as_bytes() == peer.join().unwrap().as_bytes(),
        "bindings differ"
    );
}

#[derive(Debug)]
struct DeferKeyShare;

impl KeyShareSelector for DeferKeyShare {
    fn select_key_shares(
        &self,
        _: Option<usize>,
        _: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        KeyShareSelection::new()
    }
}

fn with_timeouts(socket: TcpStream) -> TcpStream {
    let timeout = Some(Duration::from_secs(5));
    socket.set_read_timeout(timeout).unwrap();
    socket.set_write_timeout(timeout).unwrap();
    socket
}

fn assert_hybrid_tls13(connection: &CommonState, kind: HandshakeKind, suite: CipherSuite) {
    assert_eq!(connection.handshake_kind(), Some(kind));
    assert_eq!(
        connection.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        connection
            .negotiated_cipher_suite()
            .map(|suite| suite.suite()),
        Some(suite),
    );
    assert_eq!(
        connection
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        Some(NamedGroup::X25519MLKEM768),
    );
}
