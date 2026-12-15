use super::*;
use quinn::{ClientConfig, ConnectionError, Endpoint, ReadError, ServerConfig, WriteError};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
};
use tokio_rustls::rustls;

#[test]
fn quinn_errors_and_generic_resets_are_distinct() {
    let err = Err(io::ErrorKind::ConnectionReset.into());
    assert_eq!(quic_stream_reason(Stage::Relay, &err), Reason::Reset);
    let err = Err(io::Error::other("connection reset by peer"));
    assert_eq!(quic_stream_reason(Stage::Relay, &err), Reason::Other);
    let err = Err(ReadError::Reset(7u32.into()).into());
    assert_eq!(
        quic_stream_reason(Stage::Command, &err),
        Reason::ClientReset
    );
    assert_eq!(reason(Stage::Relay, &err), Reason::Reset);
    let err = Err(WriteError::Stopped(4u32.into()).into());
    assert_eq!(
        quic_stream_reason(Stage::Reply, &err),
        Reason::ClientStopped
    );
    for e in [
        io::Error::from(WriteError::ZeroRttRejected),
        ReadError::ZeroRttRejected.into(),
    ] {
        assert_eq!(
            quic_stream_reason(Stage::Relay, &Err(e)),
            Reason::ZeroRttRejected
        );
    }
    for e in [
        io::Error::from(WriteError::ConnectionLost(ConnectionError::Reset)),
        ReadError::ConnectionLost(ConnectionError::TimedOut).into(),
    ] {
        assert_eq!(
            quic_stream_reason(Stage::Relay, &Err(e)),
            Reason::QuicConnectionLost
        );
    }
    assert_eq!(
        quic_stream_reason(Stage::Relay, &Err(crate::stats::idle_expiry())),
        Reason::Idle
    );
    assert_eq!(quic_stream_reason(Stage::Relay, &Ok(())), Reason::Complete);
}

#[tokio::test]
async fn loopback_reset_sources_are_counted_once() {
    tokio::time::timeout(Duration::from_secs(10), run_loopback())
        .await
        .unwrap();
}
async fn run_loopback() {
    static COUNTS: Endings = Endings::new();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let server = ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let listener = Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint
        .set_default_client_config(ClientConfig::with_root_certificates(Arc::new(roots)).unwrap());
    let connecting = endpoint
        .connect(listener.local_addr().unwrap(), "localhost")
        .unwrap();
    let incoming = listener.accept().await.unwrap();
    let (client, server) = tokio::join!(connecting, incoming);
    let (client, server) = (client.unwrap(), server.unwrap());

    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for expected in [
        Reason::ClientReset,
        Reason::ClientStopped,
        Reason::UpstreamReset,
        Reason::QuicConnectionLost,
    ] {
        let (mut tx, mut rx) = client.open_bi().await.unwrap();
        tx.write_all(b"start").await.unwrap();
        let (send, mut recv) = server.accept_bi().await.unwrap();
        recv.read_exact(&mut [0; 5]).await.unwrap();
        let upstream = TcpStream::connect(tcp.local_addr().unwrap()).await.unwrap();
        let (mut target, _) = tcp.accept().await.unwrap();
        match expected {
            Reason::ClientReset => tx.reset(11u32.into()).unwrap(),
            Reason::ClientStopped => {
                rx.stop(12u32.into()).unwrap();
                assert_eq!(send.stopped().await.unwrap(), Some(12u32.into()));
                target.write_all(b"reply").await.unwrap();
            }
            Reason::UpstreamReset => {
                socket2::SockRef::from(&target)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                drop(target);
            }
            Reason::QuicConnectionLost => {
                client.close(1u32.into(), b"fixture");
                server.closed().await;
            }
            _ => unreachable!(),
        }
        let result = COUNTS
            .observe_quic_stream(async {
                mark(Stage::Relay);
                crate::transfer_sized(
                    tokio::io::join(recv, send),
                    crate::users::Account::test().meter(Box::new(upstream)),
                    Duration::from_secs(2),
                    4096,
                )
                .await
            })
            .await;
        assert_eq!(
            quic_stream_reason(Stage::Relay, &result),
            expected,
            "{result:?}"
        );
    }
    let fields = log_fields(&COUNTS);
    for key in [
        "client_reset",
        "client_stopped",
        "upstream_reset",
        "quic_connection_lost",
    ] {
        assert!(fields.contains(&format!(" relay_{key}=1")), "{fields}");
    }
    assert!(
        fields.ends_with("normal=0 idle=0 interrupted=4 denied=0 failed=0"),
        "{fields}"
    );
}
