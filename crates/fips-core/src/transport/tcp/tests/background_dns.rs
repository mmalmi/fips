use super::*;
use crate::host_network::HostNetwork;
use std::future::Future;
use std::io;
use std::pin::Pin;

#[derive(Debug)]
struct HangingResolver;

impl HostNetwork for HangingResolver {
    fn protect_socket(&self, _: &socket2::SockRef<'_>) -> io::Result<()> {
        Ok(())
    }

    fn resolve<'a>(
        &'a self,
        _: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + Sync + 'a>> {
        Box::pin(std::future::pending())
    }
}

#[tokio::test(start_paused = true)]
async fn background_connect_does_not_wait_for_dns_on_the_caller() {
    let (tx, _rx) = packet_channel(16);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    transport.host_network = Some(Arc::new(HangingResolver));
    transport.start_async().await.unwrap();
    let address = TransportAddr::from_string("peer.example:443");
    timeout(Duration::from_millis(10), transport.connect_async(&address))
        .await
        .expect("background connection setup must not wait on the resolver")
        .unwrap();
    assert_eq!(
        transport.connection_state_sync(&address),
        ConnectionState::Connecting
    );
    transport.close_connection_async(&address).await;
    assert_eq!(
        transport.connection_state_sync(&address),
        ConnectionState::None
    );
    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn send_existing_promotes_completed_background_connection_without_redialing() {
    use tokio::io::AsyncReadExt;
    let (tx, _rx) = packet_channel(16);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    transport.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());
    transport.connect_async(&address).await.unwrap();
    let (mut stream, _) = timeout(Duration::from_secs(1), listener.accept())
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(1), async {
        while !lock_pool(&transport.connecting)
            .get(&address)
            .unwrap()
            .task
            .is_finished()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let wire = build_msg1_frame(0x37);
    assert_eq!(
        transport.send_existing(&address, &wire).await.unwrap(),
        wire.len()
    );
    let mut received = vec![0; wire.len()];
    timeout(Duration::from_secs(1), stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, wire);

    // An established stream can win a race with a pending outbound dial.
    let task = tokio::spawn(std::future::pending());
    let competing = task.abort_handle();
    lock_pool(&transport.connecting).insert(address.clone(), ConnectingEntry { task });
    transport.send_existing(&address, &wire).await.unwrap();
    assert!(!lock_pool(&transport.connecting).contains_key(&address));
    timeout(Duration::from_secs(1), async {
        while !competing.is_finished() {
            tokio::task::yield_now().await;
        }
        stream.read_exact(&mut received).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(received, wire);
    transport.close_connection_async(&address).await;
    assert!(transport.send_existing(&address, &wire).await.is_err());
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    transport.stop_async().await.unwrap();
}

// Linux accepts one queued connection at backlog zero. Leave it queued so
// the second candidate cannot finish before the virtual deadline.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn slow_dns_and_candidates_share_one_background_deadline() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::time::{Instant, sleep};

    #[derive(Debug)]
    struct SlowResolver(SocketAddr, AtomicUsize);
    impl HostNetwork for SlowResolver {
        fn protect_socket(&self, _: &socket2::SockRef<'_>) -> io::Result<()> {
            if self.1.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(())
        }

        fn resolve<'a>(
            &'a self,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + Sync + 'a>> {
            Box::pin(async move {
                sleep(Duration::from_millis(80)).await;
                Ok(vec!["127.0.0.1:1".parse().unwrap(), self.0])
            })
        }
    }

    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(0).unwrap();
    let target = listener.local_addr().unwrap();
    let _queued = TcpStream::connect(target).await.unwrap();
    let network = Arc::new(SlowResolver(target, AtomicUsize::new(0)));
    let (tx, _rx) = packet_channel(16);
    let mut config = make_outbound_config();
    config.connect_timeout_ms = Some(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, config, tx)
        .with_host_network(Some(network.clone()));
    transport.start_async().await.unwrap();
    let address = TransportAddr::from_string("peer.example:443");
    let start = Instant::now();
    transport.connect_async(&address).await.unwrap();
    sleep(Duration::from_millis(90)).await;
    assert_eq!(network.1.load(Ordering::SeqCst), 2);
    assert_eq!(
        transport.connection_state_sync(&address),
        ConnectionState::Connecting
    );
    // Repeated requests must not replace the task or restart its deadline.
    let pending_id = || lock_pool(&transport.connecting)[&address].task.id();
    let original = pending_id();
    transport.connect_async(&address).await.unwrap();
    assert_eq!(pending_id(), original);
    tokio::time::sleep_until(start + Duration::from_millis(101)).await;
    assert!(matches!(
        transport.connection_state_sync(&address),
        ConnectionState::Failed(_)
    ));
    assert_eq!(
        transport.connection_state_sync(&address),
        ConnectionState::None
    );
    // Retry immediately, this time letting DNS use the entire budget.
    transport.config.connect_timeout_ms = Some(80);
    transport.connect_async(&address).await.unwrap();
    assert_eq!(
        transport.connection_state_sync(&address),
        ConnectionState::Connecting
    );
    sleep(Duration::from_millis(81)).await;
    assert!(matches!(
        transport.connection_state_sync(&address),
        ConnectionState::Failed(_)
    ));
    assert_eq!(
        network.1.load(Ordering::SeqCst),
        2,
        "no late socket attempts"
    );
    transport.stop_async().await.unwrap();
}
