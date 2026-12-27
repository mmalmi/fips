//! Backport coverage for upstream FIPS #176: replies must never dial.
use super::*;
use crate::node::wire::build_msg1;
use crate::transport::{PacketBuffer, ReceivedPacket};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::net::TcpListener;

#[derive(Debug)]
struct CountingResolver(AtomicUsize);

impl crate::host_network::HostNetwork for CountingResolver {
    fn protect_socket(&self, _: &socket2::SockRef<'_>) -> std::io::Result<()> {
        Ok(())
    }

    fn resolve<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::io::Result<Vec<std::net::SocketAddr>>>
                + Send
                + Sync
                + 'a,
        >,
    > {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(std::io::ErrorKind::NotFound.into()) })
    }
}

#[tokio::test]
async fn failed_background_dns_releases_tcp_preparation_for_retry() {
    let mut client = make_test_node_tcp().await;
    let id = client.transport_id;
    let node = &mut client.node;
    let resolver = Arc::new(CountingResolver(AtomicUsize::new(0)));
    let Some(TransportHandle::Tcp(tcp)) = node.transports.remove(&id) else {
        panic!("expected a TCP fixture");
    };
    node.transports.insert(
        id,
        TransportHandle::Tcp(tcp.with_host_network(Some(resolver.clone()))),
    );
    let peer = PeerIdentity::from_pubkey_full(make_node().identity.pubkey_full());
    let remote = TransportAddr::from_string("peer.example:443");
    for attempt in 1..=2 {
        node.initiate_connection(id, remote.clone(), peer)
            .await
            .unwrap();
        assert_eq!(node.pending_connects.len(), 1);
        tokio::time::timeout(Duration::from_secs(1), async {
            while !node.pending_connects.is_empty() {
                tokio::task::yield_now().await;
                node.poll_pending_connects().await;
            }
        })
        .await
        .expect("failed DNS must retire the pending connection");
        assert_eq!(resolver.0.load(Ordering::SeqCst), attempt);
        assert_eq!(node.links.len(), 0);
        assert!(node.links.lookup_addr(id, &remote).is_none());
        assert_eq!(
            node.transports.get(&id).unwrap().connection_state(&remote),
            crate::transport::ConnectionState::None
        );
    }
    cleanup_nodes(&mut [client]).await;
}

fn incoming_msg1(receiver: &TestNode, remote: TransportAddr) -> ReceivedPacket {
    let sender = make_node();
    let identity = PeerIdentity::from_pubkey_full(receiver.node.identity.pubkey_full());
    let mut connection = PeerConnection::outbound(LinkId::new(1), identity, 0);
    let noise = connection
        .start_handshake(sender.identity.keypair(), sender.startup_epoch, 0)
        .unwrap();
    ReceivedPacket::with_timestamp(
        receiver.transport_id,
        remote,
        PacketBuffer::new(build_msg1(SessionIndex::new(77), &noise)),
        Node::now_ms(),
    )
}

#[tokio::test]
async fn missing_tcp_handshake_carrier_never_dials_the_sender() {
    let mut receiver = make_test_node_tcp().await;
    // A live listener makes an accidental dial observable without relying on
    // packet loss, kernel connect timeouts, or an unused-port race.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());
    let packet = incoming_msg1(&receiver, remote);

    // The packet was queued by a TCP connection that has since disappeared.
    tokio::time::timeout(
        Duration::from_millis(250),
        receiver.node.handle_msg1(packet),
    )
    .await
    .expect("a missing reply carrier must not stall the node");
    assert_eq!(
        receiver.node.peer_count(),
        1,
        "the valid Msg1 must be processed"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "a handshake reply must not reconnect to the sender's source port"
    );
    cleanup_nodes(&mut [receiver]).await;
}

#[tokio::test]
async fn udp_handshake_reply_never_resolves_an_uncached_hostname() {
    let mut receiver = spanning_tree::make_test_node().await;
    let resolver = Arc::new(CountingResolver(AtomicUsize::new(0)));
    let Some(TransportHandle::Udp(udp)) = receiver.node.transports.remove(&receiver.transport_id)
    else {
        panic!("expected a UDP fixture");
    };
    receiver.node.transports.insert(
        receiver.transport_id,
        TransportHandle::Udp(udp.with_host_network(Some(resolver.clone()))),
    );
    let packet = incoming_msg1(&receiver, TransportAddr::from_string("peer.example:2121"));
    receiver.node.handle_msg1(packet).await;
    assert_eq!(
        receiver.node.peer_count(),
        1,
        "the valid Msg1 must be processed"
    );
    assert_eq!(
        resolver.0.load(Ordering::SeqCst),
        0,
        "reply sends must not invoke DNS"
    );
    cleanup_nodes(&mut [receiver]).await;
}
