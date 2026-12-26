use super::*;

#[derive(Debug)]
struct TestPayloadBatch {
    payloads: Vec<Vec<Vec<u8>>>,
}

impl TestPayloadBatch {
    fn new(payloads: Vec<Vec<&[u8]>>) -> Self {
        Self {
            payloads: payloads
                .into_iter()
                .map(|payload| payload.into_iter().map(Vec::from).collect())
                .collect(),
        }
    }
}

impl crate::transport::udp::UdpPayloadBatch for TestPayloadBatch {
    fn len(&self) -> usize {
        self.payloads.len()
    }

    fn payload_len(&self, index: usize) -> usize {
        self.payloads[index].iter().map(Vec::len).sum()
    }

    fn contiguous_payload(&self, index: usize) -> Option<&[u8]> {
        (self.payloads[index].len() == 1).then(|| self.payloads[index][0].as_slice())
    }

    fn payload_slices<'a>(
        &'a self,
        index: usize,
        out: &mut [Option<&'a [u8]>; crate::transport::udp::UDP_PAYLOAD_MAX_SLICES],
    ) -> usize {
        out.fill(None);
        for (slot, slice) in self.payloads[index].iter().enumerate() {
            out[slot] = Some(slice.as_slice());
        }
        self.payloads[index].len()
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "openbsd"
))]
#[tokio::test]
async fn scalar_batch_send_preserves_successful_prefix() {
    assert_batch_preserves_successful_prefix(false).await;
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "openbsd",
    windows
))]
#[tokio::test]
async fn native_batch_send_preserves_successful_prefix() {
    assert_batch_preserves_successful_prefix(true).await;
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "openbsd",
    windows
))]
async fn assert_batch_preserves_successful_prefix(native: bool) {
    use crate::transport::udp::{UdpSendSnapshot, UdpStats};
    use tokio::time::{Duration, timeout};

    for failure_at in [Some(0), Some(1), Some(2), None] {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65_536, 65_536).unwrap();
        let stats = Arc::new(UdpStats::new());
        let sender = UdpSendSnapshot {
            local_addr: socket.local_addr(),
            socket: socket.into_async().unwrap(),
            mtu: u16::MAX,
            stats: stats.clone(),
        };
        // The third failure follows a segmentable pair and precedes a valid suffix.
        let expected = [b"aa", b"bb", b"cc", b"dd"];
        let mut payloads = TestPayloadBatch::new(vec![
            vec![b"aa"], vec![b"b", b"b"], vec![b"cc"], vec![b"dd"],
        ]);
        if let Some(index) = failure_at {
            // Force a kernel send failure inside the production send path.
            payloads.payloads[index] = vec![vec![0; 65_536]];
        }
        let sent = failure_at.unwrap_or(expected.len());
        let failed = if native {
            sender
                .send_payload_batch_to(&payloads, receiver.local_addr().unwrap())
                .await
        } else {
            sender
                .send_payload_batch_portable_to(&payloads, receiver.local_addr().unwrap())
                .await
        };
        assert_eq!(failed, expected.len() - sent, "failure at {failure_at:?}");
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.packets_sent, sent as u64);
        assert_eq!(snapshot.bytes_sent, (sent * 2) as u64);
        assert_eq!(snapshot.send_errors, u64::from(failure_at.is_some()));
        let mut buffer = [0; 8];
        for expected in expected.iter().take(sent) {
            let length = timeout(Duration::from_secs(1), receiver.recv(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buffer[..length], *expected);
        }
        assert!(
            timeout(Duration::from_millis(30), receiver.recv(&mut buffer))
                .await
                .is_err(),
            "a datagram after the failed item was sent"
        );
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "openbsd"
))]
async fn recv_datagrams(
    socket: &AsyncUdpSocket,
    expected_count: usize,
    capacity: usize,
) -> Vec<(Vec<u8>, SocketAddr, usize)> {
    let mut received = Vec::with_capacity(expected_count);
    while received.len() < expected_count {
        let mut bufs: Vec<Vec<u8>> = (0..RECV_BATCH_SIZE)
            .map(|_| Vec::with_capacity(capacity))
            .collect();
        let mut addrs: [Option<SocketAddr>; RECV_BATCH_SIZE] = std::array::from_fn(|_| None);
        let mut gro_segment_sizes = [usize::MAX; RECV_BATCH_SIZE];

        let (count, _drops) = socket
            .recv_batch(&mut bufs, &mut addrs, &mut gro_segment_sizes)
            .await
            .expect("recv batch");
        for index in 0..count {
            received.push((
                std::mem::take(&mut bufs[index]),
                addrs[index].expect("source address"),
                gro_segment_sizes[index],
            ));
        }
    }
    received
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "openbsd"
)))]
async fn recv_datagrams(
    socket: &AsyncUdpSocket,
    expected_count: usize,
    capacity: usize,
) -> Vec<(Vec<u8>, SocketAddr, usize)> {
    let mut received = Vec::with_capacity(expected_count);
    while received.len() < expected_count {
        let mut buf = vec![0u8; capacity];
        let (len, src, _drops, gro_segment_size) = socket.recv_from(&mut buf).await.expect("recv");
        buf.truncate(len);
        received.push((buf, src, gro_segment_size));
    }
    received
}

#[test]
fn test_udp_socket_bind() {
    // Bind to an ephemeral port
    let sock = UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65536, 65536)
        .expect("failed to bind UDP socket");

    let addr = sock.local_addr();
    assert!(addr.port() > 0, "should be assigned an ephemeral port");
    assert!(addr.ip().is_loopback());
}

#[test]
fn ipv4_and_ipv6_wildcard_sockets_share_one_port() {
    let ipv6 = UdpRawSocket::open_on_interface(
        "[::]:0".parse().unwrap(),
        65_536,
        65_536,
        None,
        true,
    )
        .expect("bind IPv6 wildcard UDP socket");
    let port = ipv6.local_addr().port();
    let ipv4 = UdpRawSocket::open(
        SocketAddr::from(([0, 0, 0, 0], port)),
        65_536,
        65_536,
    )
    .expect("bind IPv4 wildcard UDP socket on the IPv6 listener port");

    assert_eq!(ipv4.local_addr().port(), port);
    assert_eq!(ipv6.local_addr().port(), port);
}

#[cfg(target_os = "macos")]
#[test]
fn raw_socket_binds_to_named_underlay_interface() {
    let sock = UdpRawSocket::open_on_interface(
        "0.0.0.0:0".parse().unwrap(),
        65_536,
        65_536,
        Some("lo0"),
        false,
    )
    .expect("bind UDP test socket to loopback underlay");

    let expected = std::num::NonZeroU32::new(unsafe {
        libc::if_nametoindex(c"lo0".as_ptr())
    })
    .expect("lo0 interface index");
    assert_eq!(
        sock.bound_device_index_v4().unwrap(),
        Some(expected),
        "the kernel socket, not only config state, must own the underlay binding"
    );
}

#[test]
fn udp_gso_prefix_accepts_vectored_equal_len_payloads() {
    let payloads = TestPayloadBatch::new(vec![
        vec![b"DFP1".as_slice(), b"aaaaaaaa".as_slice()],
        vec![b"DFP1".as_slice(), b"bbbbbbbb".as_slice()],
        vec![b"DFP1".as_slice(), b"cccccccc".as_slice()],
    ]);

    assert_eq!(super::udp_gso_prefix_len(&payloads, 0, 64), 3);
}

#[test]
fn udp_gso_prefix_stops_before_longer_vectored_payload() {
    let payloads = TestPayloadBatch::new(vec![
        vec![b"DFP1".as_slice(), b"aaaa".as_slice()],
        vec![b"DFP1".as_slice(), b"bbbbbbbb".as_slice()],
    ]);

    assert_eq!(super::udp_gso_prefix_len(&payloads, 0, 64), 0);
}

#[test]
fn udp_gso_prefix_preserves_short_tail_segment() {
    let payloads = TestPayloadBatch::new(vec![
        vec![b"DFP1".as_slice(), b"aaaaaaaa".as_slice()],
        vec![b"DFP1".as_slice(), b"bbbbbbbb".as_slice()],
        vec![b"DFP1".as_slice(), b"cc".as_slice()],
        vec![b"DFP1".as_slice(), b"dddddddd".as_slice()],
    ]);

    assert_eq!(super::udp_gso_prefix_len(&payloads, 0, 64), 3);
}

#[test]
fn udp_gso_prefix_respects_group_and_payload_limits() {
    let batch = TestPayloadBatch {
        payloads: vec![vec![vec![0; 1400]]; 80],
    };
    assert_eq!(
        udp_gso_prefix_len(&batch, 0, 128),
        UDP_GSO_MAX_PAYLOAD / 1400
    );
    assert_eq!(udp_gso_prefix_len(&batch, 78, 64), 2);
    assert_eq!(udp_gso_prefix_len(&batch, 79, 64), 0);
    assert_eq!(udp_gso_prefix_len(&batch, 80, 64), 0);
    let small = TestPayloadBatch {
        payloads: vec![vec![vec![0; 4]]; 80],
    };
    assert_eq!(udp_gso_prefix_len(&small, 0, 128), UDP_GSO_MAX_SEGMENTS);
    let empty = TestPayloadBatch::new(vec![vec![b"a"], vec![b""], vec![b"b"]]);
    assert_eq!(udp_gso_prefix_len(&empty, 0, 64), 0);
    assert_eq!(udp_gso_prefix_len(&empty, 1, 64), 0);
}

#[cfg(windows)]
#[tokio::test]
async fn windows_segmented_send_preserves_each_datagram_and_destination() {
    use crate::transport::udp::{UdpSendSnapshot, UdpStats};
    use tokio::time::{Duration, timeout};
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let socket = UdpRawSocket::open(bind.parse().unwrap(), 65536, 65536).unwrap();
        let src = socket.local_addr();
        let sender = UdpSendSnapshot {
            local_addr: src,
            socket: socket.into_async().unwrap(),
            mtu: 1280,
            stats: Arc::new(UdpStats::new()),
        };
        let peers = [
            tokio::net::UdpSocket::bind(bind).await.unwrap(),
            tokio::net::UdpSocket::bind(bind).await.unwrap(),
        ];
        let payloads = TestPayloadBatch {
            payloads: vec![
                vec![vec![1; 20], vec![2; 1130]],
                vec![vec![3; 1150]],
                vec![vec![4; 17]],
            ],
        };
        for peer in &peers {
            let dst = peer.local_addr().unwrap();
            assert_eq!(sender.send_payload_batch_to(&payloads, dst).await, 0);
            let mut buf = [0; 4096];
            for parts in &payloads.payloads {
                let (len, addr) = timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(addr, src);
                assert_eq!(&buf[..len], parts.concat());
            }
            assert!(
                timeout(Duration::from_millis(30), peer.recv_from(&mut buf))
                    .await
                    .is_err()
            );
        }
        assert_eq!(sender.stats.snapshot().packets_sent, 6);
        assert_eq!(sender.stats.snapshot().bytes_sent, 2 * 2317);

        // Ordinary control sends share this socket and may exceed the last stride.
        let control = [5u8; 1200];
        let dst = peers[0].local_addr().unwrap();
        sender.socket.send_to(&control, &dst).await.unwrap();
        let mut buf = [0u8; 1280];
        let (len, addr) = timeout(Duration::from_secs(2), peers[0].recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(addr, src);
        assert_eq!(&buf[..len], &control);
    }
}

#[test]
fn test_udp_socket_buffer_sizes() {
    let sock = UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65536, 65536)
        .expect("failed to bind UDP socket");

    let recv_buf = sock.recv_buffer_size().expect("get recv buffer");
    let send_buf = sock.send_buffer_size().expect("get send buffer");
    assert!(recv_buf > 0, "recv buffer should be non-zero");
    assert!(send_buf > 0, "send buffer should be non-zero");
}

#[test]
fn exclusive_udp_socket_rejects_a_reusable_second_bind() {
    let owner = UdpRawSocket::open_exclusive("127.0.0.1:0".parse().unwrap(), 65_536, 65_536)
        .expect("bind exclusive UDP owner");
    let addr = owner.local_addr();

    assert!(
        UdpRawSocket::open(addr, 65_536, 65_536).is_err(),
        "ordinary reusable UDP sockets must not share the rendezvous owner port"
    );
}

#[test]
fn ordinary_ephemeral_udp_socket_owns_its_assigned_address_while_live() {
    let owner = UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65_536, 65_536)
        .expect("bind ordinary ephemeral UDP owner");
    let assigned = owner.local_addr();

    assert!(
        UdpRawSocket::open(assigned, 65_536, 65_536).is_err(),
        "a live ordinary ephemeral socket must own its assigned address"
    );
}

#[test]
fn live_ordinary_ephemeral_udp_sockets_receive_unique_addresses() {
    let sockets = (0..64)
        .map(|_| {
            UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65_536, 65_536)
                .expect("bind ordinary ephemeral UDP socket")
        })
        .collect::<Vec<_>>();
    let addresses = sockets
        .iter()
        .map(UdpRawSocket::local_addr)
        .collect::<std::collections::HashSet<_>>();

    assert_eq!(addresses.len(), sockets.len());
}

#[test]
fn explicit_nonzero_udp_port_rejects_a_second_process() {
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("probe exclusive UDP port");
    let addr = probe.local_addr().expect("probe local address");
    drop(probe);

    let first = UdpRawSocket::open(addr, 65_536, 65_536).expect("first ordinary bind");
    assert_eq!(first.local_addr(), addr);
    assert!(
        UdpRawSocket::open(addr, 65_536, 65_536).is_err(),
        "a second FIPS identity must not share a live UDP listen port"
    );
}

#[tokio::test]
async fn test_async_udp_socket_send_recv() {
    let sock1 = UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65536, 65536)
        .expect("failed to bind socket 1");
    let addr1 = sock1.local_addr();
    let async1 = sock1.into_async().expect("into_async 1");

    let sock2 = UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65536, 65536)
        .expect("failed to bind socket 2");
    let addr2 = sock2.local_addr();
    let async2 = sock2.into_async().expect("into_async 2");

    // Send from socket 1 to socket 2
    let payload = b"hello fips";
    let sent = async1.send_to(payload, &addr2).await.expect("send_to");
    assert_eq!(sent, payload.len());

    let received = recv_datagrams(&async2, 1, 1024).await;
    let (data, src, gro_segment_size) = &received[0];
    assert_eq!(data.as_slice(), payload);
    assert_eq!(*src, addr1);
    assert_eq!(*gro_segment_size, 0);
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn stalled_control_send_hits_total_deadline() {
    let result = super::platform::bounded_control_send(std::future::pending()).await;

    assert!(matches!(result, Err(TransportError::Timeout)));
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "openbsd"
))]
#[tokio::test]
async fn send_batch_to_sends_vectored_payloads() {
    use crate::transport::udp::UdpPayloadBatch;

    let sock1 = UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65536, 65536)
        .expect("failed to bind socket 1");
    let addr1 = sock1.local_addr();
    let async1 = sock1.into_async().expect("into_async 1");

    let sock2 = UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65536, 65536)
        .expect("failed to bind socket 2");
    let addr2 = sock2.local_addr();
    let async2 = sock2.into_async().expect("into_async 2");

    let payloads = TestPayloadBatch::new(vec![
        vec![b"DFP1".as_slice(), b"first".as_slice()],
        vec![b"secondxxxx".as_slice()],
        vec![b"DFP1".as_slice(), b"third".as_slice()],
    ]);

    let mut sent = 0usize;
    while sent < payloads.len() {
        let batch_sent = async1
            .send_batch_to(&payloads, sent, addr2)
            .await
            .expect("send batch");
        assert!(batch_sent > 0, "partial batch send must make progress");
        #[cfg(target_os = "android")]
        assert_eq!(
            batch_sent,
            payloads.len() - sent,
            "Android should batch the queued burst"
        );
        sent = sent.saturating_add(batch_sent);
    }

    let received = recv_datagrams(&async2, payloads.len(), 1024).await;
    for ((data, src, gro_segment_size), expected) in received.iter().zip([
        b"DFP1first".as_slice(),
        b"secondxxxx".as_slice(),
        b"DFP1third".as_slice(),
    ]) {
        assert_eq!(*src, addr1);
        assert_eq!(data.as_slice(), expected);
        assert_eq!(*gro_segment_size, 0);
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "openbsd"
))]
#[tokio::test]
async fn recv_batch_writes_into_vec_spare_capacity() {
    let sock1 = UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65536, 65536)
        .expect("failed to bind socket 1");
    let addr1 = sock1.local_addr();
    let async1 = sock1.into_async().expect("into_async 1");

    let sock2 = UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65536, 65536)
        .expect("failed to bind socket 2");
    let addr2 = sock2.local_addr();
    let async2 = sock2.into_async().expect("into_async 2");

    let mut bufs: Vec<Vec<u8>> = (0..RECV_BATCH_SIZE)
        .map(|_| Vec::with_capacity(64))
        .collect();
    let mut addrs: [Option<SocketAddr>; RECV_BATCH_SIZE] = std::array::from_fn(|_| None);
    let mut gro_segment_sizes = [usize::MAX; RECV_BATCH_SIZE];

    async1
        .send_to(b"first-packet", &addr2)
        .await
        .expect("send first");
    let (count, _drops) = async2
        .recv_batch(&mut bufs, &mut addrs, &mut gro_segment_sizes)
        .await
        .expect("recv first batch");
    assert_eq!(count, 1);
    assert_eq!(bufs[0], b"first-packet");
    assert_eq!(addrs[0], Some(addr1));
    assert_eq!(gro_segment_sizes[0], 0);
    assert_eq!(bufs[1].len(), 0);
    assert_eq!(gro_segment_sizes[1], 0);

    async1.send_to(b"2", &addr2).await.expect("send second");
    let (count, _drops) = async2
        .recv_batch(&mut bufs, &mut addrs, &mut gro_segment_sizes)
        .await
        .expect("recv second batch");
    assert_eq!(count, 1);
    assert_eq!(
        bufs[0], b"2",
        "recv_batch should clear and refill the Vec rather than append"
    );
    assert_eq!(addrs[0], Some(addr1));
    assert_eq!(gro_segment_sizes[0], 0);
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "openbsd"
))]
#[tokio::test]
async fn native_batch_send_respects_offset_and_empty_tail() {
    use crate::transport::udp::UdpPayloadBatch;
    // Cover a vectored suffix and contiguous/vectored singleton tails.
    let cases = [
        (
            TestPayloadBatch::new(vec![vec![b"skip"], vec![b"split", b"-body"], vec![b"last"]]),
            1,
            vec![b"split-body".as_slice(), b"last".as_slice()],
        ),
        (
            TestPayloadBatch::new(vec![vec![b"skip"], vec![b"last"]]),
            1,
            vec![b"last".as_slice()],
        ),
        (
            TestPayloadBatch::new(vec![vec![b"only", b"-fragment"]]),
            0,
            vec![b"only-fragment".as_slice()],
        ),
    ];
    for (payloads, first, expected) in cases {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65_536, 65_536)
            .unwrap()
            .into_async()
            .unwrap();
        let destination = receiver.local_addr().unwrap();
        assert_eq!(
            socket
                .send_batch_to(&payloads, payloads.len(), destination)
                .await
                .unwrap(),
            0
        );
        let mut offset = first;
        while offset < payloads.len() {
            let sent = socket
                .send_batch_to(&payloads, offset, destination)
                .await
                .unwrap();
            assert!(sent > 0);
            offset += sent;
        }
        let mut bytes = [0; 32];
        for expected in expected {
            let size =
                tokio::time::timeout(std::time::Duration::from_secs(1), receiver.recv(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&bytes[..size], expected);
        }
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(30),
                receiver.recv(&mut bytes)
            )
            .await
            .is_err()
        );
    }
}
