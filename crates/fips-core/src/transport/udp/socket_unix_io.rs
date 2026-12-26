    #[cfg(target_os = "linux")]
    fn is_udp_gso_capability_error(error: &std::io::Error) -> bool {
        error.kind() == std::io::ErrorKind::InvalidInput
            || matches!(error.raw_os_error(), Some(code)
                if code == libc::EOPNOTSUPP || code == libc::ENOPROTOOPT || code == libc::EIO)
    }

    impl AsRawFd for UdpRawSocket {
        fn as_raw_fd(&self) -> RawFd {
            self.inner.as_raw_fd()
        }
    }

    /// Async wrapper around `UdpRawSocket` using tokio's `AsyncFd`.
    ///
    /// `Arc`-shareable between send and receive tasks. `AsyncFd<T>` is
    /// `Sync` when `T: Send`, which `socket2::Socket` satisfies.
    #[derive(Clone)]
    pub struct AsyncUdpSocket {
        inner: Arc<AsyncFd<UdpRawSocket>>,
    }

    impl AsRawFd for AsyncUdpSocket {
        fn as_raw_fd(&self) -> RawFd {
            self.inner.get_ref().as_raw_fd()
        }
    }

    impl AsyncUdpSocket {
        #[cfg(all(test, target_os = "macos"))]
        pub(crate) fn bound_device_index_v4(
            &self,
        ) -> std::io::Result<Option<std::num::NonZeroU32>> {
            self.inner.get_ref().bound_device_index_v4()
        }

        /// Whether Linux UDP_GRO receive offload was accepted by the kernel.
        #[cfg(target_os = "linux")]
        pub(crate) fn udp_gro_enabled(&self) -> bool {
            self.inner.get_ref().udp_gro_enabled
        }

        /// Send a payload to a destination address.
        ///
        /// Used by `UdpTransport::send_async` for the low-rate control
        /// plane (handshakes, MMP reports, rekeys). The high-throughput
        /// dataplane data path goes through `send_batch`.
        pub async fn send_to(
            &self,
            data: &[u8],
            dest: &SocketAddr,
        ) -> Result<usize, TransportError> {
            // UDP sockets are normally writable. Try the nonblocking syscall
            // before allocating a timeout and entering reactor readiness state.
            match self.inner.get_ref().send_to(data, dest) {
                Ok(sent) => return Ok(sent),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(TransportError::SendFailed(error.to_string())),
            }
            bounded_control_send(async {
                loop {
                    let mut guard = self.inner.writable().await.map_err(|e| {
                        TransportError::SendFailed(format!("writable wait: {}", e))
                    })?;

                    match guard.try_io(|inner| inner.get_ref().send_to(data, dest)) {
                        Ok(Ok(n)) => return Ok(n),
                        Ok(Err(e)) => {
                            return Err(TransportError::SendFailed(format!("{}", e)));
                        }
                        Err(_would_block) => continue,
                    }
                }
            })
            .await
        }

        /// Receive a payload, source address, kernel drop counter, and
        /// Linux UDP_GRO segment size.
        ///
        /// Returns `(bytes_read, source_addr, kernel_drops, gro_segment_size)`.
        /// Linux/macOS/iOS/Android use `recv_batch`; this single-packet variant remains
        /// for other unix targets.
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "android"
        )))]
        pub async fn recv_from(
            &self,
            buf: &mut [u8],
        ) -> Result<(usize, SocketAddr, u32, usize), TransportError> {
            loop {
                let mut guard = self
                    .inner
                    .readable()
                    .await
                    .map_err(|e| TransportError::RecvFailed(format!("readable wait: {}", e)))?;

                match guard.try_io(|inner| inner.get_ref().recv_from(buf)) {
                    Ok(Ok(result)) => return Ok(result),
                    Ok(Err(e)) => return Err(TransportError::RecvFailed(format!("{}", e))),
                    Err(_would_block) => continue,
                }
            }
        }

        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "android",
            target_os = "openbsd"
        )))]
        pub async fn recv_buf_from(
            &self,
            buf: &mut Vec<u8>,
        ) -> Result<(usize, SocketAddr), TransportError> {
            let cap = buf.capacity();
            buf.clear();
            buf.resize(cap, 0);
            match self.recv_from(buf.as_mut_slice()).await {
                Ok((len, addr, _, _)) => {
                    buf.truncate(len);
                    Ok((len, addr))
                }
                Err(error) => {
                    buf.clear();
                    Err(error)
                }
            }
        }

        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "android",
            target_os = "openbsd"
        )))]
        pub fn try_recv_buf_from(
            &self,
            buf: &mut Vec<u8>,
        ) -> std::io::Result<(usize, SocketAddr)> {
            let cap = buf.capacity();
            buf.clear();
            buf.resize(cap, 0);
            match self.inner.get_ref().recv_from(buf.as_mut_slice()) {
                Ok((len, addr, _, _)) => {
                    buf.truncate(len);
                    Ok((len, addr))
                }
                Err(error) => {
                    buf.clear();
                    Err(error)
                }
            }
        }

        /// Drain up to `RECV_BATCH_SIZE` datagrams from the kernel via
        /// `recvmmsg` (Linux), `recvmsg_x` (macOS), or nonblocking `recvmsg`
        /// calls sharing one readiness turn (iOS/Android). Returns
        /// `(count, kernel_drops)`; same buffer / addr / GRO segment-size contract as
        /// `UdpRawSocket::recv_batch`.
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "android",
            target_os = "openbsd"
        ))]
        #[cfg_attr(all(any(target_os = "linux", target_os = "openbsd"), not(test)), allow(dead_code))]
        pub async fn recv_batch(
            &self,
            bufs: &mut [Vec<u8>],
            addrs: &mut [Option<SocketAddr>],
            gro_segment_sizes: &mut [usize],
        ) -> Result<(usize, u32), TransportError> {
            loop {
                let mut guard = self
                    .inner
                    .readable()
                    .await
                    .map_err(|e| TransportError::RecvFailed(format!("readable wait: {}", e)))?;

                match guard
                    .try_io(|inner| inner.get_ref().recv_batch(bufs, addrs, gro_segment_sizes))
                {
                    Ok(Ok((0, _))) => {
                        // Spurious wakeup or no datagrams ready — yield
                        // back to the reactor instead of busy-looping.
                        guard.clear_ready();
                        continue;
                    }
                    Ok(Ok(result)) => {
                        #[cfg(any(target_os = "ios", target_os = "android"))]
                        if result.0
                            < bufs.len()
                                .min(addrs.len())
                                .min(gro_segment_sizes.len())
                                .min(RECV_BATCH_SIZE)
                        {
                            // A short portable batch already observed WouldBlock.
                            // Do not perform another empty receive before waiting.
                            guard.clear_ready();
                        }
                        return Ok(result);
                    }
                    Ok(Err(e)) => return Err(TransportError::RecvFailed(format!("{}", e))),
                    Err(_would_block) => continue,
                }
            }
        }

        #[cfg(any(target_os = "linux", target_os = "openbsd"))]
        pub(crate) async fn recv_batch_with_scratch(
            &self,
            bufs: &mut [Vec<u8>],
            addrs: &mut [Option<SocketAddr>],
            gro_segment_sizes: &mut [usize],
            scratch: &mut LinuxRecvBatchScratch,
        ) -> Result<(usize, u32), TransportError> {
            loop {
                let mut guard = self
                    .inner
                    .readable()
                    .await
                    .map_err(|e| TransportError::RecvFailed(format!("readable wait: {}", e)))?;

                match guard.try_io(|inner| {
                    inner
                        .get_ref()
                        .recv_batch_with_scratch(bufs, addrs, gro_segment_sizes, scratch)
                }) {
                    Ok(Ok((0, _))) => {
                        guard.clear_ready();
                        continue;
                    }
                    Ok(Ok(result)) => {
                        if result.0
                            < bufs
                                .len()
                                .min(addrs.len())
                                .min(gro_segment_sizes.len())
                                .min(RECV_BATCH_SIZE)
                        {
                            // Linux nonblocking `recvmmsg(..., flags=0)` only returns
                            // fewer than `n` datagrams after observing EAGAIN, so the
                            // receive queue is already drained. OpenBSD keeps readiness
                            // so datagrams arriving during batch processing are drained
                            // without an extra kqueue wait/wakeup.
                            #[cfg(not(target_os = "openbsd"))]
                            guard.clear_ready();
                        }
                        return Ok(result);
                    }
                    Ok(Err(e)) => return Err(TransportError::RecvFailed(format!("{}", e))),
                    Err(_would_block) => continue,
                }
            }
        }

        /// Push same-destination datagrams to the kernel in batches without
        /// building a per-packet address tuple batch first.
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "android",
            target_os = "openbsd"
        ))]
        pub async fn send_batch_to<B>(
            &self,
            payloads: &B,
            offset: usize,
            dest: SocketAddr,
        ) -> Result<usize, TransportError>
        where
            B: crate::transport::udp::UdpPayloadBatch + ?Sized,
        {
            // Keep the borrowed scalar fast path for an ordinary single
            // packet; only fragmented payloads need vectors in that case.
            #[cfg(any(target_os = "ios", target_os = "android"))]
            if payloads.len().saturating_sub(offset) == 1
                && let Some(data) = payloads.contiguous_payload(offset)
            {
                return self.send_to(data, &dest).await.map(|_| 1);
            }

            match self.inner.get_ref().send_batch_to(payloads, offset, dest) {
                Ok(sent) => return Ok(sent),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(TransportError::SendFailed(error.to_string())),
            }

            let send = async {
                loop {
                    let mut guard = self
                        .inner
                        .writable()
                        .await
                        .map_err(|e| TransportError::SendFailed(format!("writable wait: {}", e)))?;

                    match guard.try_io(|inner| inner.get_ref().send_batch_to(payloads, offset, dest)) {
                        Ok(Ok(n)) => return Ok(n),
                        Ok(Err(e)) => return Err(TransportError::SendFailed(format!("{}", e))),
                        Err(_would_block) => continue,
                    }
                }
            };
            // Mobile previously used bounded scalar sends. Keep that bound
            // when sending an already-collected batch, including readiness waits.
            #[cfg(any(target_os = "ios", target_os = "android"))]
            return bounded_control_send(send).await;
            #[cfg(not(any(target_os = "ios", target_os = "android")))]
            send.await
        }
    }

    const UDP_CONTROL_SEND_TIMEOUT: std::time::Duration =
        std::time::Duration::from_millis(100);

    pub(super) async fn bounded_control_send<F>(
        send: F,
    ) -> Result<usize, TransportError>
    where
        F: std::future::Future<Output = Result<usize, TransportError>>,
    {
        match tokio::time::timeout(UDP_CONTROL_SEND_TIMEOUT, send).await {
            Ok(result) => result,
            Err(_) => Err(TransportError::Timeout),
        }
    }

    /// Convert a raw kernel-populated `sockaddr_storage` prefix of length `len`
    /// to `std::net::SocketAddr` without requiring trailing unused bytes to be
    /// initialized.
    #[cfg(any(test, target_os = "linux", target_os = "openbsd"))]
    unsafe fn sockaddr_from_raw(
        storage: *const libc::sockaddr_storage,
        len: libc::socklen_t,
    ) -> std::io::Result<SocketAddr> {
        let len = len as usize;
        let family_end = std::mem::offset_of!(libc::sockaddr_storage, ss_family)
            + std::mem::size_of::<libc::sa_family_t>();
        if len < family_end {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "truncated socket address",
            ));
        }
        let family = unsafe { std::ptr::read_unaligned(std::ptr::addr_of!((*storage).ss_family)) };
        match family as libc::c_int {
            libc::AF_INET => {
                if len < std::mem::size_of::<libc::sockaddr_in>() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "truncated IPv4 socket address",
                    ));
                }
                let addr = unsafe { std::ptr::read_unaligned(storage.cast::<libc::sockaddr_in>()) };
                let ip = std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
                let port = u16::from_be(addr.sin_port);
                Ok(SocketAddr::from((ip, port)))
            }
            libc::AF_INET6 => {
                if len < std::mem::size_of::<libc::sockaddr_in6>() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "truncated IPv6 socket address",
                    ));
                }
                let addr =
                    unsafe { std::ptr::read_unaligned(storage.cast::<libc::sockaddr_in6>()) };
                let ip = std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr);
                let port = u16::from_be(addr.sin6_port);
                Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
                    ip,
                    port,
                    0,
                    addr.sin6_scope_id,
                )))
            }
            family => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unsupported address family: {}", family),
            )),
        }
    }

    /// Convert a `libc::sockaddr_storage` to `std::net::SocketAddr`.
    #[cfg(any(test, not(any(target_os = "ios", target_os = "android"))))]
    #[cfg_attr(all(target_os = "linux", not(test)), allow(dead_code))]
    fn sockaddr_to_socket_addr(storage: &libc::sockaddr_storage) -> std::io::Result<SocketAddr> {
        match storage.ss_family as libc::c_int {
            libc::AF_INET => {
                let addr: &libc::sockaddr_in =
                    unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
                let ip = std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
                let port = u16::from_be(addr.sin_port);
                Ok(SocketAddr::from((ip, port)))
            }
            libc::AF_INET6 => {
                let addr: &libc::sockaddr_in6 =
                    unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
                let ip = std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr);
                let port = u16::from_be(addr.sin6_port);
                Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
                    ip,
                    port,
                    0,
                    addr.sin6_scope_id,
                )))
            }
            family => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unsupported address family: {}", family),
            )),
        }
    }

    #[cfg(test)]
    mod sockaddr_tests {
        use super::{sockaddr_from_raw, sockaddr_to_socket_addr};
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

        fn sockaddr_v6(ip: Ipv6Addr, port: u16, scope_id: u32) -> libc::sockaddr_storage {
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let addr = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
            addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            addr.sin6_port = port.to_be();
            addr.sin6_addr = libc::in6_addr {
                s6_addr: ip.octets(),
            };
            addr.sin6_scope_id = scope_id;
            storage
        }

        fn sockaddr_v4(ip: Ipv4Addr, port: u16) -> libc::sockaddr_storage {
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let addr = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_port = port.to_be();
            addr.sin_addr = libc::in_addr {
                s_addr: u32::from(ip).to_be(),
            };
            storage
        }

        #[test]
        fn link_local_source_keeps_scope_id() {
            let ip: Ipv6Addr = "fe80::1".parse().unwrap();
            let addr = sockaddr_to_socket_addr(&sockaddr_v6(ip, 4871, 42)).unwrap();
            assert_eq!(addr, SocketAddr::V6(std::net::SocketAddrV6::new(ip, 4871, 0, 42)));
        }

        #[test]
        fn scoped_and_unscoped_addresses_are_distinct() {
            let ip: Ipv6Addr = "fe80::1".parse().unwrap();
            let scoped = sockaddr_to_socket_addr(&sockaddr_v6(ip, 4871, 42)).unwrap();
            let unscoped = sockaddr_to_socket_addr(&sockaddr_v6(ip, 4871, 0)).unwrap();
            assert_ne!(scoped, unscoped);
        }

        #[test]
        fn global_v6_and_v4_sources_are_unchanged() {
            let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
            assert_eq!(
                sockaddr_to_socket_addr(&sockaddr_v6(v6, 4871, 0)).unwrap(),
                SocketAddr::from((v6, 4871))
            );
            let v4 = Ipv4Addr::new(192, 168, 8, 238);
            assert_eq!(
                sockaddr_to_socket_addr(&sockaddr_v4(v4, 2121)).unwrap(),
                SocketAddr::from((v4, 2121))
            );
        }

        #[test]
        fn raw_sockaddr_parser_validates_prefix_lengths() {
            let v4 = Ipv4Addr::new(192, 168, 8, 238);
            let raw_v4 = sockaddr_v4(v4, 2121);
            assert_eq!(
                unsafe {
                    sockaddr_from_raw(
                        &raw_v4,
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
                .unwrap(),
                SocketAddr::from((v4, 2121))
            );
            assert!(unsafe { sockaddr_from_raw(&raw_v4, 4) }.is_err());

            let v6: Ipv6Addr = "fe80::1".parse().unwrap();
            let raw_v6 = sockaddr_v6(v6, 4871, 42);
            assert_eq!(
                unsafe {
                    sockaddr_from_raw(
                        &raw_v6,
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
                .unwrap(),
                SocketAddr::V6(std::net::SocketAddrV6::new(v6, 4871, 0, 42))
            );
            assert!(
                unsafe {
                    sockaddr_from_raw(
                        &raw_v6,
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
                .is_err()
            );
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn linux_recv_batch_scratch_reuses_and_tracks_buffer_swaps() {
            use super::{LinuxRecvBatchScratch, UdpRawSocket};

            let rx = UdpRawSocket::open(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), 65536, 65536)
                .unwrap();
            let tx = UdpRawSocket::open(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), 65536, 65536)
                .unwrap();
            let dst = rx.local_addr();
            let src = tx.local_addr();

            let mut bufs: Vec<Vec<u8>> = (0..8).map(|_| Vec::with_capacity(64)).collect();
            let mut addrs = [None; 8];
            let mut gro = [0usize; 8];
            let mut scratch = LinuxRecvBatchScratch::new();

            // 1. Empty socket returns WouldBlock after initializing all slots.
            let err = rx
                .recv_batch_with_scratch(&mut bufs, &mut addrs, &mut gro, &mut scratch)
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

            // 2. Receive a short batch of 2 datagrams.
            tx.send_to(b"one", &dst).unwrap();
            tx.send_to(b"two", &dst).unwrap();
            let (n, _) = rx
                .recv_batch_with_scratch(&mut bufs, &mut addrs, &mut gro, &mut scratch)
                .unwrap();
            assert_eq!(n, 2);
            assert_eq!(&bufs[0], b"one");
            assert_eq!(&bufs[1], b"two");
            assert_eq!(addrs[0], Some(src));
            assert_eq!(addrs[1], Some(src));

            // 3. Replace an untouched slot's backing Vec before receiving 4 datagrams.
            bufs[3] = Vec::with_capacity(128);
            for payload in [b"a0".as_slice(), b"b1", b"c2", b"d3"] {
                tx.send_to(payload, &dst).unwrap();
            }
            let (n, _) = rx
                .recv_batch_with_scratch(&mut bufs, &mut addrs, &mut gro, &mut scratch)
                .unwrap();
            assert_eq!(n, 4);
            assert_eq!(&bufs[3], b"d3");
            assert_eq!(addrs[3], Some(src));

            // 4. Shrink slice below prev_dirty (4), receive 1, then restore full slice.
            tx.send_to(b"small", &dst).unwrap();
            let (n, _) = rx
                .recv_batch_with_scratch(
                    &mut bufs[..2],
                    &mut addrs[..2],
                    &mut gro[..2],
                    &mut scratch,
                )
                .unwrap();
            assert_eq!(n, 1);
            assert_eq!(&bufs[0], b"small");

            for payload in [b"p0".as_slice(), b"p1", b"p2", b"p3", b"p4"] {
                tx.send_to(payload, &dst).unwrap();
            }
            let (n, _) = rx
                .recv_batch_with_scratch(&mut bufs, &mut addrs, &mut gro, &mut scratch)
                .unwrap();
            assert_eq!(n, 5);
            assert_eq!(&bufs[4], b"p4");
            assert_eq!(addrs[4], Some(src));
        }
    }

// ============================================================================
// Windows implementation
// ============================================================================
