#[cfg(windows)]
mod platform {
    use super::*;
    use std::os::windows::io::AsRawSocket;
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::Networking::WinSock as ws;

    fn set_windows_exclusive_addr_use(sock: &Socket) -> Result<(), TransportError> {
        use windows_sys::Win32::Networking::WinSock::{
            SO_EXCLUSIVEADDRUSE, SOL_SOCKET, SOCKET, setsockopt,
        };

        let enabled: i32 = 1;
        let result = unsafe {
            setsockopt(
                sock.as_raw_socket() as SOCKET,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&enabled as *const i32).cast(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(TransportError::StartFailed(format!(
                "set SO_EXCLUSIVEADDRUSE failed: {}",
                std::io::Error::last_os_error()
            )))
        }
    }

    const UDP_CONTROL_SEND_TIMEOUT: std::time::Duration =
        std::time::Duration::from_millis(100);

    /// UDP socket wrapper (Windows).
    ///
    /// Uses `socket2::Socket` for configuration and `tokio::net::UdpSocket`
    /// for async I/O. Kernel drop counting is not available on Windows;
    /// the drops field always returns 0.
    pub struct UdpRawSocket {
        inner: Socket,
        local_addr: SocketAddr,
    }

    impl UdpRawSocket {
        pub fn protect_host_network(
            &self,
            network: Option<&dyn crate::host_network::HostNetwork>,
        ) -> Result<(), TransportError> {
            if let Some(network) = network {
                network.protect_socket(&socket2::SockRef::from(&self.inner))
                    .map_err(|error| TransportError::StartFailed(format!("protect UDP socket: {error}")))?;
            }
            Ok(())
        }

        /// Create, bind, and configure a UDP socket.
        ///
        /// Sets non-blocking mode and configures buffer sizes. The socket
        /// is bound immediately so `local_addr()` returns the actual
        /// assigned address (important when binding to port 0).
        #[cfg(test)]
        pub fn open(
            bind_addr: SocketAddr,
            recv_buf_size: usize,
            send_buf_size: usize,
        ) -> Result<Self, TransportError> {
            Self::open_inner(bind_addr, recv_buf_size, send_buf_size, false)
        }

        pub fn open_on_interface(
            bind_addr: SocketAddr,
            recv_buf_size: usize,
            send_buf_size: usize,
            bind_interface: Option<&str>,
            ipv6_only: bool,
        ) -> Result<Self, TransportError> {
            if let Some(interface) = bind_interface {
                return Err(TransportError::NotSupported(format!(
                    "UDP interface binding is not supported on Windows: {interface}"
                )));
            }
            Self::open_inner(bind_addr, recv_buf_size, send_buf_size, ipv6_only)
        }

        /// Create an exclusive UDP socket for same-host rendezvous ownership.
        #[cfg(test)]
        pub fn open_exclusive(
            bind_addr: SocketAddr,
            recv_buf_size: usize,
            send_buf_size: usize,
        ) -> Result<Self, TransportError> {
            Self::open_inner(bind_addr, recv_buf_size, send_buf_size, false)
        }

        pub fn open_exclusive_on_interface(
            bind_addr: SocketAddr,
            recv_buf_size: usize,
            send_buf_size: usize,
            bind_interface: Option<&str>,
            ipv6_only: bool,
        ) -> Result<Self, TransportError> {
            if let Some(interface) = bind_interface {
                return Err(TransportError::NotSupported(format!(
                    "UDP interface binding is not supported on Windows: {interface}"
                )));
            }
            Self::open_inner(bind_addr, recv_buf_size, send_buf_size, ipv6_only)
        }

        fn open_inner(
            bind_addr: SocketAddr,
            recv_buf_size: usize,
            send_buf_size: usize,
            ipv6_only: bool,
        ) -> Result<Self, TransportError> {
            let domain = if bind_addr.is_ipv4() {
                Domain::IPV4
            } else {
                Domain::IPV6
            };
            let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
                .map_err(|e| TransportError::StartFailed(format!("socket create failed: {}", e)))?;

            if bind_addr.is_ipv6() {
                sock.set_only_v6(ipv6_only).map_err(|error| {
                    TransportError::StartFailed(format!("set IPV6_V6ONLY failed: {error}"))
                })?;
            }

            sock.set_nonblocking(true).map_err(|e| {
                TransportError::StartFailed(format!("set nonblocking failed: {}", e))
            })?;

            set_windows_exclusive_addr_use(&sock)?;

            sock.bind(&bind_addr.into()).map_err(|error| {
                TransportError::exclusive_bind_failed(bind_addr, error)
            })?;

            // Set socket buffer sizes
            sock.set_recv_buffer_size(recv_buf_size)
                .map_err(|e| TransportError::StartFailed(format!("set recv buffer: {}", e)))?;
            sock.set_send_buffer_size(send_buf_size)
                .map_err(|e| TransportError::StartFailed(format!("set send buffer: {}", e)))?;

            let local_addr = sock
                .local_addr()
                .map_err(|e| TransportError::StartFailed(format!("get local addr: {}", e)))?
                .as_socket()
                .ok_or_else(|| {
                    TransportError::StartFailed("local address is not an IP socket".into())
                })?;

            Ok(Self {
                inner: sock,
                local_addr,
            })
        }

        /// Adopt an existing bound UDP socket.
        fn adopt_inner(
            socket: std::net::UdpSocket,
            recv_buf_size: usize,
            send_buf_size: usize,
        ) -> Result<Self, TransportError> {
            let sock = Socket::from(socket);

            sock.set_nonblocking(true).map_err(|e| {
                TransportError::StartFailed(format!("set nonblocking failed: {}", e))
            })?;

            sock.set_recv_buffer_size(recv_buf_size)
                .map_err(|e| TransportError::StartFailed(format!("set recv buffer: {}", e)))?;
            sock.set_send_buffer_size(send_buf_size)
                .map_err(|e| TransportError::StartFailed(format!("set send buffer: {}", e)))?;

            let local_addr = sock
                .local_addr()
                .map_err(|e| TransportError::StartFailed(format!("get local addr: {}", e)))?
                .as_socket()
                .ok_or_else(|| {
                    TransportError::StartFailed("local address is not an IP socket".into())
                })?;

            Ok(Self {
                inner: sock,
                local_addr,
            })
        }

        pub fn adopt_on_interface(
            socket: std::net::UdpSocket,
            recv_buf_size: usize,
            send_buf_size: usize,
            bind_interface: Option<&str>,
        ) -> Result<Self, TransportError> {
            if let Some(interface) = bind_interface {
                return Err(TransportError::NotSupported(format!(
                    "UDP interface binding is not supported on Windows: {interface}"
                )));
            }
            Self::adopt_inner(socket, recv_buf_size, send_buf_size)
        }

        /// Get the local bound address.
        pub fn local_addr(&self) -> SocketAddr {
            self.local_addr
        }

        /// Get the actual receive buffer size.
        pub fn recv_buffer_size(&self) -> Result<usize, TransportError> {
            self.inner
                .recv_buffer_size()
                .map_err(|e| TransportError::StartFailed(format!("get recv buffer: {}", e)))
        }

        /// Get the actual send buffer size.
        pub fn send_buffer_size(&self) -> Result<usize, TransportError> {
            self.inner
                .send_buffer_size()
                .map_err(|e| TransportError::StartFailed(format!("get send buffer: {}", e)))
        }

        /// Wrap this socket in an async wrapper for tokio I/O.
        pub fn into_async(self) -> Result<AsyncUdpSocket, TransportError> {
            let std_socket: std::net::UdpSocket = self.inner.into();
            let tokio_socket = tokio::net::UdpSocket::from_std(std_socket)
                .map_err(|e| TransportError::StartFailed(format!("tokio socket failed: {}", e)))?;

            let mut segment_size: u32 = 0;
            let mut len = size_of_val(&segment_size) as i32;
            // Probe this socket provider without changing how ordinary sends behave.
            let can_segment = unsafe {
                ws::getsockopt(
                    tokio_socket.as_raw_socket() as ws::SOCKET,
                    ws::IPPROTO_UDP,
                    ws::UDP_SEND_MSG_SIZE,
                    (&raw mut segment_size).cast(),
                    &mut len,
                ) == 0 && len == size_of::<u32>() as i32
            };
            Ok(AsyncUdpSocket {
                can_segment: Arc::new(AtomicBool::new(can_segment)),
                inner: Arc::new(tokio_socket),
            })
        }
    }

    /// Async UDP socket wrapper (Windows).
    ///
    /// Uses `tokio::net::UdpSocket` directly. Kernel drop counting
    /// is not available; the drops field always returns 0.
    #[derive(Clone)]
    pub struct AsyncUdpSocket {
        inner: Arc<tokio::net::UdpSocket>,
        can_segment: Arc<AtomicBool>,
    }

    impl AsyncUdpSocket {
        /// Submit only complete, already-validated datagrams for one peer. The
        /// segment size belongs to this send; control traffic shares the socket.
        pub(crate) fn try_send_segmented<B: crate::transport::udp::UdpPayloadBatch + ?Sized>(
            &self,
            payloads: &B,
            offset: usize,
            dest: SocketAddr,
            mtu: u16,
        ) -> std::io::Result<Option<(usize, usize)>> {
            if !self.can_segment.load(Ordering::Relaxed) {
                return Ok(None);
            }
            let count = udp_gso_prefix_len(payloads, offset, UDP_GSO_MAX_SEGMENTS);
            if count == 0 {
                return Ok(None);
            }
            let stride = payloads.payload_len(offset);
            if stride > usize::from(mtu) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "UDP segment exceeds MTU",
                ));
            }

            use crate::transport::udp::UDP_PAYLOAD_MAX_SLICES;
            let mut buffers =
                [std::io::IoSlice::new(&[]); UDP_GSO_MAX_SEGMENTS * UDP_PAYLOAD_MAX_SLICES];
            let mut used = 0;
            let mut total = 0;
            for i in offset..offset + count {
                let mut parts = [None; UDP_PAYLOAD_MAX_SLICES];
                let n = payloads.payload_slices(i, &mut parts);
                let parts = parts
                    .get(..n)
                    .ok_or_else(|| std::io::Error::other("invalid UDP slice count"))?;
                let expected = payloads.payload_len(i);
                let mut len = 0;
                for part in parts.iter().flatten() {
                    if part.len() > expected - len {
                        return Err(std::io::Error::other("UDP slices exceed datagram length"));
                    }
                    buffers[used] = std::io::IoSlice::new(part);
                    used += 1;
                    len += part.len();
                }
                if len != expected {
                    return Err(std::io::Error::other(
                        "UDP slices do not match datagram length",
                    ));
                }
                total += len;
            }

            // WSA_CMSG_LEN(DWORD) excludes trailing alignment padding;
            // WSA_CMSG_SPACE(DWORD) includes it. Keep every padding byte initialized.
            #[repr(C)]
            struct SegmentSize {
                header: ws::CMSGHDR,
                stride: u32,
                padding: [u8; size_of::<usize>() - size_of::<u32>()],
            }
            let control = SegmentSize {
                header: ws::CMSGHDR {
                    cmsg_len: size_of::<ws::CMSGHDR>() + size_of::<u32>(),
                    cmsg_level: ws::IPPROTO_UDP,
                    cmsg_type: ws::UDP_SEND_MSG_SIZE,
                },
                stride: stride as u32,
                padding: [0; size_of::<usize>() - size_of::<u32>()],
            };
            // SegmentSize is aligned as CMSGHDR and has no implicit padding.
            // The control data and every IoSlice are borrowed for this synchronous send.
            let control_bytes = unsafe {
                std::slice::from_raw_parts(
                    (&raw const control).cast::<u8>(),
                    size_of::<SegmentSize>(),
                )
            };
            let addr = socket2::SockAddr::from(dest);
            let message = socket2::MsgHdr::new()
                .with_addr(&addr)
                .with_buffers(&buffers[..used])
                .with_control(control_bytes);
            match socket2::SockRef::from(self.inner.as_ref()).sendmsg(&message, 0) {
                Ok(sent) if sent == total => Ok(Some((count, total))),
                Ok(_) => Err(std::io::Error::other("partial UDP segmented send")),
                Err(error) => {
                    if matches!(
                        error.raw_os_error(),
                        Some(ws::WSAEOPNOTSUPP | ws::WSAENOPROTOOPT | ws::WSAEINVAL)
                    ) {
                        self.can_segment.store(false, Ordering::Relaxed);
                    }
                    // No datagram was accepted. Try the original send so that
                    // provider and route limits preserve per-packet error accounting.
                    Ok(None)
                }
            }
        }

        /// Send a payload to a destination address.
        pub async fn send_to(
            &self,
            data: &[u8],
            dest: &SocketAddr,
        ) -> Result<usize, TransportError> {
            match self.inner.try_send_to(data, *dest) {
                Ok(n) => return Ok(n),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(TransportError::SendFailed(format!("{}", error))),
            }
            match tokio::time::timeout(UDP_CONTROL_SEND_TIMEOUT, self.inner.send_to(data, dest))
                .await
            {
                Ok(result) => {
                    result.map_err(|e| TransportError::SendFailed(format!("{}", e)))
                }
                Err(_) => Err(TransportError::Timeout),
            }
        }

        /// Receive one datagram directly into a reusable buffer's spare capacity.
        pub async fn recv_buf_from(
            &self,
            buf: &mut Vec<u8>,
        ) -> Result<(usize, SocketAddr), TransportError> {
            self.inner
                .recv_buf_from(buf)
                .await
                .map_err(|e| TransportError::RecvFailed(format!("{}", e)))
        }

        /// Non-blocking drain of an additional ready datagram into a reusable buffer.
        pub fn try_recv_buf_from(
            &self,
            buf: &mut Vec<u8>,
        ) -> std::io::Result<(usize, SocketAddr)> {
            self.inner.try_recv_buf_from(buf)
        }

        /// Receive a payload, source address, kernel drop counter, and
        /// Linux UDP_GRO segment size.
        ///
        /// Returns `(bytes_read, source_addr, 0, 0)`. The drops and GRO fields
        /// are always 0 on Windows since kernel receive ancillary metadata is
        /// not available here.
        #[cfg(test)]
        pub async fn recv_from(
            &self,
            buf: &mut [u8],
        ) -> Result<(usize, SocketAddr, u32, usize), TransportError> {
            let (n, addr) = self
                .inner
                .recv_from(buf)
                .await
                .map_err(|e| TransportError::RecvFailed(format!("{}", e)))?;
            Ok((n, addr, 0, 0))
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "openbsd"))]
pub(crate) use platform::LinuxRecvBatchScratch;
pub use platform::{AsyncUdpSocket, UdpRawSocket};

#[cfg(test)]
#[path = "socket/tests.rs"]
mod tests;
