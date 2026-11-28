    // CMSG_FIRSTHDR and CMSG_NXTHDR return typed cmsghdr pointers.
    // Give each row its native ABI alignment, including rows after the first.
    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct LinuxControlBuffer<const N: usize> {
        _alignment: [libc::cmsghdr; 0],
        bytes: [u8; N],
    }

    #[cfg(target_os = "linux")]
    impl<const N: usize> LinuxControlBuffer<N> {
        const ZEROED: Self = Self { _alignment: [], bytes: [0; N] };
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
        /// Enables `SO_RXQ_OVFL` for kernel drop counting (non-fatal if
        /// unsupported). Sets non-blocking mode for async integration.
        #[cfg(test)]
        pub fn open(
            bind_addr: SocketAddr,
            recv_buf_size: usize,
            send_buf_size: usize,
        ) -> Result<Self, TransportError> {
            Self::open_on_interface(bind_addr, recv_buf_size, send_buf_size, None, false)
        }

        pub fn open_on_interface(
            bind_addr: SocketAddr,
            recv_buf_size: usize,
            send_buf_size: usize,
            bind_interface: Option<&str>,
            ipv6_only: bool,
        ) -> Result<Self, TransportError> {
            Self::open_inner(
                bind_addr,
                recv_buf_size,
                send_buf_size,
                bind_interface,
                ipv6_only,
            )
        }

        /// Create a UDP socket whose address cannot be shared by another
        /// FIPS instance. Used as the same-host rendezvous ownership lock.
        #[cfg(test)]
        pub fn open_exclusive(
            bind_addr: SocketAddr,
            recv_buf_size: usize,
            send_buf_size: usize,
        ) -> Result<Self, TransportError> {
            Self::open_exclusive_on_interface(
                bind_addr,
                recv_buf_size,
                send_buf_size,
                None,
                false,
            )
        }

        pub fn open_exclusive_on_interface(
            bind_addr: SocketAddr,
            recv_buf_size: usize,
            send_buf_size: usize,
            bind_interface: Option<&str>,
            ipv6_only: bool,
        ) -> Result<Self, TransportError> {
            Self::open_inner(
                bind_addr,
                recv_buf_size,
                send_buf_size,
                bind_interface,
                ipv6_only,
            )
        }

        fn open_inner(
            bind_addr: SocketAddr,
            recv_buf_size: usize,
            send_buf_size: usize,
            bind_interface: Option<&str>,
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

            configure_socket_nonblocking(&sock)?;

            apply_darwin_udp_tuning(&sock, "udp-listen");
            crate::transport::udp::underlay::bind_socket_to_interface(
                &sock,
                bind_addr,
                bind_interface,
            )
            .map_err(|error| {
                TransportError::StartFailed(format!("bind UDP socket to interface: {error}"))
            })?;

            sock.bind(&bind_addr.into())
                .map_err(|error| TransportError::bind_failed(bind_addr, error))?;

            // Set socket buffer sizes via the standard SO_RCVBUF /
            // SO_SNDBUF path first. These are clamped to
            // `net.core.{rmem,wmem}_max`, which on a default Linux
            // container is ~213 KiB — way too small to absorb a multi-
            // Gbps inbound burst, leading to UDP RcvbufErrors at line
            // rate. If clamped and we hold CAP_NET_ADMIN, the
            // SO_RCVBUFFORCE / SO_SNDBUFFORCE variants bypass the
            // sysctl ceiling entirely.
            configure_socket_buffer_sizes(&sock, recv_buf_size, send_buf_size)?;

            finish_configured_socket(sock)
        }

        /// Adopt an existing bound UDP socket.
        ///
        /// This preserves socket identity/NAT mapping created by bootstrap code.
        pub fn adopt_on_interface(
            socket: std::net::UdpSocket,
            recv_buf_size: usize,
            send_buf_size: usize,
            bind_interface: Option<&str>,
        ) -> Result<Self, TransportError> {
            Self::adopt_inner(socket, recv_buf_size, send_buf_size, bind_interface)
        }

        fn adopt_inner(
            socket: std::net::UdpSocket,
            recv_buf_size: usize,
            send_buf_size: usize,
            bind_interface: Option<&str>,
        ) -> Result<Self, TransportError> {
            let sock = Socket::from(socket);

            configure_socket_nonblocking(&sock)?;

            apply_darwin_udp_tuning(&sock, "udp-adopted");
            let local_addr = socket_local_addr(&sock)?;
            crate::transport::udp::underlay::bind_socket_to_interface(
                &sock,
                local_addr,
                bind_interface,
            )
            .map_err(|error| {
                TransportError::StartFailed(format!("bind UDP socket to interface: {error}"))
            })?;

            configure_socket_buffer_sizes(&sock, recv_buf_size, send_buf_size)?;

            finish_configured_socket(sock)
        }

        /// Get the local bound address.
        pub fn local_addr(&self) -> SocketAddr {
            self.local_addr
        }

        /// Get the actual receive buffer size granted by the kernel.
        pub fn recv_buffer_size(&self) -> Result<usize, TransportError> {
            self.inner
                .recv_buffer_size()
                .map_err(|e| TransportError::StartFailed(format!("get recv buffer: {}", e)))
        }

        /// Get the actual send buffer size granted by the kernel.
        pub fn send_buffer_size(&self) -> Result<usize, TransportError> {
            self.inner
                .send_buffer_size()
                .map_err(|e| TransportError::StartFailed(format!("get send buffer: {}", e)))
        }

        #[cfg(all(test, target_os = "macos"))]
        pub(crate) fn bound_device_index_v4(
            &self,
        ) -> std::io::Result<Option<std::num::NonZeroU32>> {
            self.inner.device_index_v4()
        }

        /// Synchronous send to a destination address.
        ///
        /// Returns the number of bytes sent, or an `io::Error`.
        ///
        /// On Linux the production send path uses `send_batch` (sendmmsg);
        /// this single-packet variant remains for non-Linux unix targets
        /// and for the local `tests` module.
        pub fn send_to(&self, data: &[u8], dest: &SocketAddr) -> std::io::Result<usize> {
            let dest: socket2::SockAddr = (*dest).into();
            self.inner.send_to(data, &dest)
        }

        /// Synchronous receive with `SO_RXQ_OVFL` ancillary data parsing.
        ///
        /// Returns `(bytes_read, source_addr, kernel_drops, gro_segment_size)`.
        /// The `kernel_drops` value is a cumulative counter since socket
        /// creation; it is 0 if `SO_RXQ_OVFL` is not supported.
        /// `gro_segment_size` is 0 unless Linux `UDP_GRO` reported the
        /// original UDP payload size for a coalesced receive.
        ///
        /// Linux/macOS/iOS/Android use `recv_batch`; this
        /// single-packet variant remains for other unix targets.
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "android"
        )))]
        pub fn recv_from(
            &self,
            buf: &mut [u8],
        ) -> std::io::Result<(usize, SocketAddr, u32, usize)> {
            let fd = self.inner.as_raw_fd();

            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: buf.len(),
            };

            #[cfg(target_os = "linux")]
            const CMSG_BUF_SIZE: usize = RECV_CMSG_BUF_SIZE;
            #[cfg(not(target_os = "linux"))]
            const CMSG_BUF_SIZE: usize = 64;
            let mut cmsg_buf = [0u8; CMSG_BUF_SIZE];

            let mut src_addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = &mut src_addr as *mut _ as *mut libc::c_void;
            msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1 as _;
            msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg_buf.len() as _;

            let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }

            // Parse source address from sockaddr_storage
            let addr = sockaddr_to_socket_addr(&src_addr)?;

            #[cfg(target_os = "linux")]
            let cmsgs = unsafe { parse_linux_recv_cmsgs(&msg) };
            #[cfg(target_os = "linux")]
            let (drops, gro_segment_size) = (cmsgs.drops.unwrap_or(0), cmsgs.gro_segment_size);
            #[cfg(not(target_os = "linux"))]
            let (drops, gro_segment_size) = (0, 0);

            Ok((n as usize, addr, drops, gro_segment_size))
        }

        #[cfg(any(target_os = "ios", target_os = "android"))]
        pub fn recv_batch(
            &self,
            bufs: &mut [Vec<u8>],
            addrs: &mut [Option<SocketAddr>],
            gro_segment_sizes: &mut [usize],
        ) -> std::io::Result<(usize, u32)> {
            self.recv_batch_portable(bufs, addrs, gro_segment_sizes)
        }

        /// Receive up to `RECV_BATCH_SIZE` datagrams in a single recvmmsg syscall
        /// (Linux only — macOS uses `recvmsg_x` below).
        ///
        /// Returns `(count, kernel_drops)`. Caller provides receive buffers
        /// with enough spare capacity for one datagram, plus matching
        /// `addrs` and `gro_segment_sizes` slices; on return,
        /// `bufs[0..count]` have their lengths set to the initialized bytes
        /// received from the kernel. `gro_segment_sizes[i]` is 0 unless Linux
        /// `UDP_GRO` reported the original UDP payload size for that slot.
        ///
        /// `kernel_drops` is the `SO_RXQ_OVFL` cumulative counter sampled
        /// from the cmsg chain of the FIRST datagram in the batch. The
        /// counter is monotonic per-socket since `SO_RXQ_OVFL` was enabled,
        /// so a single sample per batch is sufficient to feed the 1Hz
        /// congestion detector in `sample_transport_congestion()`. Returns
        /// `(0, 0)` on a spurious wakeup with no datagrams ready.
        #[cfg(target_os = "linux")]
        pub fn recv_batch(
            &self,
            bufs: &mut [Vec<u8>],
            addrs: &mut [Option<SocketAddr>],
            gro_segment_sizes: &mut [usize],
        ) -> std::io::Result<(usize, u32)> {
            let n = bufs
                .len()
                .min(addrs.len())
                .min(gro_segment_sizes.len())
                .min(RECV_BATCH_SIZE);
            if n == 0 {
                return Ok((0, 0));
            }
            let fd = self.inner.as_raw_fd();

            // CMSG buffers for every batch slot. SO_RXQ_OVFL and UDP_GRO are
            // attached to individual datagrams, not guaranteed to the first
            // datagram in a recvmmsg batch.
            const CMSG_BUF_SIZE: usize = RECV_CMSG_BUF_SIZE;
            let mut cmsg_bufs: [std::mem::MaybeUninit<LinuxControlBuffer<CMSG_BUF_SIZE>>; RECV_BATCH_SIZE] =
                [const { std::mem::MaybeUninit::uninit() }; RECV_BATCH_SIZE];

            // Stack-allocated parallel arrays; only 0..n slots are initialized.
            let mut iovs: [std::mem::MaybeUninit<libc::iovec>; RECV_BATCH_SIZE] =
                [const { std::mem::MaybeUninit::uninit() }; RECV_BATCH_SIZE];
            let mut storages: [std::mem::MaybeUninit<libc::sockaddr_storage>; RECV_BATCH_SIZE] =
                [const { std::mem::MaybeUninit::uninit() }; RECV_BATCH_SIZE];
            let mut msgs: [std::mem::MaybeUninit<libc::mmsghdr>; RECV_BATCH_SIZE] =
                [const { std::mem::MaybeUninit::uninit() }; RECV_BATCH_SIZE];

            for i in 0..n {
                bufs[i].clear();
                addrs[i] = None;
                gro_segment_sizes[i] = 0;
                let spare = bufs[i].spare_capacity_mut();
                if spare.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "UDP receive buffer has no spare capacity",
                    ));
                }
                // recvmsg initializes only the returned sockaddr, not the rest
                // of sockaddr_storage. Its whole value must be initialized
                // before we create a reference with assume_init_ref below.
                storages[i].write(unsafe { std::mem::zeroed() });
                iovs[i].write(libc::iovec {
                    iov_base: spare.as_mut_ptr() as *mut libc::c_void,
                    iov_len: spare.len(),
                });
                let mut msg: libc::mmsghdr = unsafe { std::mem::zeroed() };
                msg.msg_hdr.msg_name = storages[i].as_mut_ptr() as *mut libc::c_void;
                msg.msg_hdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                msg.msg_hdr.msg_iov = iovs[i].as_mut_ptr();
                msg.msg_hdr.msg_iovlen = 1;
                let control = cmsg_bufs[i].write(LinuxControlBuffer::ZEROED);
                msg.msg_hdr.msg_control = control.bytes.as_mut_ptr().cast();
                msg.msg_hdr.msg_controllen = CMSG_BUF_SIZE as _;
                msgs[i].write(msg);
            }

            let r = unsafe {
                libc::recvmmsg(
                    fd,
                    msgs.as_mut_ptr().cast::<libc::mmsghdr>(),
                    n as libc::c_uint,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if r < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let count = r as usize;
            let mut drops: u32 = 0;
            for i in 0..count {
                let msg = unsafe { msgs[i].assume_init_ref() };
                let cmsgs = unsafe { parse_linux_recv_cmsgs(&msg.msg_hdr) };
                if let Some(sample) = cmsgs.drops {
                    drops = sample;
                }
                let len = msg.msg_len as usize;
                if (msg.msg_hdr.msg_flags & libc::MSG_TRUNC) != 0 || len > bufs[i].capacity() {
                    continue;
                }
                gro_segment_sizes[i] = cmsgs.gro_segment_size;
                // SAFETY: `recvmmsg` wrote `len` initialized bytes into
                // `bufs[i]`'s spare capacity through the iovec above, and
                // `len <= capacity` and `!MSG_TRUNC` were checked above.
                unsafe {
                    bufs[i].set_len(len);
                }
                if (msg.msg_hdr.msg_namelen as usize) >= std::mem::size_of::<libc::sockaddr_in>() {
                    addrs[i] =
                        unsafe { sockaddr_to_socket_addr(storages[i].assume_init_ref()) }.ok();
                }
            }

            Ok((count, drops))
        }

        /// Receive up to `RECV_BATCH_SIZE` datagrams in a single Darwin
        /// `recvmsg_x` syscall.
        ///
        /// macOS does not expose kernel drop or UDP GRO metadata here, so
        /// drops and per-slot GRO segment sizes remain zero.
        #[cfg(target_os = "macos")]
        pub fn recv_batch(
            &self,
            bufs: &mut [Vec<u8>],
            addrs: &mut [Option<SocketAddr>],
            gro_segment_sizes: &mut [usize],
        ) -> std::io::Result<(usize, u32)> {
            let n = bufs
                .len()
                .min(addrs.len())
                .min(gro_segment_sizes.len())
                .min(RECV_BATCH_SIZE);
            if n == 0 {
                return Ok((0, 0));
            }
            let fd = self.inner.as_raw_fd();

            // Darwin's `recvmsg_x` does not reliably set `MSG_TRUNC` when a
            // datagram exceeds the provided iovec length, so attach a 1-byte
            // sentinel iovec per slot: any datagram larger than `bufs[i]` spills
            // into the sentinel and reports `msg_datalen > bufs[i].capacity()`.
            let mut trunc_sentinels = [0u8; RECV_BATCH_SIZE];
            let mut iovs: [std::mem::MaybeUninit<[libc::iovec; 2]>; RECV_BATCH_SIZE] =
                [const { std::mem::MaybeUninit::uninit() }; RECV_BATCH_SIZE];
            let mut storages: [std::mem::MaybeUninit<libc::sockaddr_storage>; RECV_BATCH_SIZE] =
                [const { std::mem::MaybeUninit::uninit() }; RECV_BATCH_SIZE];
            let mut msgs: [std::mem::MaybeUninit<msghdr_x>; RECV_BATCH_SIZE] =
                [const { std::mem::MaybeUninit::uninit() }; RECV_BATCH_SIZE];

            for i in 0..n {
                bufs[i].clear();
                addrs[i] = None;
                gro_segment_sizes[i] = 0;
                let spare = bufs[i].spare_capacity_mut();
                if spare.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "UDP receive buffer has no spare capacity",
                    ));
                }
                // recvmsg_x leaves bytes beyond the returned sockaddr untouched.
                storages[i].write(unsafe { std::mem::zeroed() });
                iovs[i].write([
                    libc::iovec {
                        iov_base: spare.as_mut_ptr() as *mut libc::c_void,
                        iov_len: spare.len(),
                    },
                    libc::iovec {
                        iov_base: (&mut trunc_sentinels[i] as *mut u8).cast::<libc::c_void>(),
                        iov_len: 1,
                    },
                ]);
                msgs[i].write(msghdr_x {
                    msg_name: storages[i].as_mut_ptr() as *mut libc::c_void,
                    msg_namelen: std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t,
                    msg_iov: iovs[i].as_mut_ptr().cast::<libc::iovec>(),
                    msg_iovlen: 2,
                    msg_control: std::ptr::null_mut(),
                    msg_controllen: 0,
                    msg_flags: 0,
                    msg_datalen: spare.len() + 1,
                });
            }

            let count = loop {
                let r = unsafe {
                    recvmsg_x(
                        fd,
                        msgs.as_mut_ptr().cast::<msghdr_x>(),
                        n as libc::c_uint,
                        0,
                    )
                };
                if r >= 0 {
                    break r as usize;
                }
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error);
                }
            };
            crate::perf_profile::record_udp_recv_recvmsgx_batch(count);

            for i in 0..count {
                let msg = unsafe { msgs[i].assume_init_ref() };
                let len = msg.msg_datalen;
                // Skip truncated/oversized datagrams per slot without discarding
                // valid sibling datagrams in the same `recvmsg_x` batch.
                if (msg.msg_flags & libc::MSG_TRUNC) != 0 || len > bufs[i].capacity() {
                    continue;
                }
                // SAFETY: `recvmsg_x` initialized `len` bytes in `bufs[i]`'s
                // spare capacity through the first iovec, and `len <= capacity`
                // and `!MSG_TRUNC` were checked above.
                unsafe {
                    bufs[i].set_len(len);
                }
                if (msg.msg_namelen as usize) >= std::mem::size_of::<libc::sockaddr_in>() {
                    addrs[i] =
                        unsafe { sockaddr_to_socket_addr(storages[i].assume_init_ref()) }.ok();
                }
            }

            Ok((count, 0))
        }

        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        fn fill_send_iov_row<B>(
            payloads: &B,
            payload_index: usize,
            slot: &mut std::mem::MaybeUninit<
                [libc::iovec; crate::transport::udp::UDP_PAYLOAD_MAX_SLICES],
            >,
        ) -> std::io::Result<(usize, usize)>
        where
            B: crate::transport::udp::UdpPayloadBatch + ?Sized,
        {
            let mut slices = [None; crate::transport::udp::UDP_PAYLOAD_MAX_SLICES];
            let expected_len = payloads.payload_len(payload_index);
            let slice_count = payloads.payload_slices(payload_index, &mut slices);
            if slice_count == 0 || slice_count > crate::transport::udp::UDP_PAYLOAD_MAX_SLICES {
                return Err(std::io::Error::other("invalid UDP payload slices"));
            }
            let mut iov_row: [libc::iovec; crate::transport::udp::UDP_PAYLOAD_MAX_SLICES] =
                unsafe { std::mem::zeroed() };
            let mut slice_total = 0usize;
            for (slice_idx, data) in slices.iter().take(slice_count).flatten().enumerate() {
                slice_total = slice_total.saturating_add(data.len());
                iov_row[slice_idx].iov_base = data.as_ptr() as *mut libc::c_void;
                iov_row[slice_idx].iov_len = data.len();
            }
            if slice_total != expected_len {
                return Err(std::io::Error::other(
                    "UDP payload slices do not match payload length",
                ));
            }
            slot.write(iov_row);
            Ok((slice_count, expected_len))
        }

        /// Send same-destination payloads without first materializing
        /// `(payload, addr)` tuples for every packet.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        pub fn send_batch_to<B>(
            &self,
            payloads: &B,
            offset: usize,
            dest: SocketAddr,
        ) -> std::io::Result<usize>
        where
            B: crate::transport::udp::UdpPayloadBatch + ?Sized,
        {
            let n = payloads.len().saturating_sub(offset).min(SEND_BATCH_SIZE);
            if n == 0 {
                return Ok(0);
            }

            #[cfg(target_os = "linux")]
            if !UDP_GSO_DISABLED.load(std::sync::atomic::Ordering::Relaxed) {
                let gso_n = udp_gso_prefix_len(payloads, offset, n);
                if gso_n > 1 {
                    match self.send_gso_batch_to(payloads, offset, dest, gso_n) {
                        Ok(()) => {
                            crate::perf_profile::record_udp_send_gso_batch(gso_n);
                            return Ok(gso_n);
                        }
                        Err(error) if is_udp_gso_capability_error(&error) => {
                            UDP_GSO_DISABLED.store(true, std::sync::atomic::Ordering::Relaxed);
                            tracing::warn!(
                                error = %error,
                                "UDP_GSO refused by kernel; falling back to sendmmsg"
                            );
                        }
                        Err(error) => return Err(error),
                    }
                }
            }

            let fd = self.inner.as_raw_fd();
            let sa: socket2::SockAddr = dest.into();
            let sa_len = sa.len();
            debug_assert!(sa_len as usize <= std::mem::size_of::<libc::sockaddr_storage>());

            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    sa.as_ptr() as *const u8,
                    &mut storage as *mut _ as *mut u8,
                    sa_len as usize,
                );
            }

            let mut iovs: [std::mem::MaybeUninit<
                [libc::iovec; crate::transport::udp::UDP_PAYLOAD_MAX_SLICES],
            >; SEND_BATCH_SIZE] = [const { std::mem::MaybeUninit::uninit() }; SEND_BATCH_SIZE];
            let mut msgs: [std::mem::MaybeUninit<libc::mmsghdr>; SEND_BATCH_SIZE] =
                [const { std::mem::MaybeUninit::uninit() }; SEND_BATCH_SIZE];

            for i in 0..n {
                let (slice_count, _) = Self::fill_send_iov_row(payloads, offset + i, &mut iovs[i])?;
                let mut msg: libc::mmsghdr = unsafe { std::mem::zeroed() };
                msg.msg_hdr.msg_name = &mut storage as *mut _ as *mut libc::c_void;
                msg.msg_hdr.msg_namelen = sa_len;
                msg.msg_hdr.msg_iov = iovs[i].as_mut_ptr().cast::<libc::iovec>();
                msg.msg_hdr.msg_iovlen = slice_count as _;
                msgs[i].write(msg);
            }

            let r = unsafe {
                libc::sendmmsg(
                    fd,
                    msgs.as_mut_ptr().cast::<libc::mmsghdr>(),
                    n as libc::c_uint,
                    0,
                )
            };
            if r < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let sent = r as usize;
            #[cfg(target_os = "linux")]
            crate::perf_profile::record_udp_send_sendmmsg_batch(sent);
            Ok(sent)
        }

        /// Send same-destination payloads through Darwin's UDP batch syscall.
        #[cfg(target_os = "macos")]
        pub fn send_batch_to<B>(
            &self,
            payloads: &B,
            offset: usize,
            dest: SocketAddr,
        ) -> std::io::Result<usize>
        where
            B: crate::transport::udp::UdpPayloadBatch + ?Sized,
        {
            let n = payloads.len().saturating_sub(offset).min(SEND_BATCH_SIZE);
            if n == 0 {
                return Ok(0);
            }

            let fd = self.inner.as_raw_fd();
            let sa: socket2::SockAddr = dest.into();
            let sa_len = sa.len();

            let mut iovs: [std::mem::MaybeUninit<
                [libc::iovec; crate::transport::udp::UDP_PAYLOAD_MAX_SLICES],
            >; SEND_BATCH_SIZE] = [const { std::mem::MaybeUninit::uninit() }; SEND_BATCH_SIZE];
            let mut msgs: [std::mem::MaybeUninit<msghdr_x>; SEND_BATCH_SIZE] =
                [const { std::mem::MaybeUninit::uninit() }; SEND_BATCH_SIZE];

            for i in 0..n {
                let (slice_count, expected_len) =
                    Self::fill_send_iov_row(payloads, offset + i, &mut iovs[i])?;
                msgs[i].write(msghdr_x {
                    msg_name: sa.as_ptr() as *mut libc::c_void,
                    msg_namelen: sa_len,
                    msg_iov: iovs[i].as_mut_ptr().cast::<libc::iovec>(),
                    msg_iovlen: slice_count as libc::c_int,
                    msg_control: std::ptr::null_mut(),
                    msg_controllen: 0,
                    msg_flags: 0,
                    msg_datalen: expected_len,
                });
            }

            loop {
                let sent = unsafe {
                    sendmsg_x(
                        fd,
                        msgs.as_ptr().cast::<msghdr_x>(),
                        n as libc::c_uint,
                        0,
                    )
                };
                if sent >= 0 {
                    let sent = sent as usize;
                    if sent > n {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "sendmsg_x reported more sent messages than requested",
                        ));
                    }
                    crate::perf_profile::record_udp_send_sendmsgx_batch(sent);
                    return Ok(sent);
                }

                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }

        #[cfg(target_os = "linux")]
        fn send_gso_batch_to<B>(
            &self,
            payloads: &B,
            offset: usize,
            dest: SocketAddr,
            count: usize,
        ) -> std::io::Result<()>
        where
            B: crate::transport::udp::UdpPayloadBatch + ?Sized,
        {
            debug_assert!(count > 1);
            let n = count.min(UDP_GSO_MAX_SEGMENTS);
            let segment_size = payloads.payload_len(offset);
            debug_assert!(segment_size > 0);
            debug_assert!(segment_size <= u16::MAX as usize);

            let fd = self.inner.as_raw_fd();
            let sa: socket2::SockAddr = dest.into();
            let sa_len = sa.len();
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    sa.as_ptr() as *const u8,
                    &mut storage as *mut _ as *mut u8,
                    sa_len as usize,
                );
            }

            let mut iovs: [libc::iovec; UDP_GSO_MAX_IOV] = unsafe { std::mem::zeroed() };
            let mut iov_count = 0usize;
            for i in 0..n {
                let payload_index = offset + i;
                let payload_len = payloads.payload_len(payload_index);
                if payload_len == 0 || payload_len > segment_size {
                    return Err(std::io::Error::other(
                        "UDP GSO payload length changed after prefix selection",
                    ));
                }
                let mut slices = [None; crate::transport::udp::UDP_PAYLOAD_MAX_SLICES];
                let slice_count = payloads.payload_slices(payload_index, &mut slices);
                if slice_count == 0
                    || slice_count > crate::transport::udp::UDP_PAYLOAD_MAX_SLICES
                    || iov_count.saturating_add(slice_count) > iovs.len()
                {
                    return Err(std::io::Error::other("invalid UDP GSO payload slices"));
                }

                let mut slice_total = 0usize;
                for data in slices.iter().take(slice_count).flatten() {
                    slice_total = slice_total.saturating_add(data.len());
                    iovs[iov_count].iov_base = data.as_ptr() as *mut libc::c_void;
                    iovs[iov_count].iov_len = data.len();
                    iov_count += 1;
                }
                if slice_total != payload_len {
                    return Err(std::io::Error::other(
                        "UDP GSO payload slices do not match payload length",
                    ));
                }
            }

            let cmsg_space =
                unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) as usize };
            let mut control = LinuxControlBuffer::<64>::ZEROED;
            debug_assert!(cmsg_space <= control.bytes.len());

            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = &mut storage as *mut _ as *mut libc::c_void;
            msg.msg_namelen = sa_len;
            msg.msg_iov = iovs.as_mut_ptr();
            msg.msg_iovlen = iov_count as _;
            msg.msg_control = control.bytes.as_mut_ptr().cast();
            msg.msg_controllen = cmsg_space as _;

            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                if cmsg.is_null() {
                    return Err(std::io::Error::other("CMSG_FIRSTHDR returned null"));
                }
                (*cmsg).cmsg_level = libc::IPPROTO_UDP as _;
                (*cmsg).cmsg_type = libc::UDP_SEGMENT as _;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
                let data = libc::CMSG_DATA(cmsg) as *mut u16;
                *data = segment_size as u16;
            }

            let result = unsafe { libc::sendmsg(fd, &msg, 0) };
            if result < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        /// Wrap this socket in a tokio `AsyncFd` for async I/O.
        pub fn into_async(self) -> Result<AsyncUdpSocket, TransportError> {
            // SAFETY: `self` owns its socket, and `as_raw_fd` always returns
            // that socket's descriptor. The private `AsyncUdpSocket` only shares
            // this registration through `Arc`; it never replaces or closes the
            // socket before `AsyncFd` deregisters it and drops the owned value.
            let async_fd = unsafe { AsyncFd::register(self) }
                .map_err(|e| TransportError::StartFailed(format!("AsyncFd::register failed: {}", e)))?;
            Ok(AsyncUdpSocket {
                inner: Arc::new(async_fd),
            })
        }
    }
