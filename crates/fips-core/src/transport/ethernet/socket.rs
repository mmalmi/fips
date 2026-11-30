//! Raw Ethernet socket abstraction.
//!
//! Platform-specific implementations live in `socket_linux.rs` (AF_PACKET)
//! and `socket_macos.rs` (BPF). This module re-exports `PacketSocket` and
//! provides `AsyncPacketSocket`.

use crate::transport::TransportError;

/// Broadcast MAC address.
pub const ETHERNET_BROADCAST: [u8; 6] = [0xff; 6];

// Platform-specific PacketSocket implementation.
#[cfg(target_os = "linux")]
#[path = "socket_linux.rs"]
mod platform;

#[cfg(target_os = "macos")]
#[path = "socket_macos.rs"]
mod platform;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use platform::PacketSocket;

/// Outcome of `send_frame`.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) enum SendOutcome {
    Sent,
    Stop,
}

/// Retry iterations spent yielding before the send loop starts sleeping.
///
/// A transiently full channel drains in microseconds, so yielding keeps the
/// saturated-path handoff rate uncapped, which is the whole reason this
/// module has a dedicated reader thread. Raising it burns more CPU against a
/// genuinely stuck consumer; lowering it puts a sleep in the common case.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const SEND_YIELD_SPINS: u32 = 64;

/// Longest the send loop sleeps between attempts on a full channel.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const SEND_RETRY_MAX: std::time::Duration = std::time::Duration::from_millis(1);

/// Send one item, waiting out a full channel but waking on `shutdown_fd`.
///
/// Unlike `blocking_send`, this cannot park past a shutdown request, so the
/// reader thread can always be joined during transport shutdown.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn send_frame<T>(
    tx: &tokio::sync::mpsc::Sender<T>,
    item: T,
    shutdown_fd: std::os::unix::io::RawFd,
) -> SendOutcome {
    use tokio::sync::mpsc::error::TrySendError;

    let mut item = item;
    let mut spins = 0u32;
    let mut backoff = std::time::Duration::from_micros(50);
    loop {
        match tx.try_send(item) {
            Ok(()) => return SendOutcome::Sent,
            Err(TrySendError::Closed(_)) => return SendOutcome::Stop,
            Err(TrySendError::Full(returned)) => {
                if fd_is_readable(shutdown_fd) {
                    return SendOutcome::Stop;
                }
                item = returned;
                if spins < SEND_YIELD_SPINS {
                    spins += 1;
                    std::thread::yield_now();
                } else {
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(SEND_RETRY_MAX);
                }
            }
        }
    }
}

/// True if `fd` has data ready, tested without blocking.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn fd_is_readable(fd: std::os::unix::io::RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
    ret > 0 && (pfd.revents & libc::POLLIN) != 0
}

// =============================================================================
// Linux: AsyncFd-based async wrapper
// =============================================================================

#[cfg(target_os = "linux")]
mod async_impl {
    use super::PacketSocket;
    use crate::transport::TransportError;
    use tokio::io::unix::AsyncFd;

    pub struct AsyncPacketSocket {
        inner: AsyncFd<PacketSocket>,
    }

    impl AsyncPacketSocket {
        pub fn new(socket: PacketSocket) -> Result<Self, TransportError> {
            let async_fd = AsyncFd::new(socket)
                .map_err(|e| TransportError::StartFailed(format!("AsyncFd::new failed: {}", e)))?;
            Ok(Self { inner: async_fd })
        }

        pub async fn send_to(
            &self,
            data: &[u8],
            dest_mac: &[u8; 6],
        ) -> Result<usize, TransportError> {
            loop {
                let mut guard = self
                    .inner
                    .writable()
                    .await
                    .map_err(|e| TransportError::SendFailed(format!("writable wait: {}", e)))?;

                match guard.try_io(|inner| inner.get_ref().send_to(data, dest_mac)) {
                    Ok(Ok(n)) => return Ok(n),
                    Ok(Err(e)) => return Err(TransportError::SendFailed(format!("{}", e))),
                    Err(_would_block) => continue,
                }
            }
        }

        pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, [u8; 6]), TransportError> {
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

        pub fn get_ref(&self) -> &PacketSocket {
            self.inner.get_ref()
        }

        /// Shut down the socket, unblocking any pending recv.
        ///
        /// On Linux this is a no-op — aborting the tokio task suffices
        /// since AsyncFd is cancellation-aware.
        pub fn shutdown(&self) {}
    }
}

// =============================================================================
// macOS: dedicated reader thread with async channel
//
// BPF fds don't support kqueue, so we can't use AsyncFd. Instead of
// spawn_blocking per packet (which was the bottleneck causing 84 Mbps),
// we spawn a single dedicated reader thread that loops on blocking
// read() and feeds frames through a tokio mpsc channel.
// =============================================================================

#[cfg(target_os = "macos")]
mod async_impl {
    use super::PacketSocket;
    use crate::transport::TransportError;
    use std::os::unix::io::AsRawFd;
    use std::sync::Arc;

    /// A received frame: (payload, source_mac).
    type Frame = (Vec<u8>, [u8; 6]);

    pub struct AsyncPacketSocket {
        inner: Arc<PacketSocket>,
        /// `None` once shutdown has taken the receiver, which makes a reader
        /// thread waiting on a full channel return immediately.
        rx: tokio::sync::Mutex<Option<tokio::sync::mpsc::Receiver<Frame>>>,
        reader_thread: Option<std::thread::JoinHandle<()>>,
    }

    impl AsyncPacketSocket {
        pub fn new(socket: PacketSocket) -> Result<Self, TransportError> {
            // Channel capacity: buffer up to 1024 frames to decouple
            // the blocking reader from the async consumer.
            let (tx, rx) = tokio::sync::mpsc::channel::<Frame>(1024);
            let inner = Arc::new(socket);
            let reader_socket = Arc::clone(&inner);

            let reader_thread = std::thread::Builder::new()
                .name("bpf-reader".into())
                .spawn(move || {
                    let bpf_fd = reader_socket.as_raw_fd();
                    let shutdown_fd = reader_socket.shutdown_read_fd();
                    let bpf_buflen = reader_socket.bpf_buflen();
                    let mut read_buf = vec![0u8; bpf_buflen];
                    let mut parse_buf = vec![0u8; bpf_buflen];
                    let mut parse_offset: usize = 0;
                    let mut parse_len: usize = 0;
                    // Use kqueue instead of select() so fds >= FD_SETSIZE (1024) never overflow fd_set.
                    let kq = unsafe { libc::kqueue() };
                    if kq < 0 {
                        return;
                    }
                    struct KqGuard(libc::c_int);
                    impl Drop for KqGuard {
                        fn drop(&mut self) {
                            unsafe { libc::close(self.0) };
                        }
                    }
                    let _kq = KqGuard(kq);
                    let changes = [
                        libc::kevent {
                            ident: bpf_fd as usize,
                            filter: libc::EVFILT_READ,
                            flags: libc::EV_ADD | libc::EV_ENABLE,
                            fflags: 0,
                            data: 0,
                            udata: std::ptr::null_mut(),
                        },
                        libc::kevent {
                            ident: shutdown_fd as usize,
                            filter: libc::EVFILT_READ,
                            flags: libc::EV_ADD | libc::EV_ENABLE,
                            fflags: 0,
                            data: 0,
                            udata: std::ptr::null_mut(),
                        },
                    ];
                    if unsafe {
                        libc::kevent(
                            kq,
                            changes.as_ptr(),
                            changes.len() as libc::c_int,
                            std::ptr::null_mut(),
                            0,
                            std::ptr::null(),
                        )
                    } < 0
                    {
                        return;
                    }
                    let mut events: [libc::kevent; 2] = unsafe { std::mem::zeroed() };

                    loop {
                        // Drain any buffered frames from the previous read
                        while let Some(result) = super::platform::parse_next_frame(
                            &parse_buf,
                            &mut parse_offset,
                            parse_len,
                            &mut read_buf,
                        ) {
                            match result {
                                Ok((n, mac)) => {
                                    let data = read_buf[..n].to_vec();
                                    if matches!(
                                        super::send_frame(&tx, (data, mac), shutdown_fd),
                                        super::SendOutcome::Stop
                                    ) {
                                        return;
                                    }
                                }
                                Err(_) => break,
                            }
                        }

                        // Wait for BPF data or shutdown signal via kqueue
                        let nev = unsafe {
                            libc::kevent(
                                kq,
                                std::ptr::null(),
                                0,
                                events.as_mut_ptr(),
                                events.len() as libc::c_int,
                                std::ptr::null(),
                            )
                        };
                        if nev < 0 {
                            let err = std::io::Error::last_os_error();
                            if err.kind() == std::io::ErrorKind::Interrupted {
                                continue;
                            }
                            break;
                        }
                        if events[..nev as usize]
                            .iter()
                            .any(|ev| ev.ident == shutdown_fd as usize)
                        {
                            break; // shutdown signal
                        }

                        // BPF fd is readable
                        let ret = unsafe {
                            libc::read(
                                bpf_fd,
                                parse_buf.as_mut_ptr() as *mut libc::c_void,
                                bpf_buflen,
                            )
                        };
                        if ret <= 0 {
                            if ret < 0 {
                                let err = std::io::Error::last_os_error();
                                if err.raw_os_error() == Some(libc::EBADF) {
                                    break;
                                }
                            }
                            parse_len = 0;
                            parse_offset = 0;
                            continue;
                        }
                        parse_len = ret as usize;
                        parse_offset = 0;
                    }
                })
                .map_err(|e| TransportError::StartFailed(format!("reader thread: {}", e)))?;

            Ok(Self {
                inner,
                rx: tokio::sync::Mutex::new(Some(rx)),
                reader_thread: Some(reader_thread),
            })
        }

        pub async fn send_to(
            &self,
            data: &[u8],
            dest_mac: &[u8; 6],
        ) -> Result<usize, TransportError> {
            let socket = Arc::clone(&self.inner);
            let data = data.to_vec();
            let dest = *dest_mac;
            tokio::task::spawn_blocking(move || {
                socket
                    .send_to(&data, &dest)
                    .map_err(|e| TransportError::SendFailed(format!("{}", e)))
            })
            .await
            .map_err(|e| TransportError::SendFailed(format!("spawn_blocking: {}", e)))?
        }

        pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, [u8; 6]), TransportError> {
            let mut guard = self.rx.lock().await;
            let Some(rx) = guard.as_mut() else {
                return Err(TransportError::RecvFailed("reader thread stopped".into()));
            };
            match rx.recv().await {
                Some((data, mac)) => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    Ok((n, mac))
                }
                None => Err(TransportError::RecvFailed("reader thread stopped".into())),
            }
        }

        pub fn get_ref(&self) -> &PacketSocket {
            &self.inner
        }

        /// Signal the reader thread to stop.
        ///
        /// Drops the receiver where possible, then wakes the reader through
        /// the shutdown pipe. The pipe also covers a receiver lock currently
        /// held by `recv_from`.
        pub fn shutdown(&self) {
            if let Ok(mut guard) = self.rx.try_lock() {
                guard.take();
            }
            self.inner.request_shutdown();
        }
    }

    impl Drop for AsyncPacketSocket {
        fn drop(&mut self) {
            // Release a send waiting for room before joining its thread.
            self.rx.get_mut().take();
            self.inner.request_shutdown();
            if let Some(handle) = self.reader_thread.take() {
                let _ = handle.join();
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use async_impl::AsyncPacketSocket;

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl PacketSocket {
    /// Wrap this socket in an async wrapper for tokio integration.
    pub fn into_async(self) -> Result<AsyncPacketSocket, TransportError> {
        AsyncPacketSocket::new(self)
    }
}

// =============================================================================
// Windows: stub types (Ethernet not supported on Windows)
// =============================================================================

#[cfg(windows)]
pub struct PacketSocket;

#[cfg(windows)]
pub struct AsyncPacketSocket;

// =============================================================================
// Tests
// =============================================================================

#[cfg(all(test, unix))]
mod tests {
    use super::{SendOutcome, fd_is_readable, send_frame};
    use std::sync::mpsc;
    use std::time::Duration;

    /// A pipe used as the shutdown signal, returned as (read fd, write fd).
    fn shutdown_pipe() -> (std::os::unix::io::RawFd, std::os::unix::io::RawFd) {
        let mut fds = [0i32; 2];
        let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
        assert_eq!(ret, 0, "pipe() failed");
        (fds[0], fds[1])
    }

    fn signal(write_fd: std::os::unix::io::RawFd) {
        let byte = [1u8];
        let ret = unsafe { libc::write(write_fd, byte.as_ptr() as *const libc::c_void, 1) };
        assert_eq!(ret, 1, "write() to shutdown pipe failed");
    }

    #[test]
    fn fd_is_readable_changes_after_shutdown_signal() {
        let (read_fd, write_fd) = shutdown_pipe();
        assert!(!fd_is_readable(read_fd));
        signal(write_fd);
        assert!(fd_is_readable(read_fd));
    }

    #[test]
    fn send_frame_delivers_when_channel_has_room() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let (read_fd, _write_fd) = shutdown_pipe();

        assert!(matches!(
            send_frame(&tx, vec![1u8, 2, 3], read_fd),
            SendOutcome::Sent
        ));
        assert_eq!(rx.try_recv().unwrap(), vec![1u8, 2, 3]);
    }

    #[test]
    fn send_frame_stops_when_receiver_is_gone() {
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let (read_fd, _write_fd) = shutdown_pipe();
        drop(rx);

        assert!(matches!(
            send_frame(&tx, vec![0u8], read_fd),
            SendOutcome::Stop
        ));
    }

    #[test]
    fn full_channel_send_stops_when_receiver_is_dropped() {
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let (read_fd, _write_fd) = shutdown_pipe();
        tx.try_send(vec![0u8]).unwrap();

        let (done_tx, done_rx) = mpsc::channel();
        let sender = std::thread::spawn(move || {
            let outcome = send_frame(&tx, vec![1u8], read_fd);
            done_tx.send(matches!(outcome, SendOutcome::Stop)).unwrap();
        });
        assert!(done_rx.recv_timeout(Duration::from_millis(50)).is_err());
        drop(rx);

        assert!(
            done_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("send_frame did not return after receiver drop")
        );
        sender.join().unwrap();
    }

    #[test]
    fn full_channel_send_stops_on_shutdown_signal() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let (read_fd, write_fd) = shutdown_pipe();
        tx.try_send(vec![0u8]).unwrap();
        signal(write_fd);

        let (done_tx, done_rx) = mpsc::channel();
        let sender = std::thread::spawn(move || {
            let outcome = send_frame(&tx, vec![1u8], read_fd);
            done_tx.send(matches!(outcome, SendOutcome::Stop)).unwrap();
        });

        assert!(
            done_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("send_frame parked past a shutdown request")
        );
        sender.join().unwrap();
    }
}
