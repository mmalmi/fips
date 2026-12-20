//! TCP Transport Implementation
//!
//! Provides TCP-based transport for FIPS peer communication. TCP enables
//! firewall traversal (many networks allow TCP on port 443 but block UDP)
//! and serves as the foundation for the future Tor transport.
//!
//! FIPS protocols (FMP, FSP, MMP) are all unreliable datagrams. This
//! transport carries those datagrams over TCP — the main pathology is
//! head-of-line blocking, which adds latency jitter that MMP correctly
//! measures and cost-based parent selection correctly penalizes.
//!
//! ## Architecture
//!
//! Unlike UDP (one socket serves all peers), TCP requires one `TcpStream`
//! per peer. The transport maintains a connection pool mapping
//! `TransportAddr` to per-connection state, plus an optional `TcpListener`
//! for inbound connections.
//!
//! ## Framing
//!
//! Uses the shared 4-byte FMP/FSP common prefix to recover packet boundaries.
//! No additional framing overhead — packets are written directly to the TCP
//! stream and the receiver uses phase- and direct-transport-aware sizes.

pub mod stats;
pub mod stream;
mod tasks;

use stream::{DEFAULT_FRAME_COMPLETION_TIMEOUT, validate_stream_record};
use tasks::{AcceptConfig, TcpReceiveContext, accept_loop, tcp_receive_loop};

use super::resolve::resolve_socket_addrs_with_network;
use super::stream_io::{
    StreamConnectionIo, StreamPool, StreamWriteError, lock_pool, try_lock_pool,
};
use super::{
    ConnectionState, DiscoveredPeer, PacketTx, Transport, TransportAddr, TransportError,
    TransportId, TransportState, TransportType,
};
use crate::config::TcpConfig;
use stats::TcpStats;

use futures::FutureExt;
use socket2::TcpKeepalive;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tracing::{debug, info, trace, warn};

const TCP_SEND_TIMEOUT: Duration = Duration::from_millis(500);

// ============================================================================
// Connection Pool
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    Inbound,
    Outbound,
}

/// State for a single TCP connection to a peer.
struct TcpConnection {
    /// Write side, close signal, and unique pool generation token.
    io: Arc<StreamConnectionIo<OwnedWriteHalf>>,
    /// Receive task for this connection.
    recv_task: JoinHandle<()>,
    direction: Direction,
}

/// Shared connection pool.
type ConnectionPool = StreamPool<TcpConnection>;

fn remove_if_current(
    pool: &mut HashMap<TransportAddr, TcpConnection>,
    addr: &TransportAddr,
    io: &Arc<StreamConnectionIo<OwnedWriteHalf>>,
) -> Option<TcpConnection> {
    pool.get(addr)
        .is_some_and(|connection| Arc::ptr_eq(&connection.io, io))
        .then(|| pool.remove(addr))
        .flatten()
}

fn record_pool_removed(stats: &TcpStats, connection: &TcpConnection) {
    match connection.direction {
        Direction::Inbound => stats.record_pool_inbound_removed(),
        Direction::Outbound => stats.record_pool_outbound_removed(),
    }
}

/// A pending background connection attempt.
///
/// Holds the JoinHandle for a spawned TCP connect task.
struct ConnectingEntry {
    /// Background task performing TCP connect + socket configuration.
    task: JoinHandle<Result<TcpStream, TransportError>>,
}

/// Map of addresses with background connection attempts in progress.
type ConnectingPool = StreamPool<ConnectingEntry>;

// ============================================================================
// TCP Transport
// ============================================================================

/// TCP transport for FIPS.
///
/// Provides connection-oriented, reliable byte stream delivery over TCP/IP.
/// Each peer has its own TCP connection; links are managed per-connection
/// with a connection pool keyed by `TransportAddr`.
pub struct TcpTransport {
    /// Unique transport identifier.
    transport_id: TransportId,
    /// Optional instance name (for named instances in config).
    name: Option<String>,
    /// Configuration.
    config: TcpConfig,
    host_network: Option<Arc<dyn crate::host_network::HostNetwork>>,
    /// Current state.
    state: TransportState,
    /// Connection pool: addr -> established connections.
    pool: ConnectionPool,
    /// Pending connection attempts: addr -> background connect task.
    connecting: ConnectingPool,
    /// Channel for delivering received packets to Node.
    packet_tx: PacketTx,
    /// Accept loop task handle (if listener bound).
    accept_task: Option<JoinHandle<()>>,
    /// Local listener address (after start, if bind_addr configured).
    local_addr: Option<SocketAddr>,
    /// Transport statistics.
    stats: Arc<TcpStats>,
}

impl TcpTransport {
    /// Create a new TCP transport.
    pub fn new(
        transport_id: TransportId,
        name: Option<String>,
        config: TcpConfig,
        packet_tx: PacketTx,
    ) -> Self {
        Self {
            transport_id,
            name,
            config,
            host_network: None,
            state: TransportState::Configured,
            pool: ConnectionPool::default(),
            connecting: ConnectingPool::default(),
            packet_tx,
            accept_task: None,
            local_addr: None,
            stats: Arc::new(TcpStats::new()),
        }
    }

    pub(crate) fn with_host_network(
        mut self,
        network: Option<Arc<dyn crate::host_network::HostNetwork>>,
    ) -> Self {
        self.host_network = network;
        self
    }

    /// Get the instance name (if configured as a named instance).
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Get the local listener address (only valid after start with bind_addr).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Get the transport statistics.
    pub fn stats(&self) -> &Arc<TcpStats> {
        &self.stats
    }

    #[cfg(test)]
    pub(crate) fn test_block_writes(
        &self,
        addr: &TransportAddr,
    ) -> impl Future<Output = ()> + Send + use<> {
        let io = lock_pool(&self.pool).get(addr).unwrap().io.clone();
        async move { io.block_writes_for_test().await }
    }

    /// Start the transport asynchronously.
    ///
    /// If `bind_addr` is configured, binds a TCP listener and spawns
    /// the accept loop. Otherwise, operates in outbound-only mode.
    pub async fn start_async(&mut self) -> Result<(), TransportError> {
        if !self.state.can_start() {
            return Err(TransportError::AlreadyStarted);
        }

        self.state = TransportState::Starting;

        // Bind listener if configured
        if let Some(ref bind_addr) = self.config.bind_addr {
            let addr: SocketAddr = bind_addr
                .parse()
                .map_err(|e| TransportError::StartFailed(format!("invalid bind address: {}", e)))?;

            let listener = crate::host_network::listen_tcp(self.host_network.as_deref(), addr)
                .await
                .map_err(|e| TransportError::StartFailed(format!("bind failed: {}", e)))?;

            self.local_addr = Some(
                listener
                    .local_addr()
                    .map_err(|e| TransportError::StartFailed(format!("get local addr: {}", e)))?,
            );

            // Spawn accept loop
            let transport_id = self.transport_id;
            let packet_tx = self.packet_tx.clone();
            let pool = self.pool.clone();
            let stats = self.stats.clone();
            let cfg = AcceptConfig {
                max_inbound: self.config.max_inbound_connections(),
                nodelay: self.config.nodelay(),
                keepalive_secs: self.config.keepalive_secs(),
                recv_buf: self.config.recv_buf_size(),
                send_buf: self.config.send_buf_size(),
                first_frame_timeout_ms: self.config.first_frame_timeout_ms(),
            };

            let accept_task = tokio::spawn(async move {
                accept_loop(listener, transport_id, packet_tx, pool, cfg, stats).await;
            });
            self.accept_task = Some(accept_task);
        }

        self.state = TransportState::Up;

        if let Some(ref name) = self.name {
            info!(
                name = %name,
                local_addr = ?self.local_addr,
                mtu = self.config.mtu(),
                "TCP transport started"
            );
        } else {
            info!(
                local_addr = ?self.local_addr,
                mtu = self.config.mtu(),
                "TCP transport started"
            );
        }

        Ok(())
    }

    /// Stop the transport asynchronously.
    pub async fn stop_async(&mut self) -> Result<(), TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        // Abort accept loop
        if let Some(task) = self.accept_task.take() {
            task.abort();
            let _ = task.await;
        }

        // Abort pending connection attempts
        {
            let mut connecting = lock_pool(&self.connecting);
            for (addr, entry) in connecting.drain() {
                entry.task.abort();
                debug!(
                    transport_id = %self.transport_id,
                    remote_addr = %addr,
                    "TCP connect aborted (transport stopping)"
                );
            }
        }

        // Close all established connections
        let connections = {
            let mut pool = lock_pool(&self.pool);
            for conn in pool.values() {
                conn.io.mark_closed();
                conn.recv_task.abort();
                record_pool_removed(&self.stats, conn);
            }
            std::mem::take(&mut *pool)
        };
        for (addr, conn) in connections {
            let _ = conn.recv_task.await;
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                direction = ?conn.direction,
                "TCP connection closed (transport stopping)"
            );
        }

        self.local_addr = None;
        self.state = TransportState::Down;

        info!(
            transport_id = %self.transport_id,
            "TCP transport stopped"
        );

        Ok(())
    }

    /// Send a packet asynchronously.
    ///
    /// If no connection exists to the given address, performs connect-on-send:
    /// establishes a new TCP connection, configures socket options, splits the
    /// stream, spawns a receive task, and stores the connection in the pool.
    pub async fn send_async(
        &self,
        addr: &TransportAddr,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        self.send_async_with_timeout(addr, data, TCP_SEND_TIMEOUT)
            .await
    }

    pub(crate) async fn send_async_with_timeout(
        &self,
        addr: &TransportAddr,
        data: &[u8],
        send_timeout: Duration,
    ) -> Result<usize, TransportError> {
        self.send_record(addr, data, send_timeout, true).await
    }

    /// Send on a pooled connection only. Never resolve or dial from the node.
    pub(crate) async fn send_existing(
        &self,
        addr: &TransportAddr,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        self.send_existing_with_timeout(addr, data, TCP_SEND_TIMEOUT)
            .await
    }

    pub(crate) async fn send_existing_with_timeout(
        &self,
        addr: &TransportAddr,
        data: &[u8],
        send_timeout: Duration,
    ) -> Result<usize, TransportError> {
        self.send_record(addr, data, send_timeout, false).await
    }

    async fn send_record(
        &self,
        addr: &TransportAddr,
        data: &[u8],
        send_timeout: Duration,
        allow_connect: bool,
    ) -> Result<usize, TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        if let Err(error) = validate_stream_record(data) {
            self.stats.record_send_error();
            return Err(TransportError::SendFailed(format!(
                "invalid FIPS stream record: {error}"
            )));
        }
        let deadline = tokio::time::Instant::now() + send_timeout;

        // Get or create connection
        let io = {
            let mut pool = lock_pool(&self.pool);
            match pool.get(addr) {
                Some(connection) if !connection.io.is_closed() => {
                    if !allow_connect {
                        self.cancel_competing_dial(addr);
                    }
                    Some(connection.io.clone())
                }
                _ if !allow_connect => {
                    // Only a miss or closed generation needs promotion.
                    if self.poll_connecting(&mut pool, addr) == ConnectionState::Connected {
                        pool.get(addr).map(|connection| connection.io.clone())
                    } else {
                        None
                    }
                }
                _ => None,
            }
        };

        let io = match io {
            Some(io) => io,
            _ if !allow_connect => {
                self.stats.record_send_error();
                return Err(TransportError::SendFailed(
                    "no existing TCP connection".into(),
                ));
            }

            _ => tokio::time::timeout_at(deadline, self.connect(addr))
                .await
                .map_err(|_| TransportError::Timeout)??,
        };

        match io.write_record(data, Some(deadline)).await {
            Ok(()) => {
                self.stats.record_send(data.len());
                trace!(
                    transport_id = %self.transport_id,
                    remote_addr = %addr,
                    bytes = data.len(),
                    "TCP packet sent"
                );
                Ok(data.len())
            }
            Err(error) => {
                self.stats.record_send_error();
                if error.poisons_connection() {
                    self.remove_failed_connection(addr, &io).await;
                }
                match error {
                    StreamWriteError::LockTimeout | StreamWriteError::WriteTimeout => {
                        Err(TransportError::Timeout)
                    }
                    StreamWriteError::Closed | StreamWriteError::Io(_) => {
                        Err(TransportError::SendFailed(error.to_string()))
                    }
                }
            }
        }
    }

    async fn remove_failed_connection(
        &self,
        addr: &TransportAddr,
        failed_io: &Arc<StreamConnectionIo<OwnedWriteHalf>>,
    ) {
        let mut pool = lock_pool(&self.pool);
        if let Some(connection) = remove_if_current(&mut pool, addr, failed_io) {
            connection.recv_task.abort();
            record_pool_removed(&self.stats, &connection);
        }
    }

    /// Establish a new TCP connection to the given address.
    ///
    /// Configures socket options, splits the stream, spawns a receive task,
    /// and stores it in the pool.
    async fn connect(
        &self,
        addr: &TransportAddr,
    ) -> Result<Arc<StreamConnectionIo<OwnedWriteHalf>>, TransportError> {
        let socket_addrs =
            resolve_socket_addrs_with_network(addr, self.host_network.as_deref()).await?;
        let timeout_ms = self.config.connect_timeout_ms();

        let stream = match connect_to_any_addr(
            &socket_addrs,
            DialBudget::PerAddress(Duration::from_millis(timeout_ms)),
            self.host_network.as_deref(),
        )
        .await
        {
            Ok(stream) => stream,
            Err(error @ TransportError::Timeout) => {
                self.stats.record_connect_timeout();
                return Err(error);
            }
            Err(error @ TransportError::ConnectionRefused) => {
                self.stats.record_connect_refused();
                return Err(error);
            }
            Err(error) => return Err(error),
        };

        // Configure socket options via socket2
        let std_stream = stream
            .into_std()
            .map_err(|e| TransportError::StartFailed(format!("into_std: {}", e)))?;
        configure_socket(&std_stream, &self.config)?;

        // Convert back to tokio
        let stream = TcpStream::from_std(std_stream)
            .map_err(|e| TransportError::StartFailed(format!("from_std: {}", e)))?;

        // Reserve the pool slot before spawning the detached receive task.
        let mut pool_guard = lock_pool(&self.pool);
        if let Some(existing) = pool_guard.get(addr)
            && !existing.io.is_closed()
        {
            return Ok(existing.io.clone());
        }
        if let Some(closed) = pool_guard.remove(addr) {
            closed.recv_task.abort();
            record_pool_removed(&self.stats, &closed);
        }

        let (read_half, write_half) = stream.into_split();
        let io = Arc::new(StreamConnectionIo::new(write_half));

        let transport_id = self.transport_id;
        let packet_tx = self.packet_tx.clone();
        let recv_pool = self.pool.clone();
        let recv_stats = self.stats.clone();
        let remote_addr = addr.clone();
        let recv_io = io.clone();

        let recv_task = tokio::spawn(async move {
            tcp_receive_loop(
                read_half,
                TcpReceiveContext {
                    transport_id,
                    remote_addr,
                    packet_tx,
                    pool: recv_pool,
                    stats: recv_stats,
                    first_frame_timeout: None,
                    frame_completion_timeout: DEFAULT_FRAME_COMPLETION_TIMEOUT,
                    direction: Direction::Outbound,
                    io: recv_io,
                },
            )
            .await;
        });

        let conn = TcpConnection {
            io: io.clone(),
            recv_task,
            direction: Direction::Outbound,
        };

        pool_guard.insert(addr.clone(), conn);

        self.stats.record_connection_established();
        self.stats.record_pool_outbound_added();

        debug!(
            transport_id = %self.transport_id,
            remote_addr = %addr,
            "TCP connection established (connect-on-send)"
        );

        Ok(io)
    }

    /// Close a specific connection asynchronously.
    ///
    /// Removes the connection from the pool, aborts its receive task,
    /// and drops the write half (sends FIN to remote).
    pub async fn close_connection_async(&self, addr: &TransportAddr) {
        self.close_connection_detached(addr);
    }

    /// Remove the current stream and pending dial without deferring by address.
    pub fn close_connection_detached(&self, addr: &TransportAddr) {
        let mut pool = lock_pool(&self.pool);
        if let Some(entry) = lock_pool(&self.connecting).remove(addr) {
            entry.task.abort();
        }
        if let Some(conn) = pool.remove(addr) {
            conn.io.mark_closed();
            conn.recv_task.abort();
            match conn.direction {
                Direction::Inbound => self.stats.record_pool_inbound_removed(),
                Direction::Outbound => self.stats.record_pool_outbound_removed(),
            }
            debug!(
                transport_id = %self.transport_id,
                remote_addr = %addr,
                direction = ?conn.direction,
                "TCP connection closed (close_connection)"
            );
        }
    }

    /// Initiate a non-blocking connection to a remote address.
    ///
    /// DNS and all candidate addresses share one connect timeout, starting
    /// when the slot is reserved. Polling a finished failure frees the slot.
    ///
    /// Poll `connection_state_sync()` to check progress.
    pub async fn connect_async(&self, addr: &TransportAddr) -> Result<(), TransportError> {
        if !self.state.is_operational() {
            return Err(TransportError::NotStarted);
        }

        // Already established?
        {
            let pool = lock_pool(&self.pool);
            if pool
                .get(addr)
                .is_some_and(|connection| !connection.io.is_closed())
            {
                return Ok(());
            }
        }

        // Already connecting?
        {
            let connecting = lock_pool(&self.connecting);
            if connecting.contains_key(addr) {
                return Ok(());
            }
        }

        let timeout_ms = self.config.connect_timeout_ms();
        let config = self.config.clone();
        let transport_id = self.transport_id;
        let remote_addr = addr.clone();

        debug!(
            transport_id = %transport_id,
            remote_addr = %remote_addr,
            timeout_ms,
            "Initiating background TCP connect"
        );

        // Reserve this address before spawning. Holding the pool guard across
        // the connecting-map recheck prevents an established generation from
        // racing the reservation; cancellation before spawn leaves no task.
        let pool = lock_pool(&self.pool);
        if pool
            .get(addr)
            .is_some_and(|connection| !connection.io.is_closed())
        {
            return Ok(());
        }
        let mut connecting = lock_pool(&self.connecting);
        if connecting.contains_key(addr) {
            return Ok(());
        }

        let host_network = self.host_network.clone();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let task = tokio::spawn(async move {
            let addresses = tokio::time::timeout_at(
                deadline,
                resolve_socket_addrs_with_network(&remote_addr, host_network.as_deref()),
            )
            .await
            .map_err(|_| TransportError::Timeout)??;
            let stream = match connect_to_any_addr(
                &addresses,
                DialBudget::Until(deadline),
                host_network.as_deref(),
            )
            .await
            {
                Ok(stream) => stream,
                Err(error @ TransportError::ConnectionRefused) => {
                    debug!(
                        transport_id = %transport_id,
                        remote_addr = %remote_addr,
                        error = %error,
                        "Background TCP connect refused"
                    );
                    return Err(error);
                }
                Err(error @ TransportError::Timeout) => {
                    debug!(
                        transport_id = %transport_id,
                        remote_addr = %remote_addr,
                        "Background TCP connect timed out"
                    );
                    return Err(error);
                }
                Err(error) => return Err(error),
            };

            // Configure socket options via socket2
            let std_stream = stream
                .into_std()
                .map_err(|e| TransportError::StartFailed(format!("into_std: {}", e)))?;
            configure_socket(&std_stream, &config)?;

            // Convert back to tokio
            let stream = TcpStream::from_std(std_stream)
                .map_err(|e| TransportError::StartFailed(format!("from_std: {}", e)))?;

            Ok(stream)
        });

        connecting.insert(addr.clone(), ConnectingEntry { task });
        drop(pool);

        Ok(())
    }

    // Called with the established pool locked so a replacement cannot race cleanup.
    fn cancel_competing_dial(&self, addr: &TransportAddr) {
        if let Some(mut connecting) = try_lock_pool(&self.connecting)
            && let Some(entry) = connecting.remove(addr)
        {
            entry.task.abort();
        }
    }

    /// Query the state of a connection to a remote address.
    ///
    /// Checks both established and connecting pools. If a background
    /// connect task has completed, promotes it to the established pool
    /// (spawning a receive loop) or reports the failure.
    ///
    /// This method is synchronous but uses `try_lock` internally.
    /// Returns `ConnectionState::Connecting` if locks can't be acquired.
    pub fn connection_state_sync(&self, addr: &TransportAddr) -> ConnectionState {
        // Check established pool first
        let mut pool = match try_lock_pool(&self.pool) {
            Some(pool) => pool,
            None => return ConnectionState::Connecting,
        };
        if pool
            .get(addr)
            .is_some_and(|connection| !connection.io.is_closed())
        {
            self.cancel_competing_dial(addr);
            return ConnectionState::Connected;
        }

        self.poll_connecting(&mut pool, addr)
    }

    fn poll_connecting(
        &self,
        pool: &mut HashMap<TransportAddr, TcpConnection>,
        addr: &TransportAddr,
    ) -> ConnectionState {
        let mut connecting = match try_lock_pool(&self.connecting) {
            Some(c) => c,
            None => return ConnectionState::Connecting,
        };

        let entry = match connecting.get_mut(addr) {
            Some(e) => e,
            None => return ConnectionState::None,
        };

        // Check if the background task has completed
        if !entry.task.is_finished() {
            return ConnectionState::Connecting;
        }

        // Task is done — take the result and remove from connecting pool.
        // We need to poll the finished task. Since it's finished, we use
        // now_or_never to get the result without blocking.
        let addr_clone = addr.clone();
        let task = connecting.remove(&addr_clone).unwrap().task;
        drop(connecting);

        // Use futures::FutureExt::now_or_never or block_on for the finished task.
        // Since the task is finished, we can safely poll it.
        match task.now_or_never() {
            Some(Ok(Ok(stream))) => {
                self.promote_connection_in_pool(pool, addr, stream);
                ConnectionState::Connected
            }
            Some(Ok(Err(e))) => ConnectionState::Failed(format!("{}", e)),
            Some(Err(e)) => {
                // JoinError (panic or cancel)
                ConnectionState::Failed(format!("task failed: {}", e))
            }
            None => {
                // Shouldn't happen since is_finished() was true
                ConnectionState::Connecting
            }
        }
    }

    fn promote_connection_in_pool(
        &self,
        pool: &mut HashMap<TransportAddr, TcpConnection>,
        addr: &TransportAddr,
        stream: TcpStream,
    ) {
        if let Some(existing) = pool.get(addr)
            && !existing.io.is_closed()
        {
            return;
        }
        if let Some(closed) = pool.remove(addr) {
            closed.recv_task.abort();
            record_pool_removed(&self.stats, &closed);
        }

        let (read_half, write_half) = stream.into_split();
        let io = Arc::new(StreamConnectionIo::new(write_half));

        let transport_id = self.transport_id;
        let packet_tx = self.packet_tx.clone();
        let recv_pool = self.pool.clone();
        let recv_stats = self.stats.clone();
        let remote_addr = addr.clone();
        let recv_io = io.clone();

        let recv_task = tokio::spawn(async move {
            tcp_receive_loop(
                read_half,
                TcpReceiveContext {
                    transport_id,
                    remote_addr,
                    packet_tx,
                    pool: recv_pool,
                    stats: recv_stats,
                    first_frame_timeout: None,
                    frame_completion_timeout: DEFAULT_FRAME_COMPLETION_TIMEOUT,
                    direction: Direction::Outbound,
                    io: recv_io,
                },
            )
            .await;
        });

        let conn = TcpConnection {
            io,
            recv_task,
            direction: Direction::Outbound,
        };

        pool.insert(addr.clone(), conn);
        self.stats.record_pool_outbound_added();
        self.stats.record_connection_established();
        debug!(
            transport_id = %self.transport_id,
            remote_addr = %addr,
            "TCP connection established (background connect)"
        );
    }
}

impl Transport for TcpTransport {
    fn transport_id(&self) -> TransportId {
        self.transport_id
    }

    fn transport_type(&self) -> &TransportType {
        &TransportType::TCP
    }

    fn state(&self) -> TransportState {
        self.state
    }

    fn mtu(&self) -> u16 {
        self.config.mtu()
    }

    fn link_mtu(&self, _addr: &TransportAddr) -> u16 {
        // This is the dataplane/path budget. TCP stream record framing uses
        // the protocol's u16 payload length and is independent of TCP MSS.
        self.config.mtu()
    }

    fn start(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use start_async() for TCP transport".into(),
        ))
    }

    fn stop(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use stop_async() for TCP transport".into(),
        ))
    }

    fn send(&self, _addr: &TransportAddr, _data: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use send_async() for TCP transport".into(),
        ))
    }

    fn discover(&self) -> Result<Vec<DiscoveredPeer>, TransportError> {
        // TCP has no discovery mechanism
        Ok(Vec::new())
    }

    fn accept_connections(&self) -> bool {
        // If bind_addr is configured, we accept inbound connections
        self.config.bind_addr.is_some()
    }
}

// ============================================================================
// Socket Configuration Helpers
// ============================================================================

enum DialBudget {
    // Preserve the public connect-on-send policy.
    PerAddress(Duration),
    Until(tokio::time::Instant),
}

async fn connect_to_any_addr(
    socket_addrs: &[SocketAddr],
    budget: DialBudget,
    host_network: Option<&dyn crate::host_network::HostNetwork>,
) -> Result<TcpStream, TransportError> {
    let mut last_error = None;
    for socket_addr in socket_addrs {
        let now = tokio::time::Instant::now();
        let deadline = match budget {
            DialBudget::PerAddress(duration) => now + duration,
            // timeout_at polls the future first. Do not open another socket
            // if DNS or an earlier candidate has already used the budget.
            DialBudget::Until(end) if now >= end => return Err(TransportError::Timeout),
            DialBudget::Until(end) => end,
        };
        match tokio::time::timeout_at(
            deadline,
            crate::host_network::connect_tcp(host_network, *socket_addr),
        )
        .await
        {
            Ok(Ok(stream)) => {
                if let DialBudget::Until(end) = budget
                    && tokio::time::Instant::now() >= end
                {
                    return Err(TransportError::Timeout);
                }
                return Ok(stream);
            }
            Ok(Err(error)) => {
                trace!(
                    remote_addr = %socket_addr,
                    error = %error,
                    "TCP connect candidate failed"
                );
                last_error = Some(TransportError::ConnectionRefused);
            }
            Err(_) => {
                trace!(
                    remote_addr = %socket_addr,
                    "TCP connect candidate timed out"
                );
                last_error = Some(TransportError::Timeout);
            }
        }
    }
    Err(last_error
        .unwrap_or_else(|| TransportError::InvalidAddress("no TCP addresses to dial".to_string())))
}

/// Configure a TCP socket with the transport's settings.
fn configure_socket(
    stream: &std::net::TcpStream,
    config: &TcpConfig,
) -> Result<(), TransportError> {
    let socket = socket2::SockRef::from(stream)
        .try_clone()
        .map_err(|e| TransportError::StartFailed(format!("clone socket: {}", e)))?;

    // TCP_NODELAY
    socket
        .set_tcp_nodelay(config.nodelay())
        .map_err(|e| TransportError::StartFailed(format!("set nodelay: {}", e)))?;

    // Keepalive
    let keepalive_secs = config.keepalive_secs();
    if keepalive_secs > 0 {
        let keepalive = TcpKeepalive::new().with_time(Duration::from_secs(keepalive_secs));
        socket
            .set_tcp_keepalive(&keepalive)
            .map_err(|e| TransportError::StartFailed(format!("set keepalive: {}", e)))?;
    }

    // Buffer sizes
    socket
        .set_recv_buffer_size(config.recv_buf_size())
        .map_err(|e| TransportError::StartFailed(format!("set recv buffer: {}", e)))?;
    socket
        .set_send_buffer_size(config.send_buf_size())
        .map_err(|e| TransportError::StartFailed(format!("set send buffer: {}", e)))?;

    Ok(())
}

/// Configure an accepted TCP socket (without TcpConfig reference).
fn configure_accepted_socket(
    stream: &std::net::TcpStream,
    nodelay: bool,
    keepalive_secs: u64,
    recv_buf: usize,
    send_buf: usize,
) -> Result<(), TransportError> {
    let socket = socket2::SockRef::from(stream)
        .try_clone()
        .map_err(|e| TransportError::StartFailed(format!("clone socket: {}", e)))?;

    socket
        .set_tcp_nodelay(nodelay)
        .map_err(|e| TransportError::StartFailed(format!("set nodelay: {}", e)))?;

    if keepalive_secs > 0 {
        let keepalive = TcpKeepalive::new().with_time(Duration::from_secs(keepalive_secs));
        socket
            .set_tcp_keepalive(&keepalive)
            .map_err(|e| TransportError::StartFailed(format!("set keepalive: {}", e)))?;
    }

    socket
        .set_recv_buffer_size(recv_buf)
        .map_err(|e| TransportError::StartFailed(format!("set recv buffer: {}", e)))?;
    socket
        .set_send_buffer_size(send_buf)
        .map_err(|e| TransportError::StartFailed(format!("set send buffer: {}", e)))?;

    Ok(())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests;
