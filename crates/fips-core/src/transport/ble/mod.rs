//! BLE L2CAP Transport Implementation
//!
//! Provides BLE-based transport for FIPS peer communication using L2CAP
//! Connection-Oriented Channels (CoC). A small GATT bootstrap record exposes
//! the dynamically assigned PSM and packet limit. FIPS BLE framing preserves
//! packet boundaries across both SeqPacket and byte-stream platform APIs.
//!
//! ## Architecture
//!
//! Transport logic (pool, discovery, lifecycle) is separated from the
//! BlueZ/bluer and mobile platform stacks via the `BleIo` trait. `BluerIo`
//! provides the Linux implementation, `HostBleIo` bridges Android and Apple
//! APIs, and `MockBleIo` provides an in-memory test double.
//!
//! ## Connection Pool
//!
//! BLE hardware limits concurrent connections (typically 4-10). The pool
//! enforces a configurable maximum (default 7) with priority eviction:
//! static (configured) peers get priority over discovered peers.

pub mod addr;
pub mod bootstrap;
pub mod discovery;
pub mod framing;
#[cfg(feature = "host-ble-transport")]
pub mod host;
pub mod io;
pub mod pool;
pub mod stats;
mod tasks;

use tasks::{
    AcceptLoopContext, ScanProbeContext, accept_loop, attach_receive_loop, pubkey_exchange,
    scan_probe_loop,
};

use super::{
    ConnectionState, DiscoveredPeer, PacketTx, Transport, TransportAddr, TransportError,
    TransportId, TransportState, TransportType,
};
use crate::config::BleConfig;
use crate::identity::NodeAddr;
use addr::BleAddr;
use discovery::DiscoveryBuffer;
use framing::FramedBleStream;
use io::{BleAcceptor, BleIo, BleStream};
use pool::{BleConnection, ConnectionPool, LinkMtus};
use stats::BleStats;

use secp256k1::XOnlyPublicKey;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

pub(super) type SharedBlePool<S> = Arc<Mutex<ConnectionPool<Arc<FramedBleStream<S>>>>>;

/// Default FIPS L2CAP PSM (Protocol Service Multiplexer).
///
/// 0x0085 (133) is in the dynamic range (0x0080-0x00FF).
pub const DEFAULT_PSM: u16 = 0x0085;

/// Concrete BLE transport type for use in TransportHandle.
///
/// Host-feature builds use the command adapter, glibc-linux production builds
/// use BlueZ, and tests plus unsupported targets use the mock adapter.
#[cfg(feature = "host-ble-transport")]
pub type DefaultBleTransport = BleTransport<host::HostBleIo>;

#[cfg(all(not(feature = "host-ble-transport"), bluer_available, not(test)))]
pub type DefaultBleTransport = BleTransport<io::BluerIo>;

#[cfg(all(not(feature = "host-ble-transport"), any(not(bluer_available), test)))]
pub type DefaultBleTransport = BleTransport<io::MockBleIo>;

// ============================================================================
// BLE Transport
// ============================================================================

/// BLE transport for FIPS.
///
/// Provides connection-oriented, reliable delivery over BLE L2CAP CoC.
/// Each peer has its own L2CAP connection; the pool enforces hardware
/// connection limits with priority eviction.
pub struct BleTransport<I: BleIo> {
    /// Unique transport identifier.
    transport_id: TransportId,
    /// Optional instance name.
    name: Option<String>,
    /// Configuration.
    config: BleConfig,
    /// Current state.
    state: TransportState,
    /// BLE I/O implementation (BluerIo or MockBleIo).
    io: Arc<I>,
    /// Established connection pool.
    pool: SharedBlePool<I::Stream>,
    /// Effective MTUs of pooled links, kept by the pool and read without its lock.
    mtus: LinkMtus,
    /// Pending connection attempts.
    connecting: Arc<Mutex<HashMap<TransportAddr, ConnectingEntry>>>,
    /// Channel for delivering received packets to Node.
    packet_tx: PacketTx,
    /// Accept loop task handle.
    accept_task: Option<JoinHandle<()>>,
    /// Combined scan + probe loop task handle.
    scan_probe_task: Option<JoinHandle<()>>,
    /// Discovery buffer for discovered peers.
    discovery_buffer: Arc<DiscoveryBuffer>,
    /// Transport statistics.
    stats: Arc<BleStats>,
    /// Our public key for pre-handshake identity exchange.
    ///
    /// BLE advertisements carry only the FIPS UUID, not the pubkey.
    /// After L2CAP connection, both sides exchange `[0x00][pubkey:32]`
    /// so the node layer can initiate the IK handshake.
    /// Temporary — removed when FMP switches to XX.
    local_pubkey: Option<[u8; 32]>,
}

/// A pending background connection attempt.
struct ConnectingEntry {
    task: JoinHandle<()>,
}

impl<I: BleIo> BleTransport<I> {
    /// Create a new BLE transport.
    pub fn new(
        transport_id: TransportId,
        name: Option<String>,
        config: BleConfig,
        io: I,
        packet_tx: PacketTx,
    ) -> Self {
        let pool = ConnectionPool::new(config.max_connections());
        let mtus = pool.mtus();
        Self {
            transport_id,
            name,
            config,
            state: TransportState::Configured,
            io: Arc::new(io),
            pool: Arc::new(Mutex::new(pool)),
            mtus,
            connecting: Arc::new(Mutex::new(HashMap::new())),
            packet_tx,
            accept_task: None,
            scan_probe_task: None,
            discovery_buffer: Arc::new(DiscoveryBuffer::new(transport_id)),
            stats: Arc::new(BleStats::new()),
            local_pubkey: None,
        }
    }

    /// Get the instance name.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Get the transport statistics.
    pub fn stats(&self) -> &Arc<BleStats> {
        &self.stats
    }

    /// Get the I/O implementation (for test injection).
    pub fn io(&self) -> &Arc<I> {
        &self.io
    }

    /// Set the local public key for pre-handshake identity exchange.
    ///
    /// Must be called before `start_async()`. Without this, BLE
    /// connections skip the pubkey exchange and discovered peers
    /// won't have identity information for auto-connect.
    pub fn set_local_pubkey(&mut self, pubkey: [u8; 32]) {
        self.local_pubkey = Some(pubkey);
    }

    /// Start the transport asynchronously.
    pub async fn start_async(&mut self) -> Result<(), TransportError> {
        if !self.state.can_start() {
            return Err(TransportError::AlreadyStarted);
        }
        self.state = TransportState::Starting;

        let preferred_psm = self.config.psm();
        let mut listener_psm = preferred_psm;
        let adapter = self.io.adapter_name().to_string();

        // Pre-compute local NodeAddr for cross-probe tie-breaking
        let local_node_addr = self.local_pubkey.and_then(|pk| {
            XOnlyPublicKey::from_slice(&pk)
                .ok()
                .map(|xonly| NodeAddr::from_pubkey(&xonly))
        });

        // Start L2CAP listener for inbound connections
        if self.config.accept_connections() {
            match self.io.listen(preferred_psm).await {
                Ok(acceptor) => {
                    listener_psm = acceptor.psm();
                    self.accept_task = Some(tokio::spawn(accept_loop(
                        acceptor,
                        AcceptLoopContext {
                            pool: Arc::clone(&self.pool),
                            packet_tx: self.packet_tx.clone(),
                            transport_id: self.transport_id,
                            stats: Arc::clone(&self.stats),
                            local_pubkey: self.local_pubkey,
                            discovery_buffer: Arc::clone(&self.discovery_buffer),
                            local_node_addr,
                            max_packet: self.config.mtu(),
                        },
                    )));
                    debug!(adapter = %adapter, psm = listener_psm, "BLE accept loop started");
                }
                Err(e) => {
                    warn!(adapter = %adapter, error = %e, "failed to start BLE listener");
                    self.state = TransportState::Failed;
                    return Err(e);
                }
            }
        }

        // Start continuous advertising only when accepting inbound connections.
        // Without an L2CAP listener, advertising makes neighbors repeatedly dial
        // and get refused on backoff.
        if self.config.advertise() && !self.config.accept_connections() {
            info!(
                adapter = %adapter,
                "BLE advertising suppressed because accept_connections is false"
            );
        } else if self.config.advertise() {
            let bootstrap = crate::transport::ble::bootstrap::BleBootstrap::new(
                listener_psm,
                self.config.mtu(),
            )
            .map_err(|error| TransportError::StartFailed(error.to_string()))?;
            if let Err(e) = self.io.start_advertising(bootstrap).await {
                warn!(adapter = %adapter, error = %e, "failed to start BLE advertising");
            } else {
                self.stats.record_advertisement();
                debug!(adapter = %adapter, "BLE advertising started (continuous)");
            }
        }

        // Start combined scan + probe loop
        if self.config.scan() {
            match self.io.start_scanning().await {
                Ok(scanner) => {
                    self.scan_probe_task = Some(tokio::spawn(scan_probe_loop::<I>(
                        scanner,
                        ScanProbeContext {
                            io: Arc::clone(&self.io),
                            pool: Arc::clone(&self.pool),
                            buffer: Arc::clone(&self.discovery_buffer),
                            stats: Arc::clone(&self.stats),
                            local_pubkey: self.local_pubkey,
                            connect_timeout_ms: self.config.connect_timeout_ms(),
                            cooldown_secs: self.config.probe_cooldown_secs(),
                            local_node_addr,
                            packet_tx: self.packet_tx.clone(),
                            transport_id: self.transport_id,
                            max_packet: self.config.mtu(),
                        },
                    )));
                    debug!(adapter = %adapter, "BLE scan+probe loop started");
                }
                Err(e) => {
                    warn!(adapter = %adapter, error = %e, "failed to start BLE scanning");
                }
            }
        }

        self.state = TransportState::Up;
        info!(adapter = %adapter, psm = listener_psm, "BLE transport started");
        Ok(())
    }

    /// Stop the transport asynchronously.
    pub async fn stop_async(&mut self) -> Result<(), TransportError> {
        // Stop advertising
        let _ = self.io.stop_advertising().await;

        // Aborting our scan task only stops result consumption. Tell the
        // platform backend as well so a host-owned radio does not continue
        // scanning after this transport is down.
        let _ = self.io.stop_scanning().await;

        // Abort accept loop
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }

        // Abort scan+probe loop
        if let Some(task) = self.scan_probe_task.take() {
            task.abort();
        }

        // Drain connecting pool
        {
            let mut connecting = self.connecting.lock().await;
            for (_, entry) in connecting.drain() {
                entry.task.abort();
            }
        }

        // Drain established connections (recv tasks aborted via Drop)
        {
            let mut pool = self.pool.lock().await;
            for addr in pool.addrs() {
                pool.remove(&addr);
            }
        }

        self.state = TransportState::Down;
        info!("BLE transport stopped");
        Ok(())
    }

    /// Send data to a remote BLE address.
    ///
    /// If no connection exists, triggers a background connect and fails
    /// fast. The next send retry (typically 1s later for handshake msg1)
    /// will find the connection established. This avoids blocking the
    /// event loop on L2CAP connect (up to 10s).
    pub async fn send_async(
        &self,
        addr: &TransportAddr,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        self.send_async_with_timeout(addr, data, std::time::Duration::from_secs(5))
            .await
    }

    pub(crate) async fn send_async_with_timeout(
        &self,
        addr: &TransportAddr,
        data: &[u8],
        timeout: std::time::Duration,
    ) -> Result<usize, TransportError> {
        let (stream, mtu) = {
            let pool = self.pool.lock().await;
            let conn = match pool.get(addr) {
                Some(c) => c,
                None => {
                    drop(pool);
                    // Fire-and-forget: connect_async spawns a background task
                    let _ = self.connect_async(addr).await;
                    return Err(TransportError::SendFailed("not connected".into()));
                }
            };
            (Arc::clone(&conn.stream), conn.effective_mtu() as usize)
        };

        // MTU check
        if data.len() > mtu {
            self.stats.record_mtu_exceeded();
            return Err(TransportError::MtuExceeded {
                packet_size: data.len(),
                mtu: mtu as u16,
            });
        }

        let result = match tokio::time::timeout(timeout, stream.send(data)).await {
            Ok(res) => res,
            Err(_) => Err(TransportError::Timeout),
        };

        match result {
            Ok(()) => {
                self.stats.record_send(data.len());
                Ok(data.len())
            }
            Err(e) => {
                self.stats.record_send_error();
                let mut pool = self.pool.lock().await;
                if pool
                    .get(addr)
                    .is_some_and(|c| Arc::ptr_eq(&c.stream, &stream))
                {
                    pool.remove(addr);
                }
                warn!(addr = %addr, error = %e, "BLE send failed, connection removed");
                Err(e)
            }
        }
    }

    /// Initiate a non-blocking connection to a remote BLE device.
    ///
    /// Spawns a background task that connects with timeout and promotes
    /// to the pool on success. Poll `connection_state_sync()` to check.
    pub async fn connect_async(&self, addr: &TransportAddr) -> Result<(), TransportError> {
        let pool_guard = self.pool.lock().await;
        if pool_guard.contains(addr) {
            return Ok(());
        }
        let active_connections = pool_guard.len();
        let max_connections = pool_guard.max_connections();
        let mut connecting_guard = self.connecting.lock().await;
        if connecting_guard.contains_key(addr) {
            return Ok(());
        }
        if active_connections.saturating_add(connecting_guard.len()) >= max_connections {
            return Err(TransportError::ConnectionRefused);
        }
        drop(pool_guard);

        let ble_addr = BleAddr::parse(
            addr.as_str()
                .ok_or_else(|| TransportError::InvalidAddress("not valid UTF-8".into()))?,
        )?;

        let io = Arc::clone(&self.io);
        let pool = Arc::clone(&self.pool);
        let connecting = Arc::clone(&self.connecting);
        let packet_tx = self.packet_tx.clone();
        let transport_id = self.transport_id;
        let stats = Arc::clone(&self.stats);
        let advertised_bootstrap = self.discovery_buffer.bootstrap_for(&ble_addr);
        let psm = advertised_bootstrap
            .map(|bootstrap| bootstrap.psm)
            .unwrap_or_else(|| self.config.psm());
        let timeout_ms = self.config.connect_timeout_ms();
        let addr_clone = addr.clone();
        let local_pubkey = self.local_pubkey;
        let discovery_buffer = Arc::clone(&self.discovery_buffer);
        let max_packet = advertised_bootstrap
            .map(|bootstrap| self.config.mtu().min(bootstrap.max_packet))
            .unwrap_or_else(|| self.config.mtu());
        let (start_tx, start_rx) = tokio::sync::oneshot::channel();

        let task = tokio::spawn(async move {
            if start_rx.await.is_err() {
                return;
            }
            async {
                let result = tokio::time::timeout(
                    std::time::Duration::from_millis(timeout_ms),
                    io.connect(&ble_addr, psm),
                )
                .await;

                match result {
                    Ok(Ok(stream)) => {
                        let stream = FramedBleStream::new(stream, max_packet);
                        let mut peer_node_addr = None;
                        // Pre-handshake pubkey exchange (temporary, pre-XX)
                        if let Some(ref our_pubkey) = local_pubkey {
                            match pubkey_exchange(&stream, our_pubkey).await {
                                Ok(peer_pubkey) => {
                                    debug!(addr = %addr_clone, "BLE outbound pubkey exchange complete");
                                    let node_addr = NodeAddr::from_pubkey(&peer_pubkey);
                                    peer_node_addr = Some(node_addr);
                                    if let Some(existing) =
                                        pool.lock().await.live_addr_of_node(&node_addr)
                                    {
                                        discovery_buffer
                                            .add_peer_with_pubkey(&existing, peer_pubkey);
                                        stats.record_duplicate_node_decline();
                                        debug!(
                                            addr = %addr_clone,
                                            existing = %existing,
                                            node_addr = %node_addr,
                                            "BLE outbound resolved a rotating alias of a connected peer"
                                        );
                                        return;
                                    }
                                    discovery_buffer.add_peer_with_pubkey(&ble_addr, peer_pubkey);
                                }
                                Err(e) => {
                                    stats.record_pubkey_exchange_failure();
                                    warn!(
                                        addr = %addr_clone, error = %e,
                                        "BLE outbound pubkey exchange failed"
                                    );
                                    return;
                                }
                            }
                        }

                        let send_mtu = stream.send_mtu();
                        let recv_mtu = stream.recv_mtu();
                        let stream = Arc::new(stream);
                        let conn = BleConnection {
                            stream: Arc::clone(&stream),
                            recv_task: None,
                            send_mtu,
                            recv_mtu,
                            established_at: tokio::time::Instant::now(),
                            is_static: false,
                            addr: ble_addr,
                            node_addr: peer_node_addr,
                        };

                        match pool.lock().await.insert(addr_clone.clone(), conn) {
                            Ok(Some(evicted)) => {
                                stats.record_pool_eviction();
                                debug!(addr = %addr_clone, evicted = %evicted, "BLE connection established (evicted peer)");
                            }
                            Ok(None) => {
                                debug!(addr = %addr_clone, "BLE connection established");
                            }
                            Err(e) => {
                                warn!(addr = %addr_clone, error = %e, "BLE pool full, connection dropped");
                                stats.record_connection_rejected();
                                return;
                            }
                        }
                        if !attach_receive_loop(
                            stream,
                            addr_clone.clone(),
                            pool,
                            packet_tx,
                            transport_id,
                            Arc::clone(&stats),
                            recv_mtu,
                        )
                        .await
                        {
                            return;
                        }
                        stats.record_connection_established();
                    }
                    Ok(Err(e)) => {
                        stats.record_connect_error();
                        debug!(addr = %addr_clone, error = %e, "BLE connect failed");
                    }
                    Err(_) => {
                        stats.record_connect_timeout();
                        debug!(addr = %addr_clone, "BLE connect timeout");
                    }
                }
            }
            .await;
            connecting.lock().await.remove(&addr_clone);
        });

        connecting_guard.insert(addr.clone(), ConnectingEntry { task });
        drop(connecting_guard);
        let _ = start_tx.send(());

        Ok(())
    }

    /// Query the state of a connection attempt.
    pub fn connection_state_sync(&self, addr: &TransportAddr) -> ConnectionState {
        // Check established pool (try_lock to avoid blocking)
        if let Ok(pool) = self.pool.try_lock()
            && pool.contains(addr)
        {
            return ConnectionState::Connected;
        }

        // Check connecting pool
        if let Ok(connecting) = self.connecting.try_lock()
            && connecting.contains_key(addr)
        {
            return ConnectionState::Connecting;
        }

        ConnectionState::None
    }

    /// Close a specific connection.
    pub async fn close_connection_async(&self, addr: &TransportAddr) {
        let mut pool = self.pool.lock().await;
        if let Some(conn) = pool.remove(addr) {
            debug!(addr = %addr, "BLE connection closed");
            drop(conn); // recv_task aborted via Drop
        }
    }

    /// Get the link MTU for a specific address: the pooled link's effective
    /// MTU, or the configured MTU when no link is pooled there.
    ///
    /// Reads from the pool's synchronous MTU map rather than `try_lock`ing the
    /// async pool lock so an in-progress L2CAP write cannot make `link_mtu`
    /// fall back to the configured MTU.
    pub fn link_mtu(&self, addr: &TransportAddr) -> u16 {
        self.mtus.get(addr).unwrap_or_else(|| self.config.mtu())
    }
}

impl<I: BleIo> Transport for BleTransport<I> {
    fn transport_id(&self) -> TransportId {
        self.transport_id
    }

    fn transport_type(&self) -> &TransportType {
        &TransportType::BLE
    }

    fn state(&self) -> TransportState {
        self.state
    }

    fn mtu(&self) -> u16 {
        self.config.mtu()
    }

    fn link_mtu(&self, addr: &TransportAddr) -> u16 {
        self.link_mtu(addr)
    }

    fn start(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use start_async() for BLE transport".into(),
        ))
    }

    fn stop(&mut self) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use stop_async() for BLE transport".into(),
        ))
    }

    fn send(&self, _addr: &TransportAddr, _data: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::NotSupported(
            "use send_async() for BLE transport".into(),
        ))
    }

    fn discover(&self) -> Result<Vec<DiscoveredPeer>, TransportError> {
        Ok(self.discovery_buffer.take())
    }

    fn auto_connect(&self) -> bool {
        self.config.auto_connect()
    }

    fn accept_connections(&self) -> bool {
        self.config.accept_connections()
    }

    fn close_connection(&self, _addr: &TransportAddr) {
        // use close_connection_async()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests;
