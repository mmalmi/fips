use super::ConfigError;
use crate::PeerIdentity;
use serde::{Deserialize, Serialize};

/// Explicit application policy for authenticated neighbors on every carrier.
/// Defaults preserve ordinary discovery and transport admission.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAdmissionConfig {
    /// Admit only identities in the current configured peer list, including on
    /// local, BLE and operator WebSocket connections.
    #[serde(default)]
    pub configured_only: bool,
    /// Always reject these identities (64-character hex or npub), including configured peers.
    #[serde(default, alias = "denied_pubkeys")]
    pub denied_npubs: Vec<String>,
}

impl PeerAdmissionConfig {
    /// Build an admission policy from typed binary peer identities.
    pub fn with_denied_peers(
        configured_only: bool,
        denied: impl IntoIterator<Item = PeerIdentity>,
    ) -> Self {
        Self {
            configured_only,
            denied_npubs: denied.into_iter().map(|peer| peer.pubkey_hex()).collect(),
        }
    }

    /// Add a typed binary peer identity to the deny list.
    pub fn deny_peer(&mut self, peer: PeerIdentity) {
        self.denied_npubs.push(peer.pubkey_hex());
    }

    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        for npub in &self.denied_npubs {
            PeerIdentity::from_pubkey_str(npub).map_err(|_| {
                ConfigError::Validation("peer_admission contains an invalid denied peer key".into())
            })?;
        }
        Ok(())
    }

    pub(crate) fn denies(&self, peer: &PeerIdentity) -> bool {
        self.denies_address(peer.node_addr())
    }

    pub(crate) fn denies_address(&self, address: &crate::NodeAddr) -> bool {
        self.denied_npubs.iter().any(|npub| {
            PeerIdentity::from_pubkey_str(npub).is_ok_and(|denied| denied.node_addr() == address)
        })
    }
}
