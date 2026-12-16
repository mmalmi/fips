//! Remote peer identity (public key only, no signing capability).

use secp256k1::{Parity, PublicKey, XOnlyPublicKey};
use std::fmt;

use super::encoding::{decode_npub, decode_pubkey_hex, decode_pubkey_str, encode_npub, encode_pubkey_hex};
use super::{FipsAddress, IdentityError, NodeAddr, sha256};

/// A known peer's identity (public key only, no signing capability).
///
/// Use this to represent remote peers whose npub you know. For a local
/// identity with signing capability, use [`Identity`] instead.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PeerIdentity {
    pubkey: XOnlyPublicKey,
    /// Full public key if known (includes parity for ECDH operations).
    pubkey_full: Option<PublicKey>,
    node_addr: NodeAddr,
    address: FipsAddress,
}

impl PeerIdentity {
    /// Create a PeerIdentity from an x-only public key.
    ///
    /// Note: When only the x-only key is available, the full public key
    /// will be derived assuming even parity for ECDH operations.
    ///
    /// Precomputes the even-parity full pubkey eagerly so `pubkey_full()`
    /// is a constant-time field load. Without this, every send-side hot path
    /// packet re-derived the full key, which spends ~6% of CPU on a secp256k1
    /// EC point parse for what should be a memoized lookup.
    pub fn from_pubkey(pubkey: XOnlyPublicKey) -> Self {
        let node_addr = NodeAddr::from_pubkey(&pubkey);
        let address = FipsAddress::from_node_addr(&node_addr);
        let pubkey_full = pubkey.public_key(Parity::Even);
        Self {
            pubkey,
            pubkey_full: Some(pubkey_full),
            node_addr,
            address,
        }
    }

    /// Create a PeerIdentity from a full public key (includes parity).
    ///
    /// Use this when you have the complete public key (e.g., from a Noise
    /// handshake) to preserve parity information for ECDH operations.
    pub fn from_pubkey_full(pubkey: PublicKey) -> Self {
        let (x_only, _parity) = pubkey.x_only_public_key();
        let node_addr = NodeAddr::from_pubkey(&x_only);
        let address = FipsAddress::from_node_addr(&node_addr);
        Self {
            pubkey: x_only,
            pubkey_full: Some(pubkey),
            node_addr,
            address,
        }
    }

    /// Create a PeerIdentity from a 32-byte x-only public key.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, IdentityError> {
        let pubkey = XOnlyPublicKey::from_slice(bytes)?;
        Ok(Self::from_pubkey(pubkey))
    }

    /// Create a PeerIdentity from a byte slice (must be 32 bytes).
    pub fn from_slice(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() != 32 {
            return Err(IdentityError::InvalidPubkeyLength(bytes.len()));
        }
        let pubkey = XOnlyPublicKey::from_slice(bytes)?;
        Ok(Self::from_pubkey(pubkey))
    }

    /// Create a PeerIdentity from a 64-character hex x-only public key.
    pub fn from_hex(hex: &str) -> Result<Self, IdentityError> {
        let pubkey = decode_pubkey_hex(hex)?;
        Ok(Self::from_pubkey(pubkey))
    }

    /// Create a PeerIdentity from either 64-character hex or a bech32 npub string.
    pub fn from_pubkey_str(s: &str) -> Result<Self, IdentityError> {
        let pubkey = decode_pubkey_str(s)?;
        Ok(Self::from_pubkey(pubkey))
    }

    /// Create a PeerIdentity from a bech32-encoded npub string.
    pub fn from_npub(npub: &str) -> Result<Self, IdentityError> {
        let pubkey = decode_npub(npub)?;
        Ok(Self::from_pubkey(pubkey))
    }

    /// Return this peer identity normalized to canonical even-parity form.
    ///
    /// Two identities representing the same x-only key with different parity
    /// yield equal values after normalization, without allocating or parsing
    /// strings.
    pub fn canonical(&self) -> Self {
        let full = self.pubkey_full();
        if full.serialize()[0] == 3 {
            Self::from_pubkey_full(full.negate(&super::SECP))
        } else {
            Self {
                pubkey: self.pubkey,
                pubkey_full: Some(full),
                node_addr: self.node_addr,
                address: self.address,
            }
        }
    }

    /// Return the x-only public key.
    pub fn pubkey(&self) -> XOnlyPublicKey {
        self.pubkey
    }

    /// Return the 32-byte x-only public key.
    pub fn pubkey_bytes(&self) -> [u8; 32] {
        self.pubkey.serialize()
    }

    /// Return the public key as a 64-character lowercase hex string.
    pub fn pubkey_hex(&self) -> String {
        encode_pubkey_hex(&self.pubkey)
    }

    /// Return the full public key for ECDH operations.
    ///
    /// If the full key was provided during construction, it is returned.
    /// Otherwise, the key is derived from the x-only key assuming even parity.
    pub fn pubkey_full(&self) -> PublicKey {
        self.pubkey_full.unwrap_or_else(|| {
            // Derive full key assuming even parity
            self.pubkey.public_key(Parity::Even)
        })
    }

    /// Return the public key as a bech32-encoded npub string (NIP-19).
    pub fn npub(&self) -> String {
        encode_npub(&self.pubkey)
    }

    /// Return a shortened npub for log display (e.g., `npub1abcd...wxyz`).
    pub fn short_npub(&self) -> String {
        let full = self.npub();
        let data = &full[5..]; // strip "npub1"
        format!("npub1{}...{}", &data[..4], &data[data.len() - 4..])
    }

    /// Return the node ID.
    pub fn node_addr(&self) -> &NodeAddr {
        &self.node_addr
    }

    /// Return the FIPS address.
    pub fn address(&self) -> &FipsAddress {
        &self.address
    }

    /// Verify a signature from this peer.
    pub fn verify(&self, data: &[u8], signature: &secp256k1::schnorr::Signature) -> bool {
        let digest = sha256(data);
        super::SECP
            .verify_schnorr(signature, &digest, &self.pubkey)
            .is_ok()
    }
}

impl fmt::Debug for PeerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerIdentity")
            .field("node_addr", &self.node_addr)
            .field("address", &self.address)
            .finish()
    }
}

impl fmt::Display for PeerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.npub())
    }
}
