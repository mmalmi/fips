//! Mutating control socket commands.
//!
//! Commands that modify node state (connect, disconnect) are handled here,
//! separate from read-only queries in `queries.rs`.

use super::protocol::Response;
use crate::node::Node;
use serde_json::Value;
use tracing::debug;

/// Dispatch a mutating command to the appropriate handler.
pub async fn dispatch(node: &mut Node, command: &str, params: Option<&Value>) -> Response {
    match command {
        // Mutations own deep node futures. Keep them off the dispatch frame,
        // without adding allocations to packet or handshake send paths.
        "connect" => Box::pin(connect(node, params)).await,
        "disconnect" => Box::pin(disconnect(node, params)).await,
        _ => Response::error(format!("unknown command: {command}")),
    }
}

/// Connect to a peer.
///
/// Params: `{"pubkey": "<64-hex>" | "npub": "npub1...", "address": "host:port", "transport": "udp"}`
async fn connect(node: &mut Node, params: Option<&Value>) -> Response {
    let Some(params) = params else {
        return Response::error("missing params for connect");
    };

    let peer_key = match params
        .get("pubkey")
        .or_else(|| params.get("npub"))
        .and_then(|v| v.as_str())
    {
        Some(v) => v,
        None => return Response::error("missing 'pubkey' or 'npub' parameter"),
    };
    let address = match params.get("address").and_then(|v| v.as_str()) {
        Some(v) => v,
        None => return Response::error("missing 'address' parameter"),
    };
    let transport = match params.get("transport").and_then(|v| v.as_str()) {
        Some(v) => v,
        None => return Response::error("missing 'transport' parameter"),
    };

    debug!(peer = %peer_key, address = %address, transport = %transport, "API connect requested");

    match node.api_connect(peer_key, address, transport).await {
        Ok(data) => Response::ok(data),
        Err(msg) => Response::error(msg),
    }
}

/// Disconnect a peer.
///
/// Params: `{"pubkey": "<64-hex>"}` or `{"npub": "npub1..."}`
async fn disconnect(node: &mut Node, params: Option<&Value>) -> Response {
    let Some(params) = params else {
        return Response::error("missing params for disconnect");
    };

    let peer_key = match params
        .get("pubkey")
        .or_else(|| params.get("npub"))
        .and_then(|v| v.as_str())
    {
        Some(v) => v,
        None => return Response::error("missing 'pubkey' or 'npub' parameter"),
    };

    debug!(peer = %peer_key, "API disconnect requested");

    match node.api_disconnect(peer_key).await {
        Ok(data) => Response::ok(data),
        Err(msg) => Response::error(msg),
    }
}
