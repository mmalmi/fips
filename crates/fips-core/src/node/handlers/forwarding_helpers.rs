#[cfg(test)]
fn copy_forwarded_session_datagram(payload: &[u8], ttl: u8, path_mtu: u16) -> Vec<u8> {
    copy_forwarded_session_datagram_buffer(payload, ttl, path_mtu).into_vec()
}

fn copy_forwarded_session_datagram_buffer(
    payload: &[u8],
    ttl: u8,
    path_mtu: u16,
) -> PacketBuffer {
    let msg_type = [LinkMessageType::SessionDatagram.to_byte()];
    let mut buf = PacketBuffer::from_headroom_slices(
        crate::node::wire::ESTABLISHED_HEADER_SIZE + std::mem::size_of::<u32>(),
        &[&msg_type, payload],
        crate::noise::TAG_SIZE,
    );
    let rewritten = rewrite_forwarded_session_datagram(&mut buf, ttl, path_mtu);
    debug_assert!(
        rewritten,
        "decoded session datagram must remain rewriteable"
    );
    buf
}

fn rewrite_forwarded_session_datagram(
    plaintext: &mut PacketBuffer,
    ttl: u8,
    path_mtu: u16,
) -> bool {
    rewrite_forwarded_session_datagram_bytes(plaintext.as_mut_slice(), ttl, path_mtu)
}

fn rewrite_forwarded_session_datagram_bytes(plaintext: &mut [u8], ttl: u8, path_mtu: u16) -> bool {
    let Some(header) = plaintext.get_mut(..4) else {
        return false;
    };
    if header[0] != LinkMessageType::SessionDatagram.to_byte() {
        return false;
    }
    header[1] = ttl;
    header[2..4].copy_from_slice(&path_mtu.to_le_bytes());
    true
}

fn owned_session_datagram_from_ref(
    datagram: &SessionDatagramRef<'_>,
    ttl: u8,
    path_mtu: u16,
) -> SessionDatagram {
    SessionDatagram {
        src_addr: datagram.src_addr,
        dest_addr: datagram.dest_addr,
        ttl,
        path_mtu,
        payload: datagram.payload.to_vec(),
    }
}

fn claim_route_failure_once(
    failed_routes: &mut std::collections::HashSet<(NodeAddr, NodeAddr)>,
    dest_addr: NodeAddr,
    next_hop_addr: NodeAddr,
    failed: bool,
) -> bool {
    failed && failed_routes.insert((dest_addr, next_hop_addr))
}

fn forward_run_reached_limit(run_len: usize, configured_limit: usize) -> bool {
    run_len >= configured_limit.max(1)
}

fn forwarding_lane(forward: &PreparedSessionForward) -> ForwardingLane {
    match forwarding_packet_class(forward) {
        crate::dataplane::PacketClass::Bulk | crate::dataplane::PacketClass::Paid(_) => {
            ForwardingLane::Bulk
        }
        crate::dataplane::PacketClass::Background => ForwardingLane::Background,
        _ => ForwardingLane::Priority,
    }
}

fn forwarding_packet_class(forward: &PreparedSessionForward) -> crate::dataplane::PacketClass {
    forward
        .permit
        .as_ref()
        .and_then(|permit| permit.packet_class())
        .unwrap_or_else(|| {
            crate::node::dataplane_integration::dataplane_fmp_link_class(
                forward.plaintext.as_slice(),
            )
        })
}

fn forwarding_submission_limit(transport_batch_packets: usize) -> usize {
    transport_batch_packets
        .clamp(1, crate::dataplane::DATAPLANE_TRANSPORT_SEND_BATCH_PACKETS)
        .saturating_mul(FORWARDING_IN_FLIGHT_TRANSPORT_BATCHES)
}
