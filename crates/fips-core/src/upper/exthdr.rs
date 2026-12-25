//! IPv6 extension header chain walker (RFC 8200 Section 4).
//!
//! Finds where an IPv6 packet's upper-layer header begins after stepping over
//! Hop-by-Hop Options, Routing, Destination Options, Authentication Header, and
//! first Fragment headers.

/// Hop-by-Hop Options.
const HOP_OPTS: u8 = 0;
/// Routing.
const ROUTING: u8 = 43;
/// Fragment.
const FRAGMENT: u8 = 44;
/// Authentication Header (RFC 4302).
const AUTH: u8 = 51;
/// Destination Options.
const DEST_OPTS: u8 = 60;

/// Result of walking the IPv6 extension header chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Chain {
    /// Upper-layer header reached at byte offset `at` with Next Header `proto`.
    Upper {
        /// Upper-layer protocol number.
        proto: u8,
        /// Byte offset of the upper-layer header inside the packet.
        at: usize,
        /// Whether an Authentication or Fragment header preceded it.
        #[allow(dead_code)]
        sealed: bool,
    },
    /// Non-first fragment: names the upper-layer protocol in its Fragment
    /// header but carries no upper-layer header.
    LaterFragment {
        /// Upper-layer protocol number from the Fragment header.
        #[allow(dead_code)]
        proto: u8,
    },
    /// Packet is not IPv6, shorter than 40 bytes, or an extension header
    /// extends past the packet end.
    Truncated,
}

/// Walk `packet`'s extension headers from the fixed IPv6 header to the
/// upper-layer header. Every step advances by at least 8 bytes and is
/// bounds-checked, so the walk always terminates.
pub(crate) fn upper(packet: &[u8]) -> Chain {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return Chain::Truncated;
    }
    let (mut next, mut at, mut sealed) = (packet[6], 40usize, false);
    loop {
        let len = match next {
            HOP_OPTS | ROUTING | DEST_OPTS | AUTH | FRAGMENT if packet.len() < at + 8 => {
                return Chain::Truncated;
            }
            HOP_OPTS | ROUTING | DEST_OPTS => (usize::from(packet[at + 1]) + 1) * 8,
            AUTH => (usize::from(packet[at + 1]) + 2) * 4,
            FRAGMENT => {
                let offset = u16::from_be_bytes([packet[at + 2], packet[at + 3]]) >> 3;
                if offset != 0 {
                    return Chain::LaterFragment { proto: packet[at] };
                }
                8
            }
            proto => return Chain::Upper { proto, at, sealed },
        };
        sealed |= matches!(next, AUTH | FRAGMENT);
        next = packet[at];
        at += len;
        if at > packet.len() {
            return Chain::Truncated;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv6_header(next_header: u8, payload_len: usize) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + payload_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
        pkt[6] = next_header;
        pkt[7] = 64;
        pkt
    }

    #[test]
    fn walks_plain_and_extension_headers() {
        let plain = ipv6_header(58, 8);
        assert_eq!(
            upper(&plain),
            Chain::Upper {
                proto: 58,
                at: 40,
                sealed: false,
            }
        );

        // Hop-by-Hop (8 bytes) -> Fragment (offset 0, 8 bytes) -> ICMPv6
        let mut chained = ipv6_header(HOP_OPTS, 24);
        chained[40] = FRAGMENT;
        chained[41] = 0; // (0 + 1) * 8 = 8
        chained[48] = 58; // ICMPv6
        chained[50] = 0; // offset 0
        chained[51] = 1; // M=1
        assert_eq!(
            upper(&chained),
            Chain::Upper {
                proto: 58,
                at: 56,
                sealed: true,
            }
        );
    }

    #[test]
    fn classifies_later_fragment_and_truncated_headers() {
        let mut later = ipv6_header(FRAGMENT, 16);
        later[40] = 58;
        later[42..44].copy_from_slice(&(1u16 << 3).to_be_bytes());
        assert_eq!(upper(&later), Chain::LaterFragment { proto: 58 });

        let truncated_hdr = ipv6_header(HOP_OPTS, 4);
        assert_eq!(upper(&truncated_hdr), Chain::Truncated);

        let mut truncated_len = ipv6_header(DEST_OPTS, 8);
        truncated_len[40] = 58;
        truncated_len[41] = 2; // requires 24 bytes, only 8 available
        assert_eq!(upper(&truncated_len), Chain::Truncated);

        let mut non_v6 = ipv6_header(58, 8);
        non_v6[0] = 0x45;
        assert_eq!(upper(&non_v6), Chain::Truncated);
    }
}
