//! Minimal IPv4 header parsing for packets read from the TUN device.
//!
//! Only what the data path needs: enough to classify protocol, addresses and
//! fragmentation. Fragmented packets are rejected by the caller.

use std::net::Ipv4Addr;

/// Size of a minimal IPv4 header in bytes.
pub const IPV4_HEADER_LEN: usize = 20;
/// Size of a minimal TCP header in bytes.
pub const TCP_HEADER_LEN: usize = 20;
/// Lowest MSS we are willing to clamp to.
pub const MIN_MSS: u16 = 536;
/// Highest MSS clamp value.
pub const MAX_MSS: u16 = 1460;
/// IP protocol number for TCP.
pub const PROTO_TCP: u8 = 6;
/// IP protocol number for UDP.
pub const PROTO_UDP: u8 = 17;
/// IP protocol number for ICMP.
pub const PROTO_ICMP: u8 = 1;

/// Parsed IPv4 header metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Header {
    /// Length of the header in bytes (`IHL`).
    pub header_len: usize,
    /// Total datagram length in bytes.
    pub total_len: usize,
    /// IP protocol number.
    pub protocol: u8,
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address.
    pub dst: Ipv4Addr,
    /// Whether the packet is a fragment (`MF` set or non-zero offset).
    pub fragmented: bool,
}

impl Ipv4Header {
    /// Payload slice for this packet.
    pub fn payload<'a>(&self, packet: &'a [u8]) -> &'a [u8] {
        &packet[self.header_len..self.total_len]
    }
}

/// Parse and sanity-check an IPv4 packet.
///
/// Returns `None` for truncated packets, wrong versions, invalid header
/// lengths or inconsistent total-length fields.
pub fn parse_ipv4(packet: &[u8]) -> Option<Ipv4Header> {
    if packet.len() < IPV4_HEADER_LEN {
        return None;
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = (packet[0] & 0x0F) as usize;
    if ihl < 5 {
        return None;
    }
    let header_len = ihl * 4;
    if header_len > packet.len() {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < header_len || total_len > packet.len() {
        return None;
    }
    let flags_offset = u16::from_be_bytes([packet[6], packet[7]]);
    let more_fragments = flags_offset & 0x2000 != 0;
    let fragment_offset = flags_offset & 0x1FFF;
    Some(Ipv4Header {
        header_len,
        total_len,
        protocol: packet[9],
        src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        fragmented: more_fragments || fragment_offset != 0,
    })
}

/// MSS derived from a path MTU (`mtu - 40`, clamped).
pub fn mss_for_mtu(mtu: usize) -> u16 {
    mtu.saturating_sub(IPV4_HEADER_LEN + TCP_HEADER_LEN)
        .clamp(MIN_MSS as usize, MAX_MSS as usize) as u16
}

/// Clamp an advertised MSS to fit the path MTU.
pub fn clamp_mss(announced: u16, mtu: usize) -> u16 {
    announced.min(mss_for_mtu(mtu))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(protocol: u8, payload: &[u8], flags_offset: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 20];
        buf[0] = 0x45; // version 4, IHL 5
        let total = 20 + payload.len() as u16;
        buf[2..4].copy_from_slice(&total.to_be_bytes());
        buf[6..8].copy_from_slice(&flags_offset.to_be_bytes());
        buf[9] = protocol;
        buf[12..16].copy_from_slice(&[10, 0, 0, 2]);
        buf[16..20].copy_from_slice(&[10, 0, 0, 1]);
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn parses_a_valid_tcp_packet() {
        let buf = packet(PROTO_TCP, &[0u8; 8], 0);
        let header = parse_ipv4(&buf).unwrap();
        assert_eq!(header.header_len, 20);
        assert_eq!(header.total_len, 28);
        assert_eq!(header.protocol, PROTO_TCP);
        assert_eq!(header.src, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(header.dst, Ipv4Addr::new(10, 0, 0, 1));
        assert!(!header.fragmented);
        assert_eq!(header.payload(&buf).len(), 8);
    }

    #[test]
    fn rejects_short_and_wrong_version() {
        assert!(parse_ipv4(&[]).is_none());
        assert!(parse_ipv4(&[0u8; 19]).is_none());
        let mut buf = packet(PROTO_TCP, &[], 0);
        buf[0] = 0x65; // version 6
        assert!(parse_ipv4(&buf).is_none());
    }

    #[test]
    fn rejects_invalid_ihl_and_total_length() {
        let mut buf = packet(PROTO_TCP, &[], 0);
        buf[0] = 0x44; // IHL 4
        assert!(parse_ipv4(&buf).is_none());

        let mut buf = packet(PROTO_TCP, &[], 0);
        buf[2..4].copy_from_slice(&10u16.to_be_bytes()); // total_len < header
        assert!(parse_ipv4(&buf).is_none());

        let buf = packet(PROTO_TCP, &[0u8; 8], 0);
        let mut truncated = buf.clone();
        truncated.truncate(24); // declares 28 bytes, only 24 present
        assert!(parse_ipv4(&truncated).is_none());
    }

    #[test]
    fn detects_fragmentation() {
        let mf = packet(PROTO_UDP, &[0u8; 4], 0x2000); // MF set
        assert!(parse_ipv4(&mf).unwrap().fragmented);

        let offset = packet(PROTO_UDP, &[0u8; 4], 0x0001); // offset 1
        assert!(parse_ipv4(&offset).unwrap().fragmented);

        let last = packet(PROTO_UDP, &[0u8; 4], 0x2000);
        assert!(parse_ipv4(&last).unwrap().fragmented);
    }

    #[test]
    fn mss_clamping() {
        assert_eq!(mss_for_mtu(1500), 1460);
        assert_eq!(mss_for_mtu(1400), 1360);
        assert_eq!(mss_for_mtu(400), 536); // clamped to the minimum
        assert_eq!(clamp_mss(1460, 1400), 1360);
        assert_eq!(clamp_mss(1200, 1400), 1200);
    }
}
