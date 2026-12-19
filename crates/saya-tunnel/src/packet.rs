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

/// Internet checksum (RFC 1071) over `data`; already complemented and ready to
/// be stored in a header field. A valid header/carrier summed with its stored
/// checksum yields `0`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut index = 0;
    while index + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[index], data[index + 1]]));
        index += 2;
    }
    if index < data.len() {
        sum += u32::from(data[index]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build an IPv4 packet with a correct header checksum.
pub fn build_ipv4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let total = IPV4_HEADER_LEN + payload.len();
    let mut buf = vec![0u8; IPV4_HEADER_LEN];
    buf[0] = 0x45; // version 4, IHL 5
    buf[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    buf[8] = 64; // TTL
    buf[9] = protocol;
    buf[12..16].copy_from_slice(&src.octets());
    buf[16..20].copy_from_slice(&dst.octets());
    let checksum = internet_checksum(&buf);
    buf[10..12].copy_from_slice(&checksum.to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Build an IPv4/UDP packet with correct IPv4 and UDP checksums.
pub fn build_udp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]); // checksum placeholder
    udp.extend_from_slice(payload);

    let mut pseudo = Vec::with_capacity(12 + udp_len);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(PROTO_UDP);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&udp);
    let mut checksum = internet_checksum(&pseudo);
    if checksum == 0 {
        checksum = 0xFFFF;
    }
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());

    build_ipv4(src, dst, PROTO_UDP, &udp)
}

/// A parsed IPv4/UDP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpPacket {
    /// Parsed IPv4 header.
    pub ip: Ipv4Header,
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Offset of the UDP payload within the packet.
    pub payload_start: usize,
    /// End offset (exclusive) of the UDP payload.
    pub payload_end: usize,
}

impl UdpPacket {
    /// UDP payload slice.
    pub fn payload<'a>(&self, packet: &'a [u8]) -> &'a [u8] {
        &packet[self.payload_start..self.payload_end]
    }
}

/// Parse an IPv4/UDP packet, rejecting fragments and inconsistent lengths.
pub fn parse_udp(packet: &[u8]) -> Option<UdpPacket> {
    let ip = parse_ipv4(packet)?;
    if ip.protocol != PROTO_UDP || ip.fragmented {
        return None;
    }
    let start = ip.header_len;
    if start + 8 > ip.total_len {
        return None;
    }
    let src_port = u16::from_be_bytes([packet[start], packet[start + 1]]);
    let dst_port = u16::from_be_bytes([packet[start + 2], packet[start + 3]]);
    let length = u16::from_be_bytes([packet[start + 4], packet[start + 5]]) as usize;
    if length < 8 || start + length > ip.total_len {
        return None;
    }
    Some(UdpPacket {
        ip,
        src_port,
        dst_port,
        payload_start: start + 8,
        payload_end: start + length,
    })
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

    #[test]
    fn checksum_of_valid_header_is_zero() {
        let buf = build_ipv4(
            Ipv4Addr::new(10, 66, 0, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            PROTO_UDP,
            &[0u8; 8],
        );
        // Summing the header together with its stored checksum must cancel out.
        assert_eq!(internet_checksum(&buf[..IPV4_HEADER_LEN]), 0);
        // Known RFC 1071 example: 00 01 f2 03 f4 f5 f6 f7 -> 0x220d.
        assert_eq!(
            internet_checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            0x220d
        );
        // Odd-length input pads the final byte on the right.
        assert_eq!(internet_checksum(&[0x01]), internet_checksum(&[0x01, 0x00]));
    }

    #[test]
    fn build_ipv4_sets_fields_and_length() {
        let payload = [1u8, 2, 3, 4];
        let buf = build_ipv4(
            Ipv4Addr::new(10, 66, 0, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            PROTO_TCP,
            &payload,
        );
        assert_eq!(buf.len(), IPV4_HEADER_LEN + payload.len());
        let header = parse_ipv4(&buf).unwrap();
        assert_eq!(header.header_len, IPV4_HEADER_LEN);
        assert_eq!(header.total_len, buf.len());
        assert_eq!(header.protocol, PROTO_TCP);
        assert_eq!(header.src, Ipv4Addr::new(10, 66, 0, 1));
        assert_eq!(header.dst, Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(header.payload(&buf), &payload);
        assert_eq!(buf[8], 64); // TTL
    }

    #[test]
    fn build_udp_roundtrips_through_parse_udp() {
        let query = [0xde, 0xad, 0xbe, 0xef, 0x01];
        let buf = build_udp(
            Ipv4Addr::new(10, 66, 0, 1),
            Ipv4Addr::new(10, 66, 0, 53),
            5353,
            53,
            &query,
        );
        let udp = parse_udp(&buf).unwrap();
        assert_eq!(udp.src_port, 5353);
        assert_eq!(udp.dst_port, 53);
        assert_eq!(udp.payload(&buf), &query);
        assert_eq!(udp.ip.protocol, PROTO_UDP);
        // The UDP checksum over the pseudo-header plus datagram is valid.
        let udp_bytes = &buf[IPV4_HEADER_LEN..];
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&udp.ip.src.octets());
        pseudo.extend_from_slice(&udp.ip.dst.octets());
        pseudo.extend_from_slice(&[0, PROTO_UDP]);
        pseudo.extend_from_slice(&(udp_bytes.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(udp_bytes);
        assert_eq!(internet_checksum(&pseudo), 0);
    }

    #[test]
    fn parse_udp_rejects_wrong_protocol_and_truncation() {
        let tcp = packet(PROTO_TCP, &[0u8; 8], 0);
        assert!(parse_udp(&tcp).is_none());

        let mut buf = build_udp(
            Ipv4Addr::new(10, 66, 0, 1),
            Ipv4Addr::new(10, 66, 0, 53),
            5353,
            53,
            &[1, 2, 3, 4],
        );
        // A UDP length longer than the IP payload must be rejected.
        let udp_start = IPV4_HEADER_LEN;
        buf[udp_start + 4..udp_start + 6].copy_from_slice(&999u16.to_be_bytes());
        assert!(parse_udp(&buf).is_none());

        // A UDP length shorter than its header is also invalid.
        let mut buf = build_udp(
            Ipv4Addr::new(10, 66, 0, 1),
            Ipv4Addr::new(10, 66, 0, 53),
            5353,
            53,
            &[1, 2, 3, 4],
        );
        buf[udp_start + 4..udp_start + 6].copy_from_slice(&4u16.to_be_bytes());
        assert!(parse_udp(&buf).is_none());
    }

    #[test]
    fn parse_udp_rejects_fragments() {
        let mut buf = build_udp(
            Ipv4Addr::new(10, 66, 0, 1),
            Ipv4Addr::new(10, 66, 0, 53),
            5353,
            53,
            &[1, 2, 3, 4],
        );
        buf[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF set
        assert!(parse_udp(&buf).is_none());
    }
}
