//! IP-layer UDP interception for DNS.
//!
//! Every UDP datagram that leaves the TUN adapter goes through
//! [`handle_udp`]. Only plain DNS (destination port 53) is answered locally
//! with a fake IP; everything else (QUIC, mDNS, NTP, …) is dropped so it cannot
//! leak around the tunnel. TCP-based DNS is handled by the regular TCP relay.
//!
//! ICMP is not tunnelled at all: echo requests are dropped by the caller, so
//! `ping` simply times out instead of revealing the real route.

use std::net::Ipv4Addr;

use crate::dns;
use crate::fakeip::FakeIpTable;
use crate::packet::{build_udp, parse_udp};

/// UDP port reserved for DNS.
pub const DNS_PORT: u16 = 53;

/// What to do with a UDP packet read from the TUN device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpAction {
    /// Nothing to send back; the datagram is discarded.
    Drop,
    /// Write this IPv4 packet back to the TUN device.
    Reply(Vec<u8>),
}

/// Handle one outbound UDP packet.
///
/// DNS queries are answered with a fake IP allocated from `table`; the reply is
/// a complete IPv4/UDP packet addressed back to the querying client. Any other
/// UDP traffic is dropped.
pub fn handle_udp(packet: &[u8], table: &mut FakeIpTable, now: f64, ttl: u32) -> UdpAction {
    let Some(udp) = parse_udp(packet) else {
        return UdpAction::Drop;
    };
    if udp.dst_port != DNS_PORT {
        return UdpAction::Drop;
    }
    let Some(reply) = dns::respond(udp.payload(packet), table, now, ttl) else {
        return UdpAction::Drop;
    };
    // Swap the endpoints: the queried server answers the client.
    UdpAction::Reply(build_udp(
        udp.ip.dst,
        udp.ip.src,
        udp.dst_port,
        udp.src_port,
        &reply,
    ))
}

/// Whether a packet is an ICMP message (documented as untunnelled).
pub fn is_icmp(packet: &[u8]) -> bool {
    crate::packet::parse_ipv4(packet)
        .map(|ip| ip.protocol == crate::packet::PROTO_ICMP)
        .unwrap_or(false)
}

/// Client address used by the adapter itself.
pub const TUN_LOCAL_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{CLASS_IN, TYPE_A};
    use crate::packet::{parse_ipv4, PROTO_ICMP, PROTO_UDP};

    fn query_bytes(name: &str) -> Vec<u8> {
        let mut msg = vec![0xAB, 0xCD, 0x01, 0x00];
        msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        msg.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&TYPE_A.to_be_bytes());
        msg.extend_from_slice(&CLASS_IN.to_be_bytes());
        msg
    }

    #[test]
    fn dns_query_gets_a_fake_ip_answer() {
        let client = Ipv4Addr::new(10, 66, 0, 2);
        let server = Ipv4Addr::new(10, 66, 0, 53);
        let query = query_bytes("example.com");
        let packet = build_udp(client, server, 50000, DNS_PORT, &query);

        let mut table = FakeIpTable::default();
        let UdpAction::Reply(reply) = handle_udp(&packet, &mut table, 0.0, 60) else {
            panic!("expected a DNS reply");
        };
        let ip = parse_ipv4(&reply).unwrap();
        assert_eq!(ip.src, server);
        assert_eq!(ip.dst, client);
        assert_eq!(ip.protocol, PROTO_UDP);

        let udp = parse_udp(&reply).unwrap();
        assert_eq!(udp.src_port, DNS_PORT);
        assert_eq!(udp.dst_port, 50000);
        // The answer carries the fake IP assigned to the name.
        let assigned = table.assign("example.com", 0.0);
        let payload = udp.payload(&reply);
        assert_eq!(&payload[payload.len() - 4..], &assigned.octets()[..]);
    }

    #[test]
    fn non_dns_udp_is_dropped() {
        let packet = build_udp(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            50000,
            443,
            &[0u8; 16],
        );
        let mut table = FakeIpTable::default();
        assert_eq!(handle_udp(&packet, &mut table, 0.0, 60), UdpAction::Drop);
    }

    #[test]
    fn malformed_dns_is_dropped() {
        let packet = build_udp(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(10, 66, 0, 53),
            50000,
            DNS_PORT,
            &[0xAB, 0xCD, 0x01],
        );
        let mut table = FakeIpTable::default();
        assert_eq!(handle_udp(&packet, &mut table, 0.0, 60), UdpAction::Drop);
    }

    #[test]
    fn tcp_packet_is_not_a_udp_packet() {
        let mut packet = build_udp(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(10, 66, 0, 53),
            50000,
            DNS_PORT,
            &query_bytes("example.com"),
        );
        packet[9] = crate::packet::PROTO_TCP;
        let mut table = FakeIpTable::default();
        assert_eq!(handle_udp(&packet, &mut table, 0.0, 60), UdpAction::Drop);
    }

    #[test]
    fn icmp_is_recognised_for_documentation() {
        let icmp = crate::packet::build_ipv4(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(8, 8, 8, 8),
            PROTO_ICMP,
            &[8, 0, 0, 0, 0, 1, 0, 1],
        );
        assert!(is_icmp(&icmp));
        assert!(!is_icmp(&build_udp(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(10, 66, 0, 53),
            1,
            DNS_PORT,
            &[0u8; 4],
        )));
        assert!(!is_icmp(&[]));
    }

    #[test]
    fn local_address_is_inside_the_adapter_subnet() {
        assert!(!crate::fakeip::is_fake_ip(TUN_LOCAL_ADDRESS));
        assert_eq!(TUN_LOCAL_ADDRESS.octets()[..3], [10, 66, 0]);
    }
}
