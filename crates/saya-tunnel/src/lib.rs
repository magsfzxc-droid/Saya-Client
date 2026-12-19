//! TUN data path: userspace DNS interception, fake-IP mapping and the flow
//! table for the TCP/UDP relay.
//!
//! Implemented in milestones M3 and M4. This module holds the pure, testable
//! building blocks; the smoltcp stack, Wintun adapter and route/DNS guard live
//! in `saya-platform` and are wired together by `saya-daemon`.

#![forbid(unsafe_code)]

pub mod dns;
pub mod fakeip;
pub mod flow;
pub mod packet;
pub mod relay;
pub mod udp;

pub use dns::{
    build_address_response, build_empty_response, classify, parse_query, respond, DnsAnswer,
    DnsQuery, CLASS_IN, RCODE_NAME_ERROR, TYPE_A, TYPE_AAAA,
};
pub use fakeip::{
    is_fake_ip, FakeIpTable, DEFAULT_FAKE_IP_CAPACITY, DEFAULT_FAKE_IP_TTL, FAKE_IP_BASE,
    FAKE_IP_PREFIX,
};
pub use flow::{Flow, FlowError, FlowKey, FlowLimits, FlowState, FlowTable, Proto};
pub use packet::{
    build_ipv4, build_udp, clamp_mss, internet_checksum, mss_for_mtu, parse_ipv4, parse_udp,
    Ipv4Header, UdpPacket, IPV4_HEADER_LEN, MAX_MSS, MIN_MSS, PROTO_ICMP, PROTO_TCP, PROTO_UDP,
    TCP_HEADER_LEN,
};
pub use relay::{open_tunnel, relay_tcp, resolve_target, DEFAULT_RELAY_IDLE};
pub use udp::{handle_udp, is_icmp, UdpAction, DNS_PORT, TUN_LOCAL_ADDRESS};

/// MTU used for the Saya TUN adapter (fits inside typical Tor/MSS overhead).
pub const TUN_MTU: usize = 1400;
