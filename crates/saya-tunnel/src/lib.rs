//! TUN data path: userspace DNS interception, fake-IP mapping, the flow table
//! and the `smoltcp`-based TCP/IP engine (`runtime`).
//!
//! `runtime::TunnelEngine` glues raw IPv4 packets from a `TunDevice` to Tor's
//! SOCKS5 proxy; the Wintun adapter and the route/DNS guard live in
//! `saya-platform`, and `saya-daemon` wires everything together.

#![forbid(unsafe_code)]

pub mod dns;
pub mod fakeip;
pub mod flow;
pub mod packet;
pub mod policy;
pub mod relay;
pub mod runtime;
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
pub use policy::{
    file_name_from_path, normalize_path, FlowProcess, PolicyDecision, PolicyEngine, RuleMatch,
};
pub use relay::{
    open_host_tunnel, open_host_tunnel_isolated, open_tunnel, relay_tcp, resolve_target,
    DEFAULT_RELAY_IDLE,
};
pub use runtime::{
    open_direct_tunnel, run_tunnel, run_tunnel_with_options, run_tunnel_with_port, FlowOwnerLookup,
    PlatformOwnerLookup, RuleEventSink, RuleMatchEvent, TunnelConfig, TunnelEngine, TunnelStats,
    DEFAULT_PENDING_LIMIT, DEFAULT_READ_TIMEOUT, DEFAULT_SOCKET_RX_BUFFER,
    DEFAULT_SOCKET_TX_BUFFER, STACK_DNS_ADDRESS, STACK_IPV4_ADDRESS, STACK_IPV4_PREFIX,
};
pub use udp::{handle_udp, is_icmp, UdpAction, DNS_PORT, TUN_LOCAL_ADDRESS};

/// MTU used for the Saya TUN adapter (fits inside typical Tor/MSS overhead).
pub const TUN_MTU: usize = 1400;
