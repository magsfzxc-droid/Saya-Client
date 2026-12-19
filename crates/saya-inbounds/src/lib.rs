//! Inbound VPN protocols (WireGuard, Shadowsocks) forwarding traffic through Tor.
//!
//! Implemented in milestone M5. Secrets live in `%SAYA_HOME%\state\inbounds.json`
//! (file ACL is restricted; DPAPI encryption arrives in M6).

#![forbid(unsafe_code)]

pub mod secrets;
pub mod shadowsocks;
pub mod wireguard;

pub use secrets::{generate_password, load_or_create_secrets, InboundSecrets};
pub use shadowsocks::{
    parse_target, shadowsocks_profile_json, shadowsocks_uri, ShadowsocksInbound, ShadowsocksStatus,
    SsError, Target, DEFAULT_MAX_CONNECTIONS, UDP_ASSOCIATE_SUPPORTED,
};
pub use wireguard::{
    decode_key, wireguard_client_config, WgError, WgStatusSink, WireguardInbound, WireguardKeys,
    WireguardStatus, MAX_PEERS, WG_CLIENT_IPV4, WG_SERVER_DNS,
};
