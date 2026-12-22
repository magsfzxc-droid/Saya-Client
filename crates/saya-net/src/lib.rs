//! Network helpers: SOCKS5/HTTP clients, port allocation, exit IP checks and
//! Moat API client.

#![forbid(unsafe_code)]

pub mod check;
pub mod error;
pub mod http;
pub mod local_proxy;
pub mod moat;
pub mod ports;
pub mod socks;

pub use check::{check_exit, extract_ipv4, parse_check_tor, ExitInfo};
pub use error::NetError;
pub use http::{
    direct_download, direct_get, http_request_direct, https_get_via_http_proxy,
    https_get_via_socks, https_request_via_http_proxy, https_request_via_socks, DirectResponse,
    HttpResponse, USER_AGENT,
};
pub use local_proxy::{detect_working_local_proxy, probe_proxy_type};
pub use moat::{moat_fetch_bridges, parse_moat_settings, MOAT_BUILTIN_URL, MOAT_SETTINGS_URL};
pub use ports::{
    allocate_ports, find_free_port, local_port_is_open, port_is_free, port_is_open, TorPorts,
};
pub use socks::{parse_connect_reply, socks5_connect, socks5_connect_with_auth};
