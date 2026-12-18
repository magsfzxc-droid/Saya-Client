//! Detection of an already-running local VPN/proxy client (Clash, v2ray,
//! sing-box, ...) used as a fallback upstream when direct Tor is blocked.

use std::time::Duration;

use saya_core::LOCAL_PROXY_PORTS;

use crate::http::{https_get_via_http_proxy, https_get_via_socks};
use crate::ports::{local_port_is_open, port_is_open};

const PROBE_MAX_BODY: usize = 256 * 1024;

/// Probe whether `port` on `127.0.0.1` acts as a working proxy.
///
/// Tries SOCKS5 first, then HTTP CONNECT, against two HTTPS targets. Returns
/// `"socks5"` or `"http"` for the first working combination.
pub fn probe_proxy_type(port: u16, timeout: Duration) -> Option<&'static str> {
    let targets = [
        ("api.ipify.org", "/?format=json"),
        ("www.google.com", "/generate_204"),
    ];
    for kind in ["socks5", "http"] {
        for (host, path) in targets {
            let status = if kind == "socks5" {
                https_get_via_socks(port, host, path, timeout, PROBE_MAX_BODY).map(|r| r.status)
            } else {
                https_get_via_http_proxy(port, host, path, timeout, PROBE_MAX_BODY)
                    .map(|r| r.status)
            };
            if let Ok(status) = status {
                if (200..400).contains(&status) {
                    return Some(kind);
                }
            }
        }
    }
    None
}

/// Detect a working local proxy among typical client ports.
///
/// Returns an upstream URL such as `socks5://127.0.0.1:7890` or
/// `http://127.0.0.1:8080`. Ports in `exclude` are skipped.
pub fn detect_working_local_proxy(
    ports: Option<&[u16]>,
    timeout: Duration,
    exclude: &[u16],
) -> Option<String> {
    let default_ports;
    let list: &[u16] = match ports {
        Some(list) => list,
        None => {
            default_ports = LOCAL_PROXY_PORTS;
            &default_ports
        }
    };
    for &port in list {
        if port == 0 || exclude.contains(&port) {
            continue;
        }
        if !local_port_is_open(port, Duration::from_millis(200)) {
            continue;
        }
        if let Some(kind) = probe_proxy_type(port, timeout) {
            return Some(format!("{kind}://127.0.0.1:{port}"));
        }
    }
    None
}

/// Whether a local proxy port responds to a TCP connect.
pub fn proxy_port_open(port: u16) -> bool {
    port_is_open(port, "127.0.0.1", Duration::from_millis(200))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn skipped_ports_and_closed_ports_are_not_detected() {
        // Reserve a port, then drop the listener so nothing is listening on it.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let closed = listener.local_addr().unwrap().port();
        drop(listener);
        assert_eq!(
            detect_working_local_proxy(Some(&[closed]), Duration::from_millis(100), &[]),
            None
        );
        // Excluded open port is skipped before any probing.
        let held = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let open = held.local_addr().unwrap().port();
        assert!(proxy_port_open(open));
        assert_eq!(
            detect_working_local_proxy(Some(&[open]), Duration::from_millis(100), &[open]),
            None
        );
        // An open plain TCP listener that never answers SOCKS5/HTTP is not a proxy.
        assert_eq!(probe_proxy_type(open, Duration::from_millis(150)), None);
    }
}
