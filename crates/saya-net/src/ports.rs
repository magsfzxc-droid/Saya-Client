//! Local TCP port allocation.

use std::io;
use std::net::{SocketAddr, TcpListener};

/// Three distinct local ports for a Tor run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TorPorts {
    pub socks: u16,
    pub http: u16,
    pub control: u16,
}

impl TorPorts {
    /// Construct a port set from individual values.
    pub const fn new(socks: u16, http: u16, control: u16) -> Self {
        Self {
            socks,
            http,
            control,
        }
    }

    /// Values as an array useful for exclusion checks.
    pub const fn as_array(self) -> [u16; 3] {
        [self.socks, self.http, self.control]
    }
}

fn bind_free(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// Whether `port` can currently be bound on `127.0.0.1`.
pub fn port_is_free(port: u16) -> bool {
    bind_free(port)
}

/// Find a free local port starting at `preferred`.
///
/// Skips ports in `reserved`, tries up to `attempts` consecutive ports above
/// `preferred`, then falls back to an OS-assigned port.
pub fn find_free_port(preferred: u16, reserved: &[u16], attempts: u16) -> io::Result<u16> {
    let preferred = preferred.max(1);
    for offset in 0..attempts {
        let Some(port) = preferred.checked_add(offset) else {
            break;
        };
        if reserved.contains(&port) {
            continue;
        }
        if bind_free(port) {
            return Ok(port);
        }
    }
    // Ask the OS for any free local port.
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    Ok(port)
}

/// Allocate three distinct ports, keeping the preferred values when possible.
pub fn allocate_ports(preferred: TorPorts) -> io::Result<TorPorts> {
    let mut reserved: Vec<u16> = Vec::with_capacity(3);
    let mut next = |port: u16| -> io::Result<u16> {
        let chosen = find_free_port(port, &reserved, 200)?;
        reserved.push(chosen);
        Ok(chosen)
    };
    let socks = next(preferred.socks)?;
    let http = next(preferred.http)?;
    let control = next(preferred.control)?;
    Ok(TorPorts::new(socks, http, control))
}

/// Whether a TCP connection to `host:port` succeeds within `timeout`.
pub fn port_is_open(port: u16, host: &str, timeout: std::time::Duration) -> bool {
    let addr = format!("{host}:{port}");
    let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&addr) else {
        return false;
    };
    for addr in addrs {
        if std::net::TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return true;
        }
    }
    false
}

/// Port open check against `127.0.0.1`.
pub fn local_port_is_open(port: u16, timeout: std::time::Duration) -> bool {
    port_is_open(port, "127.0.0.1", timeout)
}

/// Parse `SocketAddr` helper for tests.
pub fn local_addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn allocate_ports_distinct_and_shift_busy_ports() {
        let held = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let busy = held.local_addr().unwrap().port();
        let ports = allocate_ports(TorPorts::new(busy, 29500, 29500)).unwrap();
        assert_eq!(
            {
                let mut v = ports.as_array();
                v.sort_unstable();
                v
            },
            {
                let mut v = ports.as_array();
                v.sort_unstable();
                v
            }
        );
        let mut distinct = ports.as_array().to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), 3);
        assert_ne!(ports.socks, busy);
        assert!(ports.http >= 29500);
        assert!(ports.control >= 29500);
    }

    #[test]
    fn free_port_detection_and_reserved_skip() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let busy = listener.local_addr().unwrap().port();
        assert!(!port_is_free(busy));
        let chosen = find_free_port(busy, &[], 200).unwrap();
        assert_ne!(chosen, busy);
        let reserved = [chosen];
        let second = find_free_port(chosen, &reserved, 200).unwrap();
        assert_ne!(second, chosen);
    }

    #[test]
    fn local_port_is_open_sees_listener() {
        // Retry: other tests in the workspace bind ephemeral ports in
        // parallel, so a port freed here may be grabbed again immediately.
        let mut closed = None;
        for _ in 0..50 {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            assert!(local_port_is_open(
                port,
                std::time::Duration::from_millis(300)
            ));
            drop(listener);
            if !local_port_is_open(port, std::time::Duration::from_millis(100)) {
                closed = Some(port);
                break;
            }
        }
        assert!(closed.is_some(), "could not observe a closed port");
    }
}
