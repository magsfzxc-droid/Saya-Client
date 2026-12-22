//! TCP egress through the Tor SOCKS5 proxy and a bidirectional relay.
//!
//! When the destination address is a fake IP, the original hostname is sent to
//! Tor with `ATYP=DOMAIN` so name resolution happens at the exit node (no DNS
//! leaks). The relay performs proper half-closes (FIN in each direction) and
//! drops idle connections.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crate::fakeip::FakeIpTable;

/// Number of SOCKS5 isolation groups used for parallel Tor circuits.
const TOR_ISOLATION_GROUPS: u64 = 4;
static TOR_ISOLATION_NEXT: AtomicU64 = AtomicU64::new(0);

fn next_isolation_credentials() -> (&'static str, &'static str) {
    const CREDENTIALS: [(&str, &str); TOR_ISOLATION_GROUPS as usize] = [
        ("saya-0", "saya"),
        ("saya-1", "saya"),
        ("saya-2", "saya"),
        ("saya-3", "saya"),
    ];
    let index =
        (TOR_ISOLATION_NEXT.fetch_add(1, Ordering::Relaxed) % TOR_ISOLATION_GROUPS) as usize;
    CREDENTIALS[index]
}

/// Default idle timeout for a relayed connection.
pub const DEFAULT_RELAY_IDLE: Duration = Duration::from_secs(120);

/// Resolve the SOCKS5 destination for a packet.
///
/// Fake IPs are mapped back to their hostname; anything else is sent as a
/// literal IP address.
pub fn resolve_target(table: &FakeIpTable, now: f64, dst: IpAddr, port: u16) -> (String, u16) {
    if let IpAddr::V4(v4) = dst {
        if let Some(host) = table.lookup(v4, now) {
            return (host.to_owned(), port);
        }
    }
    (dst.to_string(), port)
}

/// Open a TCP stream to `dst:port` through the local Tor SOCKS5 proxy.
pub fn open_tunnel(
    proxy_port: u16,
    table: &FakeIpTable,
    now: f64,
    dst: IpAddr,
    port: u16,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let (host, port) = resolve_target(table, now, dst, port);
    open_host_tunnel(proxy_port, &host, port, timeout)
}

/// Same as [`open_tunnel`] but for an already resolved hostname or literal IP.
///
/// Hostnames are sent to Tor with `ATYP=DOMAIN` so resolution happens at the
/// exit node.
pub fn open_host_tunnel(
    proxy_port: u16,
    dest_host: &str,
    dest_port: u16,
    timeout: Duration,
) -> io::Result<TcpStream> {
    open_host_tunnel_isolated(proxy_port, dest_host, dest_port, timeout, false)
}

/// Like [`open_host_tunnel`], but when `isolated` is set rotates SOCKS5
/// credentials across a few groups so Tor (`IsolateSOCKSAuth`) spreads new
/// flows over several circuits instead of one shared circuit.
pub fn open_host_tunnel_isolated(
    proxy_port: u16,
    dest_host: &str,
    dest_port: u16,
    timeout: Duration,
    isolated: bool,
) -> io::Result<TcpStream> {
    let auth = isolated.then(next_isolation_credentials);
    saya_net::socks5_connect_with_auth("127.0.0.1", proxy_port, dest_host, dest_port, timeout, auth)
        .map_err(|err| io::Error::other(err.to_string()))
}

/// Relay bytes between two connected sockets until both directions close.
pub fn relay_tcp(client: TcpStream, upstream: TcpStream, idle: Duration) -> io::Result<()> {
    let client_read = client.try_clone()?;
    let upstream_write = upstream.try_clone()?;
    let upstream_read = upstream.try_clone()?;
    let client_write = client.try_clone()?;

    set_idle(&client_read, idle);
    set_idle(&upstream_read, idle);

    let upward = thread::spawn(move || pump(client_read, upstream_write));
    pump(upstream_read, client_write);
    let _ = upward.join();
    Ok(())
}

fn set_idle(stream: &TcpStream, idle: Duration) {
    if !idle.is_zero() {
        let _ = stream.set_read_timeout(Some(idle));
    }
}

/// Copy `reader` to `writer` until EOF, an idle timeout or an error, then
/// half-close `writer` so the peer observes the end of the stream.
fn pump(mut reader: TcpStream, mut writer: TcpStream) {
    let mut buffer = [0u8; 16 * 1024];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_all(&buffer[..n]).is_err() {
                    break;
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    let _ = writer.shutdown(Shutdown::Write);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    /// A tiny echo server: copies everything back until the client closes.
    fn spawn_echo() -> std::net::SocketAddr {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut read = stream.try_clone().unwrap();
                let _ = io::copy(&mut read, &mut stream);
            }
        });
        addr
    }

    /// Create a connected pair `(guest_client, guest_server)` over loopback.
    fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn resolve_target_prefers_hostname_for_fake_ip() {
        let mut table = FakeIpTable::default();
        let ip = table.assign("example.com", 0.0);
        let (host, port) = resolve_target(&table, 1.0, IpAddr::V4(ip), 443);
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);
        // Non-fake IP stays literal.
        let (host, _) = resolve_target(&table, 1.0, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80);
        assert_eq!(host, "1.1.1.1");
        // Expired mapping falls back to the literal address.
        let (host, _) = resolve_target(&table, 1000.0, IpAddr::V4(ip), 80);
        assert_eq!(host, ip.to_string());
    }

    #[test]
    fn relay_forwards_data_and_half_closes() {
        let echo = spawn_echo();
        let (mut guest_client, guest_server) = loopback_pair();
        let upstream = TcpStream::connect(echo).unwrap();

        let relay = thread::spawn(move || {
            relay_tcp(guest_server, upstream, DEFAULT_RELAY_IDLE).unwrap();
        });

        guest_client.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        guest_client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");

        // Half-close: shutting down the write side must propagate and the relay
        // must eventually close our read side too.
        guest_client.shutdown(Shutdown::Write).unwrap();
        let mut tail = Vec::new();
        guest_client.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());

        relay.join().unwrap();
    }

    #[test]
    fn relay_handles_large_transfer() {
        let echo = spawn_echo();
        let (mut guest_client, guest_server) = loopback_pair();
        let upstream = TcpStream::connect(echo).unwrap();
        let relay = thread::spawn(move || {
            relay_tcp(guest_server, upstream, DEFAULT_RELAY_IDLE).unwrap();
        });

        let payload = vec![0xABu8; 200 * 1024];
        let writer_payload = payload.clone();
        let mut writer = guest_client.try_clone().unwrap();
        let writer_thread = thread::spawn(move || {
            writer.write_all(&writer_payload).unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
        });

        let mut received = Vec::new();
        guest_client.read_to_end(&mut received).unwrap();
        writer_thread.join().unwrap();
        assert_eq!(received, payload);
        relay.join().unwrap();
    }

    #[test]
    fn open_tunnel_reports_socks_failure() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            let _ = sock.read_exact(&mut greet);
            let _ = sock.write_all(&[5, 0]);
            let mut buf = [0u8; 260];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
        });
        let table = FakeIpTable::default();
        let err = open_tunnel(
            port,
            &table,
            0.0,
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            80,
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(err.to_string().contains("connection refused"), "{err}");
        handle.join().unwrap();
    }

    #[test]
    fn open_tunnel_success_through_mock_socks() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).unwrap();
            sock.write_all(&[5, 0]).unwrap();
            let mut head = [0u8; 4];
            sock.read_exact(&mut head).unwrap();
            assert_eq!(head[3], 3, "expected ATYP=DOMAIN for fake IP");
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).unwrap();
            let mut host = vec![0u8; len[0] as usize];
            sock.read_exact(&mut host).unwrap();
            assert_eq!(host, b"example.com");
            let mut port_bytes = [0u8; 2];
            sock.read_exact(&mut port_bytes).unwrap();
            let _ = sock.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80]);
            let _ = sock.write_all(b"ok");
        });

        let mut table = FakeIpTable::default();
        let ip = table.assign("example.com", 0.0);
        let mut stream = open_tunnel(
            port,
            &table,
            1.0,
            IpAddr::V4(ip),
            443,
            Duration::from_secs(2),
        )
        .unwrap();
        let mut data = [0u8; 2];
        stream.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"ok");
        handle.join().unwrap();
    }
}
