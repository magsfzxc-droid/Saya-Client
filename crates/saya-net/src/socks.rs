//! Minimal SOCKS5 client with remote DNS resolution (ATYP=DOMAIN).

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::time::Duration;

use crate::error::NetError;
use crate::http::connect_tcp;

fn recv_exact(stream: &mut TcpStream, n: usize) -> Result<Vec<u8>, NetError> {
    let mut buf = vec![0u8; n];
    stream
        .read_exact(&mut buf)
        .map_err(|e| NetError::Socks(format!("proxy closed connection: {e}")))?;
    Ok(buf)
}

fn reply_error(code: u8) -> NetError {
    let meaning = match code {
        1 => "general SOCKS server failure",
        2 => "connection not allowed by ruleset",
        3 => "network unreachable",
        4 => "host unreachable",
        5 => "connection refused",
        6 => "TTL expired",
        7 => "command not supported",
        8 => "address type not supported",
        _ => "unknown error",
    };
    NetError::Socks(format!("proxy returned error {code} ({meaning})"))
}

/// Parse a SOCKS5 CONNECT reply header (version, rep, reserved, atyp).
///
/// Returns the address type on success or an error describing the status byte.
pub fn parse_connect_reply(head: &[u8]) -> Result<u8, NetError> {
    if head.len() < 4 {
        return Err(NetError::Socks("truncated SOCKS5 reply".into()));
    }
    if head[0] != 5 {
        return Err(NetError::Socks(format!(
            "unexpected SOCKS5 version {}",
            head[0]
        )));
    }
    if head[1] != 0 {
        return Err(reply_error(head[1]));
    }
    Ok(head[3])
}

/// Length of the address payload (excluding ATYP) for a given address type.
/// `None` means domain length byte is needed.
pub fn reply_address_tail(atyp: u8) -> Option<usize> {
    match atyp {
        1 => Some(4 + 2),
        4 => Some(16 + 2),
        _ => None,
    }
}

/// Open a TCP connection to `dest_host:dest_port` through a SOCKS5 proxy.
///
/// Hostnames are always sent as ATYP=DOMAIN so that DNS is resolved by the
/// proxy (Tor) rather than locally.
pub fn socks5_connect(
    proxy_host: &str,
    proxy_port: u16,
    dest_host: &str,
    dest_port: u16,
    timeout: Duration,
) -> Result<TcpStream, NetError> {
    socks5_connect_with_auth(proxy_host, proxy_port, dest_host, dest_port, timeout, None)
}

/// Like [`socks5_connect`], optionally authenticating with SOCKS5
/// username/password (RFC 1929).
///
/// Tor accepts any credentials when `IsolateSOCKSAuth` is enabled and uses
/// them to place streams on separate circuits. Sending a username/password
/// therefore gives the caller circuit isolation without extra Tor processes.
pub fn socks5_connect_with_auth(
    proxy_host: &str,
    proxy_port: u16,
    dest_host: &str,
    dest_port: u16,
    timeout: Duration,
    auth: Option<(&str, &str)>,
) -> Result<TcpStream, NetError> {
    let mut stream = connect_tcp(proxy_host, proxy_port, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    // Greeting: version 5, one method. With credentials, offer only
    // username/password so Tor cannot silently fall back to a shared circuit.
    if let Some((user, pass)) = auth {
        if user.is_empty() || user.len() > 255 || pass.len() > 255 {
            return Err(NetError::Socks(
                "invalid SOCKS5 username/password length".into(),
            ));
        }
        stream.write_all(&[5, 1, 2])?;
        let greeting = recv_exact(&mut stream, 2)?;
        if greeting != [5, 2] {
            return Err(NetError::Socks(format!(
                "proxy rejected username/password method (reply {:?})",
                greeting
            )));
        }
        let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
        auth_req.push(1);
        auth_req.push(user.len() as u8);
        auth_req.extend_from_slice(user.as_bytes());
        auth_req.push(pass.len() as u8);
        auth_req.extend_from_slice(pass.as_bytes());
        stream.write_all(&auth_req)?;
        let auth_reply = recv_exact(&mut stream, 2)?;
        if auth_reply != [1, 0] {
            return Err(NetError::Socks(format!(
                "SOCKS5 authentication failed (reply {:?})",
                auth_reply
            )));
        }
    } else {
        stream.write_all(&[5, 1, 0])?;
        let greeting = recv_exact(&mut stream, 2)?;
        if greeting != [5, 0] {
            return Err(NetError::Socks(format!(
                "proxy rejected unauthenticated method (reply {:?})",
                greeting
            )));
        }
    }

    // CONNECT request.
    let mut request = vec![5, 1, 0];
    match dest_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let host = dest_host.trim_end_matches('.');
            if host.is_empty() || !host.is_ascii() {
                return Err(NetError::Socks(format!(
                    "unsupported destination host: {dest_host}"
                )));
            }
            if host.len() > 255 {
                return Err(NetError::Socks("destination host name too long".into()));
            }
            request.push(3);
            request.push(host.len() as u8);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&dest_port.to_be_bytes());
    stream.write_all(&request)?;

    let head = recv_exact(&mut stream, 4)?;
    let atyp = parse_connect_reply(&head)?;
    match atyp {
        1 | 4 => {
            let tail = reply_address_tail(atyp).expect("known address type");
            recv_exact(&mut stream, tail)?;
        }
        3 => {
            let len = recv_exact(&mut stream, 1)?[0] as usize;
            recv_exact(&mut stream, len + 2)?;
        }
        other => {
            return Err(NetError::Socks(format!(
                "unknown address type {other} in SOCKS5 reply"
            )));
        }
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn parse_connect_reply_handles_success_and_errors() {
        assert_eq!(parse_connect_reply(&[5, 0, 0, 1]).unwrap(), 1);
        assert_eq!(parse_connect_reply(&[5, 0, 0, 4]).unwrap(), 4);
        let err = parse_connect_reply(&[5, 5, 0, 1]).unwrap_err().to_string();
        assert!(err.contains("connection refused"), "{err}");
        assert!(parse_connect_reply(&[4, 0, 0, 1]).is_err());
        assert!(parse_connect_reply(&[5, 0]).is_err());
        assert_eq!(reply_address_tail(1), Some(6));
        assert_eq!(reply_address_tail(4), Some(18));
        assert_eq!(reply_address_tail(3), None);
    }

    #[test]
    fn socks5_connect_negotiates_domain_and_reads_ipv4_reply() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [5, 1, 0]);
            sock.write_all(&[5, 0]).unwrap();
            let mut head = [0u8; 4];
            sock.read_exact(&mut head).unwrap();
            assert_eq!(&head[..4], &[5, 1, 0, 3]);
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).unwrap();
            let mut host = vec![0u8; len[0] as usize];
            sock.read_exact(&mut host).unwrap();
            assert_eq!(host, b"example.com");
            let mut port_bytes = [0u8; 2];
            sock.read_exact(&mut port_bytes).unwrap();
            assert_eq!(u16::from_be_bytes(port_bytes), 443);
            sock.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x23, 0x28])
                .unwrap();
            sock.write_all(b"hello").unwrap();
        });

        let mut client = socks5_connect(
            "127.0.0.1",
            port,
            "example.com",
            443,
            Duration::from_secs(2),
        )
        .unwrap();
        let mut data = [0u8; 5];
        client.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"hello");
        handle.join().unwrap();
    }

    #[test]
    fn socks5_connect_with_auth_negotiates_credentials() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [5, 1, 2]);
            sock.write_all(&[5, 2]).unwrap();
            let mut auth = [0u8; 5];
            sock.read_exact(&mut auth).unwrap();
            assert_eq!(auth, [1, 1, b'u', 1, b'p']);
            sock.write_all(&[1, 0]).unwrap();
            let mut head = [0u8; 4];
            sock.read_exact(&mut head).unwrap();
            assert_eq!(&head[..4], &[5, 1, 0, 1]);
            let mut tail = [0u8; 6];
            sock.read_exact(&mut tail).unwrap();
            sock.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80]).unwrap();
            sock.write_all(b"ok").unwrap();
        });

        let mut client = socks5_connect_with_auth(
            "127.0.0.1",
            port,
            "1.2.3.4",
            80,
            Duration::from_secs(2),
            Some(("u", "p")),
        )
        .unwrap();
        let mut data = [0u8; 2];
        client.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"ok");
        handle.join().unwrap();
    }

    #[test]
    fn socks5_connect_reports_connect_failure() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).unwrap();
            sock.write_all(&[5, 0]).unwrap();
            let mut buf = [0u8; 260];
            let _ = sock.read(&mut buf).unwrap();
            sock.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        let err = socks5_connect("127.0.0.1", port, "1.2.3.4", 80, Duration::from_secs(2))
            .unwrap_err()
            .to_string();
        assert!(err.contains("connection refused"), "{err}");
        handle.join().unwrap();
    }
}
