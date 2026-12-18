//! HTTP/1.1 over TLS, SOCKS5 and HTTP CONNECT proxies.
//!
//! The implementation is intentionally small: it supports the subset needed
//! by Tor Bundle downloads, exit IP checks and the Moat API (GET/POST, chunked
//! responses, redirects and `Connection: close`). No HTTP/2, compression or
//! cookies are implemented; requests always advertise `Accept-Encoding: identity`.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::error::NetError;
use crate::socks::socks5_connect;

/// User-Agent sent for downloads, API calls and proxy probes.
pub const USER_AGENT: &str = concat!(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ",
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36 Saya/",
    env!("CARGO_PKG_VERSION")
);

/// Parsed HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Result of a direct request, including the final URL after redirects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectResponse {
    pub final_url: String,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[allow(deprecated)] // rustls marks the ring provider deprecated (no PQ), ring is our chosen backend
fn tls_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(
                ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .expect("ring provider supports TLS 1.2/1.3")
                .with_root_certificates(roots)
                .with_no_client_auth(),
            )
        })
        .clone()
}

/// TCP stream or TLS stream over TCP.
pub enum Stream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

/// Connect a TCP stream with a per-connection timeout.
pub fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, NetError> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| NetError::Io(std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, e)))?;
    let mut last_error = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                return Ok(stream);
            }
            Err(err) => last_error = Some(err),
        }
    }
    Err(last_error
        .unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "no resolved addresses",
            )
        })
        .into())
}

/// Perform a TLS client handshake over an existing TCP stream.
pub fn tls_connect(stream: TcpStream, host: &str) -> Result<Stream, NetError> {
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| NetError::Tls(format!("invalid server name: {host}")))?;
    let conn = ClientConnection::new(tls_config(), server_name)
        .map_err(|e| NetError::Tls(e.to_string()))?;
    Ok(Stream::Tls(Box::new(StreamOwned::new(conn, stream))))
}

fn open_direct_stream(
    scheme: &str,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<Stream, NetError> {
    let tcp = connect_tcp(host, port, timeout)?;
    match scheme {
        "https" => tls_connect(tcp, host),
        "http" => Ok(Stream::Plain(tcp)),
        other => Err(NetError::Url(format!("unsupported scheme {other}"))),
    }
}

fn parse_url(url: &str) -> Result<(String, String, u16, String), NetError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| NetError::Url(url.to_owned()))?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => 443u16,
        "http" => 80u16,
        _ => return Err(NetError::Url(format!("unsupported scheme {scheme}"))),
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(NetError::Url(url.to_owned()));
    }
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| NetError::Url(url.to_owned()))?;
        let host = after_bracket[..end].to_owned();
        let tail = &after_bracket[end + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse().map_err(|_| NetError::Url(url.to_owned()))?
        } else {
            default_port
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() {
            (
                h.to_owned(),
                p.parse().map_err(|_| NetError::Url(url.to_owned()))?,
            )
        } else {
            (authority.to_owned(), default_port)
        }
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() {
        return Err(NetError::Url(url.to_owned()));
    }
    Ok((scheme, host, port, path))
}

fn origin_of(url: &str) -> Result<String, NetError> {
    let scheme = url
        .split_once("://")
        .map(|(s, _)| s)
        .ok_or_else(|| NetError::Url(url.to_owned()))?;
    let rest = &url[scheme.len() + 3..];
    let authority = rest.split('/').next().unwrap_or(rest);
    Ok(format!("{scheme}://{authority}"))
}

fn resolve_location(base_url: &str, location: &str) -> Result<String, NetError> {
    let location = location.trim();
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_owned());
    }
    let origin = origin_of(base_url)?;
    if let Some(rest) = location.strip_prefix("//") {
        let scheme = base_url
            .split_once("://")
            .map(|(s, _)| s)
            .unwrap_or("https");
        return Ok(format!("{scheme}://{rest}"));
    }
    if location.starts_with('/') {
        return Ok(format!("{origin}{location}"));
    }
    // Relative path: drop everything after the last '/' of the base path.
    let after_scheme = &base_url[base_url.find("://").map(|i| i + 3).unwrap_or(0)..];
    let path_start = after_scheme.find('/').unwrap_or(after_scheme.len());
    let dir = &after_scheme[..path_start];
    let base_path = &after_scheme[path_start..];
    let base_dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    Ok(format!(
        "{}://{}{}{}",
        base_url
            .split_once("://")
            .map(|(s, _)| s)
            .unwrap_or("https"),
        dir,
        base_dir,
        location
    ))
}

fn host_header(host: &str, port: u16, scheme: &str) -> String {
    let default = if scheme == "https" { 443 } else { 80 };
    if port == default {
        host.to_owned()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Write one HTTP/1.1 request. `headers` must not include Host,
/// User-Agent, Accept-Encoding, Connection or Content-Length.
pub fn write_request<S: Write>(
    stream: &mut S,
    method: &str,
    host_header: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(), NetError> {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {USER_AGENT}\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
    );
    for (name, value) in headers {
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    if !body.is_empty() || method.eq_ignore_ascii_case("POST") || method.eq_ignore_ascii_case("PUT")
    {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()?;
    Ok(())
}

fn read_one<S: Read>(stream: &mut S) -> Result<Option<u8>, NetError> {
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(byte[0])),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
}

/// Read an HTTP response head (status line and headers) without consuming
/// any body bytes that follow it.
pub fn read_http_head<S: Read>(
    stream: &mut S,
) -> Result<(u16, BTreeMap<String, String>), NetError> {
    const MAX_HEAD: usize = 64 * 1024;
    let mut data = Vec::with_capacity(512);
    while let Some(byte) = read_one(stream)? {
        data.push(byte);
        if data.len() >= 4 && data[data.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
        if data.len() >= 2 && data[data.len() - 2..] == *b"\n\n" {
            break;
        }
        if data.len() > MAX_HEAD {
            return Err(NetError::Http("response headers too large".into()));
        }
    }
    if data.is_empty() {
        return Err(NetError::Http("connection closed before response".into()));
    }
    let text = String::from_utf8_lossy(&data);
    let mut lines = text.lines();
    let status_line = lines.next().unwrap_or_default().trim();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let code = parts
        .next()
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| NetError::Http(format!("invalid status line: {status_line}")))?;
    if !version.starts_with("HTTP/") {
        return Err(NetError::Http(format!(
            "invalid status line: {status_line}"
        )));
    }
    let mut headers = BTreeMap::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    Ok((code, headers))
}

fn read_line_bytes<S: Read>(stream: &mut S, max: usize) -> Result<Vec<u8>, NetError> {
    let mut line = Vec::new();
    while let Some(byte) = read_one(stream)? {
        if byte == b'\n' {
            break;
        }
        if byte != b'\r' {
            line.push(byte);
        }
        if line.len() > max {
            return Err(NetError::Http("line too long".into()));
        }
    }
    Ok(line)
}

fn read_exact_body<S: Read>(
    stream: &mut S,
    mut needed: usize,
    out: &mut Vec<u8>,
    max_bytes: usize,
    cancel: &AtomicBool,
    on_chunk: &mut dyn FnMut(usize),
) -> Result<(), NetError> {
    let mut buf = vec![0u8; 64 * 1024];
    while needed > 0 {
        if cancel.load(Ordering::SeqCst) {
            return Err(NetError::Cancelled);
        }
        let want = needed.min(buf.len());
        let n = stream.read(&mut buf[..want])?;
        if n == 0 {
            return Err(NetError::Http("unexpected end of response body".into()));
        }
        if out.len() + n > max_bytes {
            return Err(NetError::Http("response body too large".into()));
        }
        out.extend_from_slice(&buf[..n]);
        needed -= n;
        on_chunk(n);
    }
    Ok(())
}

fn read_chunked_body<S: Read>(
    stream: &mut S,
    out: &mut Vec<u8>,
    max_bytes: usize,
    cancel: &AtomicBool,
    on_chunk: &mut dyn FnMut(usize),
) -> Result<(), NetError> {
    loop {
        let line = read_line_bytes(stream, 1024)?;
        let line = String::from_utf8_lossy(&line);
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| NetError::Http(format!("invalid chunk size: {size_text}")))?;
        if size == 0 {
            // Consume trailers until an empty line.
            loop {
                let trailer = read_line_bytes(stream, 4096)?;
                if trailer.is_empty() {
                    break;
                }
            }
            return Ok(());
        }
        read_exact_body(stream, size, out, max_bytes, cancel, on_chunk)?;
        let mut crlf = [0u8; 2];
        stream
            .read_exact(&mut crlf)
            .map_err(|_| NetError::Http("missing CRLF after chunk".into()))?;
        if crlf != *b"\r\n" {
            return Err(NetError::Http("invalid chunk terminator".into()));
        }
    }
}

fn read_body_streaming<S: Read>(
    stream: &mut S,
    headers: &BTreeMap<String, String>,
    max_bytes: usize,
    cancel: &AtomicBool,
    mut on_chunk: impl FnMut(usize),
) -> Result<Vec<u8>, NetError> {
    let mut out = Vec::new();
    let chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    if chunked {
        read_chunked_body(stream, &mut out, max_bytes, cancel, &mut on_chunk)?;
        return Ok(out);
    }
    if let Some(length) = headers
        .get("content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        if length > max_bytes {
            return Err(NetError::Http("response body too large".into()));
        }
        read_exact_body(stream, length, &mut out, max_bytes, cancel, &mut on_chunk)?;
        return Ok(out);
    }
    // No length: read until EOF.
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err(NetError::Cancelled);
        }
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if out.len() + n > max_bytes {
            return Err(NetError::Http("response body too large".into()));
        }
        out.extend_from_slice(&buf[..n]);
        on_chunk(n);
    }
    Ok(out)
}

fn exchange_with<S: Read + Write>(
    stream: &mut S,
    method: &str,
    host_header: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    max_body: usize,
) -> Result<HttpResponse, NetError> {
    write_request(stream, method, host_header, path, headers, body)?;
    let (status, response_headers) = read_http_head(stream)?;
    let cancel = AtomicBool::new(false);
    let body = read_body_streaming(stream, &response_headers, max_body, &cancel, |_| {})?;
    Ok(HttpResponse {
        status,
        headers: response_headers,
        body,
    })
}

/// Send a request through a SOCKS5 proxy to `host:443` over TLS.
#[allow(clippy::too_many_arguments)]
pub fn https_request_via_socks(
    proxy_port: u16,
    method: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
    max_body: usize,
) -> Result<HttpResponse, NetError> {
    let tcp = socks5_connect("127.0.0.1", proxy_port, host, 443, timeout)?;
    let mut stream = tls_connect(tcp, host)?;
    exchange_with(&mut stream, method, host, path, headers, body, max_body)
}

/// HTTPS GET via a local SOCKS5 proxy.
pub fn https_get_via_socks(
    proxy_port: u16,
    host: &str,
    path: &str,
    timeout: Duration,
    max_body: usize,
) -> Result<HttpResponse, NetError> {
    https_request_via_socks(
        proxy_port,
        "GET",
        host,
        path,
        &[("Accept", "application/json, text/plain, */*")],
        &[],
        timeout,
        max_body,
    )
}

/// Send an HTTP CONNECT request and validate a 2xx response.
pub fn http_connect_tunnel<S: Read + Write>(
    stream: &mut S,
    host: &str,
    port: u16,
) -> Result<(), NetError> {
    let authority = format!("{host}:{port}");
    let req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {USER_AGENT}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let (status, _) = read_http_head(stream)?;
    if !(200..300).contains(&status) {
        return Err(NetError::Http(format!(
            "HTTP proxy rejected CONNECT with status {status}"
        )));
    }
    Ok(())
}

/// Send a request over TLS tunneled through a local HTTP proxy (`CONNECT`).
#[allow(clippy::too_many_arguments)]
pub fn https_request_via_http_proxy(
    proxy_port: u16,
    method: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
    max_body: usize,
) -> Result<HttpResponse, NetError> {
    let mut tcp = connect_tcp("127.0.0.1", proxy_port, timeout)?;
    http_connect_tunnel(&mut tcp, host, 443)?;
    let mut stream = tls_connect(tcp, host)?;
    exchange_with(&mut stream, method, host, path, headers, body, max_body)
}

/// HTTPS GET via a local HTTP proxy.
pub fn https_get_via_http_proxy(
    proxy_port: u16,
    host: &str,
    path: &str,
    timeout: Duration,
    max_body: usize,
) -> Result<HttpResponse, NetError> {
    https_request_via_http_proxy(
        proxy_port,
        "GET",
        host,
        path,
        &[("Accept", "application/json, text/plain, */*")],
        &[],
        timeout,
        max_body,
    )
}

/// Direct HTTP(S) request without proxy (no redirect following).
#[allow(clippy::too_many_arguments)]
pub fn http_request_direct(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
    max_body: usize,
) -> Result<HttpResponse, NetError> {
    let (scheme, host, port, path) = parse_url(url)?;
    let mut stream = open_direct_stream(&scheme, &host, port, timeout)?;
    let host_value = host_header(&host, port, &scheme);
    exchange_with(
        &mut stream,
        method,
        &host_value,
        &path,
        headers,
        body,
        max_body,
    )
}

fn direct_get_loop<F>(
    url: &str,
    timeout: Duration,
    max_bytes: usize,
    cancel: &AtomicBool,
    on_progress: &mut F,
) -> Result<DirectResponse, NetError>
where
    F: FnMut(u64, Option<u64>),
{
    const MAX_REDIRECTS: usize = 8;
    let mut current = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        if cancel.load(Ordering::SeqCst) {
            return Err(NetError::Cancelled);
        }
        let (scheme, host, port, path) = parse_url(&current)?;
        let mut stream = open_direct_stream(&scheme, &host, port, timeout)?;
        let host_value = host_header(&host, port, &scheme);
        write_request(&mut stream, "GET", &host_value, &path, &[], &[])?;
        let (status, headers) = read_http_head(&mut stream)?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = headers.get("location") {
                current = resolve_location(&current, location)?;
                continue;
            }
        }
        on_progress(
            0,
            headers
                .get("content-length")
                .and_then(|v| v.parse::<u64>().ok()),
        );
        let body = read_body_streaming(&mut stream, &headers, max_bytes, cancel, |n| {
            on_progress(
                n as u64,
                headers
                    .get("content-length")
                    .and_then(|v| v.parse::<u64>().ok()),
            );
        })?;
        return Ok(DirectResponse {
            final_url: current,
            status,
            headers,
            body,
        });
    }
    Err(NetError::Http("too many redirects".into()))
}

/// Direct HTTP(S) GET following redirects, with a response size limit.
pub fn direct_get(
    url: &str,
    timeout: Duration,
    max_bytes: usize,
) -> Result<DirectResponse, NetError> {
    let cancel = AtomicBool::new(false);
    direct_get_loop(url, timeout, max_bytes, &cancel, &mut |_, _| {})
}

/// Direct HTTP(S) GET with streaming progress and cancellation.
///
/// `on_progress` receives `(downloaded_bytes, total_bytes_or_unknown)` each
/// time a chunk is read. The callback is called once with `(0, total)` before
/// reading the body.
pub fn direct_download<F>(
    url: &str,
    timeout: Duration,
    max_bytes: usize,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<DirectResponse, NetError>
where
    F: FnMut(u64, Option<u64>),
{
    direct_get_loop(url, timeout, max_bytes, cancel, &mut on_progress)
}

/// Decode a `Transfer-Encoding: chunked` byte buffer (exported for tests).
pub fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(eol_rel) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = &data[pos..pos + eol_rel];
        let size_text = String::from_utf8_lossy(line);
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            break;
        };
        pos += eol_rel + 2;
        if size == 0 {
            break;
        }
        if pos + size > data.len() {
            break;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn parse_url_and_redirects() {
        assert_eq!(
            parse_url("https://example.com/path?q=1").unwrap(),
            (
                "https".into(),
                "example.com".into(),
                443,
                "/path?q=1".into()
            )
        );
        assert_eq!(
            parse_url("http://127.0.0.1:8080").unwrap(),
            ("http".into(), "127.0.0.1".into(), 8080, "/".into())
        );
        assert_eq!(
            resolve_location("https://a.test/x/y", "/z").unwrap(),
            "https://a.test/z"
        );
        assert_eq!(
            resolve_location("https://a.test/x/y", "next.bin").unwrap(),
            "https://a.test/x/next.bin"
        );
        assert!(parse_url("ftp://x/y").is_err());
    }

    #[test]
    fn decode_chunked_concatenates_chunks() {
        assert_eq!(
            decode_chunked(b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"),
            b"Wikipedia"
        );
    }

    #[test]
    fn reads_head_and_length_body_from_mock_server() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).unwrap();
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello",
            )
            .unwrap();
        });
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let resp = exchange_with(&mut stream, "GET", "example.test", "/", &[], &[], 1024).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello");
        assert_eq!(resp.headers.get("content-type").unwrap(), "text/plain");
        handle.join().unwrap();
    }

    #[test]
    fn reads_chunked_response_from_mock_server() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).unwrap();
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
            )
            .unwrap();
        });
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let resp = exchange_with(&mut stream, "GET", "example.test", "/", &[], &[], 1024).unwrap();
        assert_eq!(resp.body, b"Wikipedia");
        handle.join().unwrap();
    }

    #[test]
    fn http_over_socks5_mock_pipeline() {
        // Mock server: complete SOCKS5 negotiation, then speak plain HTTP.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).unwrap();
            sock.write_all(&[5, 0]).unwrap();
            let mut head = [0u8; 4];
            sock.read_exact(&mut head).unwrap();
            assert_eq!(head, [5, 1, 0, 3]);
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).unwrap();
            let mut host = vec![0u8; len[0] as usize];
            sock.read_exact(&mut host).unwrap();
            let mut port_bytes = [0u8; 2];
            sock.read_exact(&mut port_bytes).unwrap();
            sock.write_all(&[5, 0, 0, 1, 10, 0, 0, 1, 0, 80]).unwrap();
            let mut req = [0u8; 2048];
            let n = sock.read(&mut req).unwrap();
            assert!(String::from_utf8_lossy(&req[..n]).contains("GET /api/ip HTTP/1.1"));
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"ip\":\"1.2\"}")
                .unwrap();
        });
        let mut stream = socks5_connect(
            "127.0.0.1",
            port,
            "check.torproject.org",
            80,
            Duration::from_secs(2),
        )
        .unwrap();
        let resp = exchange_with(
            &mut stream,
            "GET",
            "check.torproject.org",
            "/api/ip",
            &[],
            &[],
            1024,
        )
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"{\"ip\":\"1.2\"}");
        handle.join().unwrap();
    }
}
