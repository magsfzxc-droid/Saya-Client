//! Shadowsocks AEAD inbound (TCP only) forwarding `CONNECT` into Tor SOCKS5.
//!
//! Supported methods: `aes-256-gcm` and `chacha20-ietf-poly1305` (legacy AEAD
//! 2017 wire format: per-connection salt, HKDF-SHA1 subkey, length-prefixed
//! AEAD chunks). Domain targets are passed to Tor untouched (remote DNS);
//! IPv4/IPv6 targets are sent literally. UDP ASSOCIATE is not supported
//! (`UDP_ASSOCIATE_SUPPORTED == false`, no UDP socket is bound).

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::{Digest, Md5};
use rand::rngs::OsRng;
use rand::RngCore;
use sha1::Sha1;
use thiserror::Error;

use saya_core::ShadowsocksMethod;

/// Maximum concurrent Shadowsocks TCP connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
/// Shadowsocks UDP ASSOCIATE is intentionally not implemented (Tor has no UDP).
pub const UDP_ASSOCIATE_SUPPORTED: bool = false;

const KEY_LEN: usize = 32;
const SALT_LEN: usize = 32;
const TAG_LEN: usize = 16;
const MAX_CHUNK: usize = 0x3FFF;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Errors returned by the Shadowsocks inbound.
#[derive(Debug, Error)]
pub enum SsError {
    /// Socket or filesystem error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// Malformed request or unsupported option.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// Unknown/unsupported cipher or password issue.
    #[error("{0}")]
    Unsupported(String),
}

/// Destination parsed from the first decrypted Shadowsocks chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Hostname or literal IP (no brackets for IPv6).
    pub host: String,
    /// Destination port.
    pub port: u16,
}

/// Snapshot of inbound state for events/diagnostics (no secrets/domains).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowsocksStatus {
    /// Whether the listener is running.
    pub running: bool,
    /// Listen address.
    pub listen: String,
    /// Currently active TCP connections.
    pub connections: u32,
    /// Total accepted connections since start.
    pub total_connections: u64,
}

/// Callback for status changes.
pub type StatusSink = Arc<dyn Fn(ShadowsocksStatus) + Send + Sync>;

/// Shadowsocks AEAD TCP inbound server.
pub struct ShadowsocksInbound {
    listen: SocketAddr,
    bound: Mutex<SocketAddr>,
    method: ShadowsocksMethod,
    master_key: Vec<u8>,
    socks_port: Arc<AtomicU16>,
    shutdown: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    active: Arc<AtomicUsize>,
    total: Arc<AtomicU64>,
    thread: Mutex<Option<JoinHandle<()>>>,
    events: Arc<Mutex<Option<StatusSink>>>,
    max_connections: usize,
}

impl ShadowsocksInbound {
    /// Create an inbound. Validates the cipher method and password.
    pub fn new(
        listen: SocketAddr,
        method: ShadowsocksMethod,
        password: &str,
        socks_port: u16,
    ) -> Result<Self, SsError> {
        if method == ShadowsocksMethod::Blake3Aes256Gcm {
            return Err(SsError::Unsupported(
                "метод 2022-blake3-aes-256-gcm пока не поддерживается; выберите aes-256-gcm или chacha20-ietf-poly1305".into(),
            ));
        }
        if password.is_empty() {
            return Err(SsError::Unsupported(
                "Shadowsocks требует непустой пароль (в том числе для LAN-режима)".into(),
            ));
        }
        let master_key = derive_master_key(password);
        Ok(Self {
            listen,
            bound: Mutex::new(listen),
            method,
            master_key,
            socks_port: Arc::new(AtomicU16::new(socks_port)),
            shutdown: Arc::new(AtomicBool::new(false)),
            running: Arc::new(AtomicBool::new(false)),
            active: Arc::new(AtomicUsize::new(0)),
            total: Arc::new(AtomicU64::new(0)),
            thread: Mutex::new(None),
            events: Arc::new(Mutex::new(None)),
            max_connections: DEFAULT_MAX_CONNECTIONS,
        })
    }

    /// Install a status callback (called with running/connections changes).
    pub fn set_status_sink(&self, sink: StatusSink) {
        *self.events.lock().unwrap_or_else(|p| p.into_inner()) = Some(sink);
    }

    /// Update the Tor SOCKS5 port used by new connections.
    pub fn set_socks_port(&self, port: u16) {
        self.socks_port.store(port, Ordering::Relaxed);
    }

    /// Start listening (idempotent).
    pub fn start(&self) -> Result<(), SsError> {
        if self.running.load(Ordering::SeqCst) {
            return Ok(());
        }
        let listener = TcpListener::bind(self.listen)?;
        listener.set_nonblocking(true)?;
        let listen = listener.local_addr()?;
        *self.bound.lock().unwrap_or_else(|p| p.into_inner()) = listen;
        self.shutdown.store(false, Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);
        self.emit(listen);
        let shutdown = Arc::clone(&self.shutdown);
        let running = Arc::clone(&self.running);
        let active = Arc::clone(&self.active);
        let total = Arc::clone(&self.total);
        let socks_port = Arc::clone(&self.socks_port);
        let events = Arc::clone(&self.events);
        let method = self.method;
        let master_key = self.master_key.clone();
        let max_connections = self.max_connections;
        let handle = thread::Builder::new()
            .name("saya-ss-listener".to_owned())
            .spawn(move || {
                while !shutdown.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let previous = active.fetch_add(1, Ordering::SeqCst);
                            if previous >= max_connections {
                                active.fetch_sub(1, Ordering::SeqCst);
                                drop(stream);
                                continue;
                            }
                            total.fetch_add(1, Ordering::SeqCst);
                            emit_status(
                                &events,
                                ShadowsocksStatus {
                                    running: true,
                                    listen: listen.to_string(),
                                    connections: (previous + 1) as u32,
                                    total_connections: total.load(Ordering::Relaxed),
                                },
                            );
                            let active = Arc::clone(&active);
                            let events = Arc::clone(&events);
                            let master_key = master_key.clone();
                            let socks_port = socks_port.load(Ordering::Relaxed);
                            let _ = thread::Builder::new()
                                .name("saya-ss-conn".to_owned())
                                .spawn(move || {
                                    let _ =
                                        handle_connection(stream, method, &master_key, socks_port);
                                    let left = active.fetch_sub(1, Ordering::SeqCst) - 1;
                                    emit_status(
                                        &events,
                                        ShadowsocksStatus {
                                            running: true,
                                            listen: listen.to_string(),
                                            connections: left as u32,
                                            total_connections: 0,
                                        },
                                    );
                                });
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => thread::sleep(Duration::from_millis(20)),
                    }
                }
                running.store(false, Ordering::SeqCst);
                emit_status(
                    &events,
                    ShadowsocksStatus {
                        running: false,
                        listen: listen.to_string(),
                        connections: 0,
                        total_connections: 0,
                    },
                );
            })
            .map_err(SsError::Io)?;
        *self.thread.lock().unwrap_or_else(|p| p.into_inner()) = Some(handle);
        Ok(())
    }

    /// Stop listening and wait for the accept loop to exit.
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.thread.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = handle.join();
        }
        self.running.store(false, Ordering::SeqCst);
    }

    /// Current status snapshot.
    pub fn status(&self) -> ShadowsocksStatus {
        ShadowsocksStatus {
            running: self.running.load(Ordering::SeqCst),
            listen: self
                .bound
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .to_string(),
            connections: self.active.load(Ordering::SeqCst) as u32,
            total_connections: self.total.load(Ordering::SeqCst),
        }
    }

    fn emit(&self, listen: SocketAddr) {
        emit_status(
            &self.events,
            ShadowsocksStatus {
                running: true,
                listen: listen.to_string(),
                connections: 0,
                total_connections: self.total.load(Ordering::Relaxed),
            },
        );
    }
}

impl Drop for ShadowsocksInbound {
    fn drop(&mut self) {
        self.stop();
    }
}

fn emit_status(events: &Arc<Mutex<Option<StatusSink>>>, status: ShadowsocksStatus) {
    let sink = events.lock().unwrap_or_else(|p| p.into_inner()).clone();
    if let Some(sink) = sink {
        sink(status);
    }
}

/// Legacy Shadowsocks key derivation: `EVP_BytesToKey(MD5, password)`.
fn derive_master_key(password: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(KEY_LEN);
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < KEY_LEN {
        let mut hasher = Md5::new();
        hasher.update(&prev);
        hasher.update(password.as_bytes());
        let digest = hasher.finalize();
        prev = digest.to_vec();
        let take = (KEY_LEN - key.len()).min(digest.len());
        key.extend_from_slice(&digest[..take]);
    }
    key
}

fn derive_subkey(master_key: &[u8], salt: &[u8]) -> Result<Vec<u8>, SsError> {
    let hkdf = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut subkey = vec![0u8; KEY_LEN];
    hkdf.expand(b"ss-subkey", &mut subkey)
        .map_err(|_| SsError::Protocol("HKDF expand failed".into()))?;
    Ok(subkey)
}

enum Cipher {
    Aes256Gcm(Box<Aes256Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
}

impl Cipher {
    fn new(method: ShadowsocksMethod, key: &[u8]) -> Result<Self, SsError> {
        let key_arr: [u8; KEY_LEN] = key
            .try_into()
            .map_err(|_| SsError::Protocol("invalid subkey length".into()))?;
        match method {
            ShadowsocksMethod::Aes256Gcm => Ok(Self::Aes256Gcm(Box::new(
                Aes256Gcm::new_from_slice(&key_arr)
                    .map_err(|_| SsError::Protocol("invalid AES key".into()))?,
            ))),
            ShadowsocksMethod::ChaCha20IetfPoly1305 => Ok(Self::ChaCha20Poly1305(Box::new(
                ChaCha20Poly1305::new_from_slice(&key_arr)
                    .map_err(|_| SsError::Protocol("invalid ChaCha key".into()))?,
            ))),
            ShadowsocksMethod::Blake3Aes256Gcm => Err(SsError::Unsupported(
                "метод 2022-blake3-aes-256-gcm не поддерживается".into(),
            )),
        }
    }

    fn seal(&self, nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>, SsError> {
        let nonce = Nonce::from_slice(nonce);
        match self {
            Self::Aes256Gcm(cipher) => cipher
                .encrypt(nonce, plaintext)
                .map_err(|_| SsError::Protocol("AEAD encrypt failed".into())),
            Self::ChaCha20Poly1305(cipher) => cipher
                .encrypt(nonce, plaintext)
                .map_err(|_| SsError::Protocol("AEAD encrypt failed".into())),
        }
    }

    fn open(&self, nonce: &[u8; 12], ciphertext: &[u8]) -> Result<Vec<u8>, SsError> {
        let nonce = Nonce::from_slice(nonce);
        match self {
            Self::Aes256Gcm(cipher) => cipher
                .decrypt(nonce, ciphertext)
                .map_err(|_| SsError::Protocol("AEAD authentication failed".into())),
            Self::ChaCha20Poly1305(cipher) => cipher
                .decrypt(nonce, ciphertext)
                .map_err(|_| SsError::Protocol("AEAD authentication failed".into())),
        }
    }
}

fn increment_nonce(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

struct Encryptor {
    cipher: Cipher,
    nonce: [u8; 12],
}

impl Encryptor {
    fn new(method: ShadowsocksMethod, subkey: &[u8]) -> Result<Self, SsError> {
        Ok(Self {
            cipher: Cipher::new(method, subkey)?,
            nonce: [0u8; 12],
        })
    }

    fn seal_chunk(&mut self, chunk: &[u8]) -> Result<Vec<u8>, SsError> {
        if chunk.len() > MAX_CHUNK {
            return Err(SsError::Protocol("chunk too large".into()));
        }
        let len_bytes = (chunk.len() as u16).to_be_bytes();
        let mut out = self.cipher.seal(&self.nonce, &len_bytes)?;
        increment_nonce(&mut self.nonce);
        out.extend(self.cipher.seal(&self.nonce, chunk)?);
        increment_nonce(&mut self.nonce);
        Ok(out)
    }
}

struct Decryptor {
    cipher: Cipher,
    nonce: [u8; 12],
}

impl Decryptor {
    fn new(method: ShadowsocksMethod, subkey: &[u8]) -> Result<Self, SsError> {
        Ok(Self {
            cipher: Cipher::new(method, subkey)?,
            nonce: [0u8; 12],
        })
    }

    fn open_chunk<R: Read + ?Sized>(&mut self, reader: &mut R) -> Result<Vec<u8>, SsError> {
        let mut len_ct = [0u8; 2 + TAG_LEN];
        reader.read_exact(&mut len_ct)?;
        let len_pt = self.cipher.open(&self.nonce, &len_ct)?;
        increment_nonce(&mut self.nonce);
        if len_pt.len() != 2 {
            return Err(SsError::Protocol("invalid chunk length".into()));
        }
        let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
        if len == 0 || len > MAX_CHUNK {
            return Err(SsError::Protocol("chunk length out of range".into()));
        }
        let mut payload = vec![0u8; len + TAG_LEN];
        reader.read_exact(&mut payload)?;
        let plain = self.cipher.open(&self.nonce, &payload)?;
        increment_nonce(&mut self.nonce);
        Ok(plain)
    }
}

/// Parse the first Shadowsocks payload: `[ATYP][address][port]` + rest.
/// Returns the target and number of bytes consumed from `payload`.
pub fn parse_target(payload: &[u8]) -> Result<(Target, usize), SsError> {
    let Some(&atyp) = payload.first() else {
        return Err(SsError::Protocol("empty target".into()));
    };
    match atyp {
        1 => {
            if payload.len() < 1 + 4 + 2 {
                return Err(SsError::Protocol("truncated IPv4 target".into()));
            }
            let ip = Ipv4Addr::new(payload[1], payload[2], payload[3], payload[4]);
            let port = u16::from_be_bytes([payload[5], payload[6]]);
            Ok((
                Target {
                    host: ip.to_string(),
                    port,
                },
                7,
            ))
        }
        3 => {
            if payload.len() < 2 {
                return Err(SsError::Protocol("truncated domain target".into()));
            }
            let len = payload[1] as usize;
            if len == 0 || payload.len() < 2 + len + 2 {
                return Err(SsError::Protocol("invalid domain target".into()));
            }
            let host = std::str::from_utf8(&payload[2..2 + len])
                .map_err(|_| SsError::Protocol("domain is not UTF-8".into()))?
                .trim()
                .to_owned();
            if host.is_empty() {
                return Err(SsError::Protocol("empty domain target".into()));
            }
            let port = u16::from_be_bytes([payload[2 + len], payload[2 + len + 1]]);
            Ok((Target { host, port }, 2 + len + 2))
        }
        4 => {
            if payload.len() < 1 + 16 + 2 {
                return Err(SsError::Protocol("truncated IPv6 target".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&payload[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([payload[17], payload[18]]);
            Ok((
                Target {
                    host: ip.to_string(),
                    port,
                },
                19,
            ))
        }
        other => Err(SsError::Protocol(format!("unknown address type {other}"))),
    }
}

fn handle_connection(
    stream: TcpStream,
    method: ShadowsocksMethod,
    master_key: &[u8],
    socks_port: u16,
) -> Result<(), SsError> {
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_nodelay(true).ok();
    let mut reader = stream.try_clone()?;
    let mut writer = stream;

    let mut salt = [0u8; SALT_LEN];
    reader.read_exact(&mut salt)?;
    let subkey = derive_subkey(master_key, &salt)?;
    let mut decryptor = Decryptor::new(method, &subkey)?;
    let first = decryptor.open_chunk(&mut reader)?;
    let (target, consumed) = parse_target(&first)?;
    if target.port == 0 {
        return Err(SsError::Protocol("destination port is zero".into()));
    }

    let mut upstream = saya_net::socks5_connect(
        "127.0.0.1",
        socks_port,
        &target.host,
        target.port,
        HANDSHAKE_TIMEOUT,
    )
    .map_err(|err| SsError::Protocol(format!("Tor CONNECT failed: {err}")))?;
    upstream
        .set_read_timeout(Some(IDLE_TIMEOUT))
        .and_then(|_| upstream.set_write_timeout(Some(IDLE_TIMEOUT)))
        .ok();
    upstream.set_nodelay(true).ok();
    if consumed < first.len() {
        upstream.write_all(&first[consumed..])?;
    }

    // Response stream: server salt + encrypted chunks.
    reader.set_read_timeout(Some(IDLE_TIMEOUT))?;
    writer.set_write_timeout(Some(IDLE_TIMEOUT))?;
    let mut resp_salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut resp_salt);
    let resp_key = derive_subkey(master_key, &resp_salt)?;
    writer.write_all(&resp_salt)?;
    let mut encryptor = Encryptor::new(method, &resp_key)?;

    let mut upstream_reader = upstream.try_clone()?;
    let response_thread = thread::spawn(move || -> io::Result<()> {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match upstream_reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    for chunk in buf[..n].chunks(MAX_CHUNK) {
                        let sealed = encryptor
                            .seal_chunk(chunk)
                            .map_err(|err| io::Error::other(err.to_string()))?;
                        writer.write_all(&sealed)?;
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(_) => break,
            }
        }
        let _ = writer.shutdown(std::net::Shutdown::Write);
        Ok(())
    });

    while let Ok(chunk) = decryptor.open_chunk(&mut reader) {
        if upstream.write_all(&chunk).is_err() {
            break;
        }
    }
    let _ = upstream.shutdown(std::net::Shutdown::Write);
    let _ = response_thread.join();
    Ok(())
}

/// Export `ss://` URI (SIP002) for clients. Explicit user action only.
pub fn shadowsocks_uri(listen: SocketAddr, method: ShadowsocksMethod, password: &str) -> String {
    let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!(
        "{}:{}",
        method.as_str(),
        password
    ));
    let host = if listen.ip().is_unspecified() {
        "127.0.0.1".to_owned()
    } else {
        listen.ip().to_string()
    };
    format!("ss://{userinfo}@{host}:{}#Saya", listen.port())
}

/// Export a Clash/sing-box compatible JSON profile (includes the password).
pub fn shadowsocks_profile_json(
    listen: SocketAddr,
    method: ShadowsocksMethod,
    password: &str,
) -> String {
    let server = if listen.ip().is_unspecified() {
        "127.0.0.1".to_owned()
    } else {
        listen.ip().to_string()
    };
    let profile = serde_json::json!({
        "type": "shadowsocks",
        "tag": "Saya",
        "server": server,
        "server_port": listen.port(),
        "method": method.as_str(),
        "password": password,
        "udp": false
    });
    serde_json::to_string_pretty(&profile).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parse_target_supports_ipv4_domain_and_ipv6() {
        let (t, n) = parse_target(&[1, 1, 2, 3, 4, 0, 80, 9]).unwrap();
        assert_eq!(t.host, "1.2.3.4");
        assert_eq!(t.port, 80);
        assert_eq!(n, 7);

        let mut domain = vec![3, 11];
        domain.extend_from_slice(b"example.com");
        domain.extend_from_slice(&[1, 187, 65]);
        let (t, n) = parse_target(&domain).unwrap();
        assert_eq!(t.host, "example.com");
        assert_eq!(t.port, 443);
        // 2 + 11 + 2 bytes consumed; the trailing byte is initial payload.
        assert_eq!(n, 15);
        assert_eq!(domain.len(), 16);

        let mut v6 = vec![4];
        v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6.extend_from_slice(&[0, 53]);
        let (t, n) = parse_target(&v6).unwrap();
        assert_eq!(t.host, "2001:db8::1");
        assert_eq!(t.port, 53);
        assert_eq!(n, 19);

        assert!(parse_target(&[]).is_err());
        assert!(parse_target(&[1, 1, 2]).is_err());
        assert!(parse_target(&[3, 0, 0, 0]).is_err());
        assert!(parse_target(&[9, 1]).is_err());
    }

    #[test]
    fn crypto_stream_roundtrip_for_both_methods() {
        for method in [
            ShadowsocksMethod::Aes256Gcm,
            ShadowsocksMethod::ChaCha20IetfPoly1305,
        ] {
            let master = derive_master_key("test-password");
            let salt = [7u8; SALT_LEN];
            let subkey = derive_subkey(&master, &salt).unwrap();
            let mut enc = Encryptor::new(method, &subkey).unwrap();
            let mut wire = Vec::new();
            for chunk in [b"hello".as_slice(), b"world-with-more-data".as_slice()] {
                wire.extend(enc.seal_chunk(chunk).unwrap());
            }
            let mut dec = Decryptor::new(method, &subkey).unwrap();
            let mut cursor = &wire[..];
            assert_eq!(dec.open_chunk(&mut cursor).unwrap(), b"hello");
            assert_eq!(
                dec.open_chunk(&mut cursor).unwrap(),
                b"world-with-more-data"
            );
            // Tampered ciphertext must fail authentication.
            let mut bad = wire.clone();
            bad[0] ^= 0xFF;
            let mut dec = Decryptor::new(method, &subkey).unwrap();
            let mut cursor = &bad[..];
            assert!(dec.open_chunk(&mut cursor).is_err());
            assert!(enc.seal_chunk(&vec![0u8; MAX_CHUNK + 1]).is_err());
        }
    }

    #[test]
    fn uri_and_profile_export_only_on_request() {
        let listen: SocketAddr = "127.0.0.1:8388".parse().unwrap();
        let uri = shadowsocks_uri(listen, ShadowsocksMethod::ChaCha20IetfPoly1305, "secret");
        assert!(uri.starts_with("ss://"));
        assert!(uri.ends_with("@127.0.0.1:8388#Saya"));
        let json = shadowsocks_profile_json(listen, ShadowsocksMethod::Aes256Gcm, "secret");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["method"], "aes-256-gcm");
        assert_eq!(value["password"], "secret");
        assert_eq!(value["udp"], false);
        assert_eq!(value["server_port"], 8388);
    }

    #[test]
    fn unsupported_method_and_lan_without_password_are_rejected() {
        let listen: SocketAddr = "0.0.0.0:8388".parse().unwrap();
        assert!(ShadowsocksInbound::new(
            listen,
            ShadowsocksMethod::Blake3Aes256Gcm,
            "secret",
            9150
        )
        .is_err());
        assert!(ShadowsocksInbound::new(listen, ShadowsocksMethod::Aes256Gcm, "", 9150).is_err());
        // UDP ASSOCIATE is unsupported by design: no UDP socket is bound.
        let _ = UDP_ASSOCIATE_SUPPORTED;
    }

    /// Mock SOCKS5 server that accepts CONNECT to `expected_host:expected_port`
    /// and then echoes payload.
    fn spawn_socks_echo(expected_host: &'static str) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut greet = [0u8; 3];
            stream.read_exact(&mut greet).unwrap();
            stream.write_all(&[5, 0]).unwrap();
            let mut head = [0u8; 4];
            stream.read_exact(&mut head).unwrap();
            assert_eq!(head[3], 3);
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).unwrap();
            let mut host = vec![0u8; len[0] as usize];
            stream.read_exact(&mut host).unwrap();
            assert_eq!(String::from_utf8_lossy(&host), expected_host);
            let mut port_bytes = [0u8; 2];
            stream.read_exact(&mut port_bytes).unwrap();
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                .unwrap();
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        port
    }

    #[test]
    fn end_to_end_tcp_through_mock_socks_preserves_domain() {
        let socks_port = spawn_socks_echo("example.com");
        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let inbound = ShadowsocksInbound::new(
            listen,
            ShadowsocksMethod::ChaCha20IetfPoly1305,
            "correct horse battery staple",
            socks_port,
        )
        .unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen);
        inbound.set_status_sink(Arc::new(move |status| {
            seen_clone.lock().unwrap().push(status);
        }));
        inbound.start().unwrap();
        let addr: SocketAddr = inbound.status().listen.parse().unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        let master = derive_master_key("correct horse battery staple");
        // Client request: salt + encrypted target(example.com:80) + data.
        let salt = [3u8; SALT_LEN];
        let subkey = derive_subkey(&master, &salt).unwrap();
        let mut enc = Encryptor::new(ShadowsocksMethod::ChaCha20IetfPoly1305, &subkey).unwrap();
        stream.write_all(&salt).unwrap();
        let mut first = vec![3, 11];
        first.extend_from_slice(b"example.com");
        first.extend_from_slice(&80u16.to_be_bytes());
        first.extend_from_slice(b"ping");
        stream.write_all(&enc.seal_chunk(&first).unwrap()).unwrap();

        // Response: server salt + encrypted chunks; decrypt until "ping".
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut resp_salt = [0u8; SALT_LEN];
        stream.read_exact(&mut resp_salt).unwrap();
        let resp_key = derive_subkey(&master, &resp_salt).unwrap();
        let mut dec = Decryptor::new(ShadowsocksMethod::ChaCha20IetfPoly1305, &resp_key).unwrap();
        let mut echoed = Vec::new();
        while echoed.len() < 4 {
            echoed.extend(dec.open_chunk(&mut stream).unwrap());
        }
        assert_eq!(echoed, b"ping");

        // Stop closes the listener and emits a not-running status.
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while inbound.status().connections != 0 && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        inbound.stop();
        assert!(!inbound.status().running);
        let statuses = seen.lock().unwrap();
        assert!(statuses
            .iter()
            .any(|s| s.running && s.total_connections >= 1));
        assert!(statuses.iter().any(|s| !s.running));
    }
}
