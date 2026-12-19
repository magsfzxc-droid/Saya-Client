//! WireGuard-compatible inbound over UDP using `boringtun` for Noise_IKpsk2.
//!
//! Decrypted IPv4 packets from the client (`10.66.66.2`) are fed into the same
//! `saya_tunnel::TunnelEngine` used by TUN mode: TCP goes to Tor SOCKS5, DNS
//! (port 53) is answered locally with fake IPs, other UDP/ICMP/IPv6 is
//! dropped. Only the configured client public key can establish a session.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use thiserror::Error;

/// Client address inside the WireGuard tunnel.
pub const WG_CLIENT_IPV4: &str = "10.66.66.2/32";
/// Server/gateway address and DNS inside the tunnel.
pub const WG_SERVER_DNS: &str = "10.66.66.1";
/// Maximum distinct source endpoints tracked concurrently.
pub const MAX_PEERS: usize = 8;

/// WireGuard inbound errors.
#[derive(Debug, Error)]
pub enum WgError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("configuration error: {0}")]
    Config(String),
}

/// Snapshot for daemon events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireguardStatus {
    pub running: bool,
    pub listen: String,
    pub connections: u32,
    pub total_connections: u64,
}

/// Status callback.
pub type WgStatusSink = Arc<dyn Fn(WireguardStatus) + Send + Sync>;

/// Keys and parameters needed to run the inbound and export a client config.
#[derive(Clone)]
pub struct WireguardKeys {
    pub server_private_key: String,
    pub server_public_key: String,
    pub client_public_key: String,
    pub preshared_key: Option<String>,
}

impl std::fmt::Debug for WireguardKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireguardKeys")
            .field("server_public_key", &self.server_public_key)
            .field("client_public_key", &self.client_public_key)
            .finish_non_exhaustive()
    }
}

/// Parse a base64 32-byte key.
pub fn decode_key(value: &str) -> Result<[u8; 32], WgError> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|_| WgError::Config("invalid base64 key".into()))?;
    bytes
        .try_into()
        .map_err(|_| WgError::Config("key must be 32 bytes".into()))
}

/// Build printable WireGuard client config (`wg-saya.conf`). Explicit user action only.
#[allow(clippy::too_many_arguments)]
pub fn wireguard_client_config(
    listen: SocketAddr,
    mtu: u16,
    client_private_key: &str,
    server_public_key: &str,
    preshared_key: Option<&str>,
) -> String {
    let endpoint_host = if listen.ip().is_unspecified() {
        "127.0.0.1".to_owned()
    } else {
        listen.ip().to_string()
    };
    let mut out = String::new();
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {client_private_key}\n"));
    out.push_str(&format!("Address = {WG_CLIENT_IPV4}\n"));
    out.push_str(&format!("DNS = {WG_SERVER_DNS}\n"));
    out.push_str(&format!("MTU = {mtu}\n\n"));
    out.push_str("[Peer]\n");
    out.push_str(&format!("PublicKey = {server_public_key}\n"));
    if let Some(psk) = preshared_key.filter(|v| !v.trim().is_empty()) {
        out.push_str(&format!("PresharedKey = {}\n", psk.trim()));
    }
    out.push_str(&format!("Endpoint = {endpoint_host}:{}\n", listen.port()));
    out.push_str("AllowedIPs = 0.0.0.0/0\n");
    out.push_str("PersistentKeepalive = 25\n");
    out
}

struct Peer {
    tunn: Tunn,
    endpoint: Option<SocketAddr>,
}

/// WireGuard UDP inbound server.
pub struct WireguardInbound {
    listen: SocketAddr,
    bound: Mutex<SocketAddr>,
    mtu: u16,
    socks_port: Arc<AtomicU16>,
    keys: WireguardKeys,
    shutdown: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    active: Arc<AtomicUsize>,
    total: Arc<AtomicU64>,
    thread: Mutex<Option<JoinHandle<()>>>,
    events: Arc<Mutex<Option<WgStatusSink>>>,
}

impl WireguardInbound {
    pub fn new(
        listen: SocketAddr,
        mtu: u16,
        socks_port: u16,
        keys: WireguardKeys,
    ) -> Result<Self, WgError> {
        if listen.ip().is_unspecified() && keys.client_public_key.trim().is_empty() {
            return Err(WgError::Config(
                "LAN WireGuard requires a client public key".into(),
            ));
        }
        decode_key(&keys.server_private_key)?;
        decode_key(&keys.client_public_key)?;
        Ok(Self {
            listen,
            bound: Mutex::new(listen),
            mtu: mtu.clamp(1280, 1500),
            socks_port: Arc::new(AtomicU16::new(socks_port)),
            keys,
            shutdown: Arc::new(AtomicBool::new(false)),
            running: Arc::new(AtomicBool::new(false)),
            active: Arc::new(AtomicUsize::new(0)),
            total: Arc::new(AtomicU64::new(0)),
            thread: Mutex::new(None),
            events: Arc::new(Mutex::new(None)),
        })
    }

    pub fn set_status_sink(&self, sink: WgStatusSink) {
        *self.events.lock().unwrap_or_else(|p| p.into_inner()) = Some(sink);
    }

    pub fn set_socks_port(&self, port: u16) {
        self.socks_port.store(port, Ordering::Relaxed);
    }

    pub fn start(&self) -> Result<(), WgError> {
        if self.running.load(Ordering::SeqCst) {
            return Ok(());
        }
        let socket = UdpSocket::bind(self.listen)?;
        socket.set_nonblocking(true)?;
        let bound = socket.local_addr()?;
        *self.bound.lock().unwrap_or_else(|p| p.into_inner()) = bound;
        self.shutdown.store(false, Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);
        self.emit(true, bound, 0);
        let shutdown = Arc::clone(&self.shutdown);
        let running = Arc::clone(&self.running);
        let socks_port = Arc::clone(&self.socks_port);
        let keys = self.keys.clone();
        let mtu = self.mtu;
        let events = Arc::clone(&self.events);
        let total = Arc::clone(&self.total);

        let server_private =
            decode_key(&keys.server_private_key).map_err(|e| WgError::Config(e.to_string()))?;
        let client_public =
            decode_key(&keys.client_public_key).map_err(|e| WgError::Config(e.to_string()))?;
        let psk: Option<[u8; 32]> = keys
            .preshared_key
            .as_deref()
            .filter(|v| !v.trim().is_empty())
            .map(decode_key)
            .transpose()
            .map_err(|e| WgError::Config(e.to_string()))?;

        let handle = thread::Builder::new()
            .name("saya-wg-listener".to_owned())
            .spawn(move || {
                let peer_public = PublicKey::from(client_public);
                let mut peers: HashMap<SocketAddr, Peer> = HashMap::new();
                let mut next_index: u32 = 1;
                let mut engine = saya_tunnel::TunnelEngine::new(saya_tunnel::TunnelConfig {
                    mtu: mtu as usize,
                    idle_timeout: Duration::from_secs(120),
                    ..saya_tunnel::TunnelConfig::default()
                });
                let mut recv_buf = vec![0u8; 64 * 1024];
                let mut net_buf = vec![0u8; 64 * 1024];
                let mut tun_buf = vec![0u8; 64 * 1024];
                let base = std::time::Instant::now();
                while !shutdown.load(Ordering::SeqCst) {
                    engine.set_socks_port(socks_port.load(Ordering::Relaxed));
                    let (len, src) = match socket.recv_from(&mut recv_buf) {
                        Ok(v) => v,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            // Emit queued engine packets (timers/ACKs) as well.
                            let now = base.elapsed().as_secs_f64().max(0.001);
                            for pkt in engine.tick(now) {
                                if let Some(peer) = peers.values_mut().next() {
                                    encapsulate_send(peer, &pkt, &socket, &mut net_buf);
                                }
                            }
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(_) => continue,
                    };
                    if len == 0 || peers.len() >= MAX_PEERS && !peers.contains_key(&src) {
                        continue;
                    }
                    let peer = peers.entry(src).or_insert_with(|| {
                        total.fetch_add(1, Ordering::SeqCst);
                        Peer {
                            tunn: Tunn::new(
                                StaticSecret::from(server_private),
                                peer_public,
                                psk,
                                Some(25),
                                next_index,
                                None,
                            ),
                            endpoint: Some(src),
                        }
                    });
                    next_index = next_index.wrapping_add(1);
                    peer.endpoint = Some(src);
                    // Process the datagram; handshake responses go straight to the network.
                    let result = peer.tunn.decapsulate(
                        Some(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                        &recv_buf[..len],
                        &mut tun_buf,
                    );
                    let mut decrypted: Vec<Vec<u8>> = Vec::new();
                    let mut to_send: Vec<Vec<u8>> = Vec::new();
                    match result {
                        TunnResult::WriteToNetwork(packet) => to_send.push(packet.to_vec()),
                        TunnResult::WriteToTunnelV4(packet, _) => decrypted.push(packet.to_vec()),
                        TunnResult::Err(_)
                        | TunnResult::Done
                        | TunnResult::WriteToTunnelV6(_, _) => {}
                    }
                    // Flush queued handshake/keepalive packets.
                    loop {
                        match peer.tunn.decapsulate(None, &[], &mut tun_buf) {
                            TunnResult::WriteToNetwork(packet) => to_send.push(packet.to_vec()),
                            TunnResult::WriteToTunnelV4(packet, _) => {
                                decrypted.push(packet.to_vec())
                            }
                            _ => break,
                        }
                    }
                    for packet in decrypted {
                        let now = base.elapsed().as_secs_f64().max(0.001);
                        let outputs = engine.feed(&packet, now);
                        for out in outputs {
                            encapsulate_send(peer, &out, &socket, &mut net_buf);
                        }
                    }
                    for packet in to_send {
                        let _ = socket.send_to(&packet, src);
                    }
                }
                drop(peers);
                running.store(false, Ordering::SeqCst);
                if let Some(sink) = events.lock().unwrap_or_else(|p| p.into_inner()).clone() {
                    sink(WireguardStatus {
                        running: false,
                        listen: bound.to_string(),
                        connections: 0,
                        total_connections: 0,
                    });
                }
            })
            .map_err(WgError::Io)?;
        *self.thread.lock().unwrap_or_else(|p| p.into_inner()) = Some(handle);
        Ok(())
    }

    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.thread.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = handle.join();
        }
        self.running.store(false, Ordering::SeqCst);
    }

    pub fn status(&self) -> WireguardStatus {
        WireguardStatus {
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

    fn emit(&self, running: bool, bound: SocketAddr, connections: u32) {
        if let Some(sink) = self
            .events
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            sink(WireguardStatus {
                running,
                listen: bound.to_string(),
                connections,
                total_connections: self.total.load(Ordering::SeqCst),
            });
        }
    }
}

impl Drop for WireguardInbound {
    fn drop(&mut self) {
        self.stop();
    }
}

fn encapsulate_send(peer: &mut Peer, packet: &[u8], socket: &UdpSocket, buf: &mut [u8]) {
    if packet.is_empty() {
        // Generate keepalive/queued traffic if needed.
        if let TunnResult::WriteToNetwork(out) = peer.tunn.encapsulate(&[], buf) {
            if let Some(ep) = peer.endpoint {
                let _ = socket.send_to(out, ep);
            }
        }
        return;
    }
    if let TunnResult::WriteToNetwork(out) = peer.tunn.encapsulate(packet, buf) {
        if let Some(ep) = peer.endpoint {
            let _ = socket.send_to(out, ep);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    fn b64(bytes: [u8; 32]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    #[test]
    fn client_config_contains_required_fields_and_no_server_private_key() {
        let listen: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let cfg =
            wireguard_client_config(listen, 1400, "CLIENT_PRIVATE", "SERVER_PUBLIC", Some("PSK"));
        assert!(cfg.contains("PrivateKey = CLIENT_PRIVATE"));
        assert!(cfg.contains("Address = 10.66.66.2/32"));
        assert!(cfg.contains("DNS = 10.66.66.1"));
        assert!(cfg.contains("MTU = 1400"));
        assert!(cfg.contains("PublicKey = SERVER_PUBLIC"));
        assert!(cfg.contains("PresharedKey = PSK"));
        assert!(cfg.contains("Endpoint = 127.0.0.1:51820"));
        assert!(cfg.contains("AllowedIPs = 0.0.0.0/0"));
        assert!(cfg.contains("PersistentKeepalive = 25"));
        assert!(!cfg.contains("SERVER_PRIVATE"));
    }

    #[test]
    fn lan_mode_without_client_key_is_rejected() {
        let keys = WireguardKeys {
            server_private_key: b64([1u8; 32]),
            server_public_key: b64([2u8; 32]),
            client_public_key: String::new(),
            preshared_key: None,
        };
        let lan: SocketAddr = "0.0.0.0:51820".parse().unwrap();
        assert!(WireguardInbound::new(lan, 1400, 9150, keys.clone()).is_err());
        let local: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        // Loopback mode with a client key omitted must also fail cleanly.
        assert!(WireguardInbound::new(local, 1400, 9150, keys).is_err());
    }

    #[test]
    fn handshake_over_udp_with_boringtun_client() {
        let server_secret = StaticSecret::from([11u8; 32]);
        let server_public = PublicKey::from(&server_secret);
        let client_secret = StaticSecret::from([22u8; 32]);
        let client_public = PublicKey::from(&client_secret);
        let keys = WireguardKeys {
            server_private_key: b64(server_secret.to_bytes()),
            server_public_key: b64(server_public.to_bytes()),
            client_public_key: b64(client_public.to_bytes()),
            preshared_key: None,
        };
        let inbound =
            WireguardInbound::new("127.0.0.1:0".parse().unwrap(), 1400, 9150, keys).unwrap();
        inbound.start().unwrap();
        // Bind a real socket address by reading status after start.
        let listen: SocketAddr = inbound.status().listen.parse().unwrap();
        let server = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut client = Tunn::new(client_secret, server_public, None, Some(25), 1, None);
        let mut buf = vec![0u8; 65536];
        let init = match client.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected handshake init, got {other:?}"),
        };
        server.send_to(&init, listen).unwrap();
        let mut recv = vec![0u8; 65536];
        let (n, _) = server.recv_from(&mut recv).unwrap();
        let mut out = vec![0u8; 65536];
        let result = client.decapsulate(None, &recv[..n], &mut out);
        match result {
            TunnResult::WriteToNetwork(packet) => {
                let _ = server.send_to(packet, listen);
            }
            TunnResult::Done => {}
            other => panic!("unexpected handshake result {other:?}"),
        }
        thread::sleep(Duration::from_millis(50));
        assert_eq!(inbound.status().total_connections, 1);
        inbound.stop();
        assert!(!inbound.status().running);
    }
}
