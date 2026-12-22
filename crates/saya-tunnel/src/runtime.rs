//! Userspace TCP/IP data path for the TUN tunnel.
//!
//! The engine glues a `smoltcp` interface to a [`TunDevice`]:
//!
//! * UDP/53 is answered on the IP layer by [`crate::udp::handle_udp`] with a
//!   fake IP from the `198.18.0.0/15` pool; every other UDP datagram, ICMP and
//!   all IPv6 packets are dropped (fail closed, nothing leaks around Tor).
//! * TCP is terminated by `smoltcp` with AnyIP enabled (`0.0.0.0/0` via the
//!   adapter address), so every destination address is accepted locally. Each
//!   accepted connection gets its own socket, opened before the SYN is fed to
//!   the stack.
//! * Once the guest handshake completes, a short-lived connector thread opens
//!   a SOCKS5 `CONNECT` through Tor (`ATYP=DOMAIN` for fake IPs). Data is
//!   pumped between the guest socket and the non-blocking upstream socket in
//!   both directions with bounded buffers (backpressure) and proper
//!   half-closes.
//! * DNS-over-TCP to the virtual DNS address (`10.66.0.53:53`) is answered
//!   locally by the same fake-IP responder, without touching the network.
//!
//! The engine is single-threaded and synchronous; [`run_tunnel`] drives it in
//! a loop around blocking [`TunDevice::read_packet`] calls.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::Duration;

use saya_core::{RuleAction, SplitTunnelingSettings};
use saya_platform::{FlowOwner, TunDevice};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};

use crate::dns;
use crate::fakeip::{FakeIpTable, DEFAULT_FAKE_IP_TTL};
use crate::flow::{FlowKey, FlowLimits, FlowState, FlowTable, Proto};
use crate::packet::{parse_ipv4, Ipv4Header, PROTO_TCP, PROTO_UDP, TCP_HEADER_LEN};
use crate::policy::{FlowProcess, PolicyEngine};
use crate::relay::{open_host_tunnel_isolated, resolve_target};
use crate::udp::{handle_udp, UdpAction, DNS_PORT, TUN_LOCAL_ADDRESS};
use crate::TUN_MTU;

/// IPv4 address of the virtual Saya stack (`TUN_IPV4_ADDRESS`).
pub const STACK_IPV4_ADDRESS: Ipv4Addr = TUN_LOCAL_ADDRESS;
/// Prefix length of the virtual adapter subnet.
pub const STACK_IPV4_PREFIX: u8 = 24;
/// Virtual DNS address answered by Saya (`TUN_DNS_ADDRESS`).
pub const STACK_DNS_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 53);

/// Default per-connection receive buffer (guest → engine).
pub const DEFAULT_SOCKET_RX_BUFFER: usize = 64 * 1024;
/// Default per-connection transmit buffer (engine → guest).
pub const DEFAULT_SOCKET_TX_BUFFER: usize = 64 * 1024;
/// Default cap for pending bytes in each direction (backpressure limit).
pub const DEFAULT_PENDING_LIMIT: usize = 128 * 1024;
/// Default interval for blocking TUN reads when idle.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_millis(5);

/// Runtime parameters for [`TunnelEngine`] and [`run_tunnel`].
#[derive(Debug, Clone)]
pub struct TunnelConfig {
    /// Local Tor SOCKS5 port used for upstream `CONNECT`.
    pub socks_port: u16,
    /// Rotate per-flow SOCKS5 credentials so Tor (`IsolateSOCKSAuth`) can
    /// spread parallel flows across several circuits. The local SOCKS proxy
    /// must support RFC 1929 authentication (Tor does; Arti's Android bridge
    /// does not, so it leaves this disabled).
    pub socks_isolation: bool,
    /// TTL (seconds) advertised for fake-IP DNS answers.
    pub fake_ip_ttl: u32,
    /// Timeout for the SOCKS5 handshake and TCP connect to Tor.
    pub connect_timeout: Duration,
    /// Idle timeout after which a connection is aborted.
    pub idle_timeout: Duration,
    /// Maximum number of concurrently tracked flows.
    pub max_flows: usize,
    /// `smoltcp` receive buffer size per connection.
    pub socket_rx_buffer: usize,
    /// `smoltcp` transmit buffer size per connection.
    pub socket_tx_buffer: usize,
    /// Maximum buffered bytes per direction before backpressure applies.
    pub pending_limit: usize,
    /// Blocking read timeout for the TUN device.
    pub read_timeout: Duration,
    /// MTU of the virtual interface.
    pub mtu: usize,
    /// Split-tunneling configuration for `tun-split`; `None` means every flow
    /// goes through Tor (`tun` mode).
    pub split_tunneling: Option<SplitTunnelingSettings>,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            socks_port: 9150,
            socks_isolation: false,
            fake_ip_ttl: DEFAULT_FAKE_IP_TTL as u32,
            connect_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(120),
            max_flows: 512,
            socket_rx_buffer: DEFAULT_SOCKET_RX_BUFFER,
            socket_tx_buffer: DEFAULT_SOCKET_TX_BUFFER,
            pending_limit: DEFAULT_PENDING_LIMIT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            mtu: TUN_MTU,
            split_tunneling: None,
        }
    }
}

/// Event emitted when a split-tunneling rule matched a flow owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatchEvent {
    /// Process path/name/PID label (never a destination address or domain).
    pub process: String,
    /// Effective routing action.
    pub action: RuleAction,
}

/// Callback used to deliver [`RuleMatchEvent`] to the daemon event bus.
pub type RuleEventSink = Arc<dyn Fn(RuleMatchEvent) + Send + Sync>;

/// Resolves the owning process of a guest TCP flow.
pub trait FlowOwnerLookup: Send + Sync {
    /// Look up the process that owns the local endpoint of the flow.
    fn lookup_tcp(
        &self,
        local_addr: Ipv4Addr,
        local_port: u16,
        remote_addr: Ipv4Addr,
        remote_port: u16,
    ) -> Option<FlowOwner>;
}

/// Platform resolver backed by the OS connection tables (Windows IP Helper).
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformOwnerLookup;

impl FlowOwnerLookup for PlatformOwnerLookup {
    fn lookup_tcp(
        &self,
        local_addr: Ipv4Addr,
        local_port: u16,
        remote_addr: Ipv4Addr,
        remote_port: u16,
    ) -> Option<FlowOwner> {
        saya_platform::lookup_tcp_owner(local_addr, local_port, remote_addr, remote_port)
    }
}

/// Open a direct TCP connection for a `Direct` split-tunneling rule.
///
/// Hostnames are resolved by the system resolver; results from the fake-IP
/// range are skipped when real addresses are available. The connection does
/// not use Tor.
pub fn open_direct_tunnel(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let all: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    if all.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no addresses resolved for direct connection",
        ));
    }
    let real: Vec<SocketAddr> = all
        .iter()
        .copied()
        .filter(|addr| !matches!(addr.ip(), IpAddr::V4(v4) if crate::fakeip::is_fake_ip(v4)))
        .collect();
    let candidates = if real.is_empty() { all } else { real };
    let mut last_error = None;
    for addr in candidates {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_error = Some(err),
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("connect failed")))
}

/// Counters exposed after [`run_tunnel`] stops.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunnelStats {
    /// TCP connections accepted from the guest.
    pub connections_total: u64,
    /// Connections aborted because the upstream could not be opened.
    pub connections_failed: u64,
    /// Connections routed through Tor SOCKS5.
    pub connections_tor: u64,
    /// Connections routed directly (split-tunneling `Direct` action).
    pub connections_direct: u64,
    /// Split-tunneling rules that matched a flow owner.
    pub rules_matched: u64,
    /// DNS queries answered over UDP.
    pub udp_dns_answered: u64,
    /// DNS queries answered over TCP.
    pub tcp_dns_answered: u64,
    /// Packets dropped because they are unsupported (non-DNS UDP, ICMP, IPv6, malformed).
    pub packets_dropped: u64,
}

/// In-memory packet device used to exchange IP packets with `smoltcp`.
struct VirtualDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl VirtualDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu,
        }
    }

    fn drain_tx(&mut self) -> Vec<Vec<u8>> {
        self.tx.drain(..).collect()
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for VecTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        self.0.push_back(buffer);
        result
    }
}

impl Device for VirtualDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = VecTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((VecRxToken(packet), VecTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

#[derive(Debug, Clone, Copy)]
struct TcpInfo {
    src_port: u16,
    dst_port: u16,
    syn: bool,
    ack: bool,
}

impl TcpInfo {
    fn parse(packet: &[u8], ip: &Ipv4Header) -> Option<Self> {
        if ip.protocol != PROTO_TCP || ip.header_len + TCP_HEADER_LEN > ip.total_len {
            return None;
        }
        let base = ip.header_len;
        let src_port = u16::from_be_bytes([packet[base], packet[base + 1]]);
        let dst_port = u16::from_be_bytes([packet[base + 2], packet[base + 3]]);
        let data_offset = ((packet[base + 12] >> 4) as usize) * 4;
        if data_offset < TCP_HEADER_LEN || base + data_offset > ip.total_len {
            return None;
        }
        let flags = packet[base + 13];
        Some(Self {
            src_port,
            dst_port,
            syn: flags & 0x02 != 0,
            ack: flags & 0x10 != 0,
        })
    }
}

struct Conn {
    handle: SocketHandle,
    dst_port: u16,
    /// Hostname/literal IP sent to the egress (None for the local DNS interceptor).
    host: Option<String>,
    /// Routing action decided at SYN time (`Tor` unless split tunneling says otherwise).
    action: RuleAction,
    local_dns: bool,
    /// Whether the connector thread has been started / DNS handling is active.
    started: bool,
    connector: Option<Receiver<io::Result<TcpStream>>>,
    upstream: Option<TcpStream>,
    /// Bytes waiting to be written to the upstream socket.
    pending_up: Vec<u8>,
    up_offset: usize,
    /// Bytes waiting to be written into the guest socket.
    pending_down: Vec<u8>,
    down_offset: usize,
    /// Buffered DNS-over-TCP stream (with 2-byte length prefixes).
    dns_in: Vec<u8>,
    upstream_eof: bool,
    upstream_write_shutdown: bool,
    guest_eof: bool,
    close_sent: bool,
    last_activity: f64,
}

impl Conn {
    fn pending_up_len(&self) -> usize {
        self.pending_up.len() - self.up_offset
    }

    fn push_up(&mut self, data: &[u8]) {
        if self.up_offset == self.pending_up.len() {
            self.pending_up.clear();
            self.up_offset = 0;
        }
        self.pending_up.extend_from_slice(data);
    }

    fn consume_up(&mut self, n: usize) {
        self.up_offset += n;
        if self.up_offset >= self.pending_up.len() {
            self.pending_up.clear();
            self.up_offset = 0;
        }
    }

    fn pending_down_len(&self) -> usize {
        self.pending_down.len() - self.down_offset
    }

    fn push_down(&mut self, data: &[u8]) {
        if self.down_offset == self.pending_down.len() {
            self.pending_down.clear();
            self.down_offset = 0;
        }
        self.pending_down.extend_from_slice(data);
    }

    fn consume_down(&mut self, n: usize) {
        self.down_offset += n;
        if self.down_offset >= self.pending_down.len() {
            self.pending_down.clear();
            self.down_offset = 0;
        }
    }
}

fn to_smoltcp_instant(now: f64) -> Instant {
    let micros = (now.max(0.0) * 1_000_000.0) as i64;
    Instant::from_micros(micros)
}

fn random_seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(std::process::id() as u64);
    hasher.finish()
}

/// Single-threaded TUN data-path engine.
pub struct TunnelEngine {
    config: TunnelConfig,
    iface: Interface,
    device: VirtualDevice,
    sockets: SocketSet<'static>,
    flows: FlowTable,
    conns: HashMap<FlowKey, Conn>,
    fakeip: FakeIpTable,
    stats: TunnelStats,
    policy: Option<PolicyEngine>,
    rule_sink: Option<RuleEventSink>,
    owner_lookup: Arc<dyn FlowOwnerLookup>,
}

impl TunnelEngine {
    /// Create an engine with the given configuration.
    pub fn new(config: TunnelConfig) -> Self {
        let mut device = VirtualDevice::new(config.mtu);
        let mut iface_config = Config::new(HardwareAddress::Ip);
        iface_config.random_seed = random_seed();
        let mut iface = Interface::new(iface_config, &mut device, Instant::from_micros(0));
        let octets = STACK_IPV4_ADDRESS.octets();
        let stack_addr = Ipv4Address::new(octets[0], octets[1], octets[2], octets[3]);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(stack_addr), STACK_IPV4_PREFIX));
        });
        // Accept packets addressed to any unicast IPv4 destination and reply
        // with that destination as the source address (transparent proxy).
        iface.set_any_ip(true);
        let _ = iface.routes_mut().add_default_ipv4_route(stack_addr);

        let limits = FlowLimits {
            max_flows: config.max_flows.max(1),
            tcp_idle: config.idle_timeout.as_secs_f64(),
            udp_idle: 30.0,
        };
        let fakeip = FakeIpTable::new(
            crate::fakeip::DEFAULT_FAKE_IP_CAPACITY,
            config.fake_ip_ttl as f64,
        );
        let sockets = SocketSet::new(Vec::new());
        let policy = config
            .split_tunneling
            .as_ref()
            .map(|split| PolicyEngine::new(split.policy, &split.rules));
        Self {
            config,
            iface,
            device,
            sockets,
            flows: FlowTable::new(limits),
            conns: HashMap::new(),
            fakeip,
            stats: TunnelStats::default(),
            policy,
            rule_sink: None,
            owner_lookup: Arc::new(PlatformOwnerLookup),
        }
    }

    /// Replace the flow-owner resolver (tests use a fake; production uses
    /// [`PlatformOwnerLookup`]).
    pub fn set_owner_lookup(&mut self, lookup: Arc<dyn FlowOwnerLookup>) {
        self.owner_lookup = lookup;
    }

    /// Install a callback for `RuleMatched` notifications.
    pub fn set_rule_sink(&mut self, sink: RuleEventSink) {
        self.rule_sink = Some(sink);
    }

    /// Current configuration.
    pub fn config(&self) -> &TunnelConfig {
        &self.config
    }

    /// Update the Tor SOCKS5 port used for new connections (e.g. after Tor
    /// auto-recovery reallocated ports).
    pub fn set_socks_port(&mut self, port: u16) {
        self.config.socks_port = port;
    }

    /// Number of active guest TCP connections.
    pub fn active_connections(&self) -> usize {
        self.conns.len()
    }

    /// Counters collected so far.
    pub fn stats(&self) -> TunnelStats {
        self.stats
    }

    /// Read-only access to the fake-IP table (diagnostics/tests).
    pub fn fake_ip_table(&self) -> &FakeIpTable {
        &self.fakeip
    }

    /// Handle one inbound IPv4 packet from the TUN device and return packets
    /// that should be written back to it.
    pub fn feed(&mut self, packet: &[u8], now: f64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let Some(ip) = parse_ipv4(packet) else {
            self.stats.packets_dropped += 1;
            return out;
        };
        if ip.fragmented {
            self.stats.packets_dropped += 1;
            return out;
        }
        match ip.protocol {
            PROTO_UDP => {
                match handle_udp(packet, &mut self.fakeip, now, self.config.fake_ip_ttl) {
                    UdpAction::Reply(reply) => {
                        self.stats.udp_dns_answered += 1;
                        out.push(reply);
                    }
                    UdpAction::Drop => self.stats.packets_dropped += 1,
                }
                return out;
            }
            PROTO_TCP => {}
            // ICMP echo and every other protocol are intentionally not tunnelled.
            _ => {
                self.stats.packets_dropped += 1;
                return out;
            }
        }

        let Some(tcp) = TcpInfo::parse(packet, &ip) else {
            self.stats.packets_dropped += 1;
            return out;
        };
        if tcp.dst_port == 0 {
            self.stats.packets_dropped += 1;
            return out;
        }
        let key = FlowKey {
            proto: Proto::Tcp,
            src: IpAddr::V4(ip.src),
            src_port: tcp.src_port,
            dst: IpAddr::V4(ip.dst),
            dst_port: tcp.dst_port,
        };

        let existing = self.conns.contains_key(&key);
        if !existing && tcp.syn && !tcp.ack {
            // New connection: enforce the flow limit, then create a listening
            // socket on the destination port before feeding the SYN.
            if self.flows.open(key, now).is_err() {
                self.stats.packets_dropped += 1;
                return out;
            }
            let handle = self.add_listening_socket(tcp.dst_port);
            let local_dns = ip.dst == STACK_DNS_ADDRESS && tcp.dst_port == DNS_PORT;
            let host = if local_dns {
                None
            } else {
                let (host, _) = resolve_target(&self.fakeip, now, IpAddr::V4(ip.dst), tcp.dst_port);
                Some(host)
            };
            // Decide the split-tunneling action at SYN time and cache it on
            // the connection until it closes. Without split configuration (or
            // for the local DNS interceptor) everything except DNS uses Tor.
            let mut action = RuleAction::Tor;
            if !local_dns {
                if let Some(policy) = &self.policy {
                    let owner =
                        self.owner_lookup
                            .lookup_tcp(ip.src, tcp.src_port, ip.dst, tcp.dst_port);
                    let process = owner.as_ref().map(|owner| {
                        FlowProcess::with_name(owner.pid, owner.path.clone(), owner.name.clone())
                    });
                    let decision = policy.decide(process.as_ref());
                    action = decision.action;
                    if decision.matched.is_some() {
                        self.stats.rules_matched += 1;
                        if let Some(sink) = &self.rule_sink {
                            let label = process
                                .as_ref()
                                .map(FlowProcess::display_label)
                                .or_else(|| owner.as_ref().map(FlowOwner::label))
                                .unwrap_or_else(|| "unknown".to_owned());
                            sink(RuleMatchEvent {
                                process: label,
                                action,
                            });
                        }
                    }
                }
                match action {
                    RuleAction::Tor => self.stats.connections_tor += 1,
                    RuleAction::Direct => self.stats.connections_direct += 1,
                }
            }
            let conn = Conn {
                handle,
                dst_port: tcp.dst_port,
                host,
                action,
                local_dns,
                started: false,
                connector: None,
                upstream: None,
                pending_up: Vec::new(),
                up_offset: 0,
                pending_down: Vec::new(),
                down_offset: 0,
                dns_in: Vec::new(),
                upstream_eof: false,
                upstream_write_shutdown: false,
                guest_eof: false,
                close_sent: false,
                last_activity: now,
            };
            self.conns.insert(key, conn);
            self.stats.connections_total += 1;
        }

        let total_len = ip.total_len;
        self.device.rx.push_back(packet[..total_len].to_vec());
        self.drive(now, &mut out);
        self.pump_all(now);
        self.drive(now, &mut out);
        self.cleanup();
        out
    }

    /// Periodic work: connector results, data pumping, timers. Returns packets
    /// for the TUN device.
    pub fn tick(&mut self, now: f64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.pump_all(now);
        self.drive(now, &mut out);
        self.cleanup();
        out
    }

    /// Abort all active connections and emit their reset packets.
    pub fn shutdown(&mut self, now: f64) -> Vec<Vec<u8>> {
        for conn in self.conns.values() {
            self.sockets.get_mut::<tcp::Socket>(conn.handle).abort();
        }
        let mut out = Vec::new();
        self.drive(now, &mut out);
        for (key, conn) in self.conns.drain() {
            self.flows.close(&key);
            let _ = self.sockets.remove(conn.handle);
        }
        out
    }

    fn add_listening_socket(&mut self, dst_port: u16) -> SocketHandle {
        let rx = tcp::SocketBuffer::new(vec![0u8; self.config.socket_rx_buffer.max(1024)]);
        let tx = tcp::SocketBuffer::new(vec![0u8; self.config.socket_tx_buffer.max(1024)]);
        let mut socket = tcp::Socket::new(rx, tx);
        let _ = socket.listen(IpListenEndpoint {
            addr: None,
            port: dst_port,
        });
        self.sockets.add(socket)
    }

    fn drive(&mut self, now: f64, out: &mut Vec<Vec<u8>>) {
        let ts = to_smoltcp_instant(now);
        let _ = self.iface.poll(ts, &mut self.device, &mut self.sockets);
        out.append(&mut self.device.drain_tx());
    }

    fn pump_all(&mut self, now: f64) {
        let keys: Vec<FlowKey> = self.conns.keys().copied().collect();
        for key in keys {
            self.pump_conn(key, now);
        }
        self.flows.prune(now);
    }

    fn pump_conn(&mut self, key: FlowKey, now: f64) {
        let Some(mut conn) = self.conns.remove(&key) else {
            return;
        };

        let state = self.sockets.get_mut::<tcp::Socket>(conn.handle).state();

        // `Closed` sockets are cleaned up after the next poll so an abort()
        // can still emit its RST packet. `Listen` means the SYN never matched.
        if matches!(state, TcpState::Closed | TcpState::Listen) {
            self.conns.insert(key, conn);
            return;
        }

        let idle_limit = self.config.idle_timeout.as_secs_f64();
        if idle_limit > 0.0 && now - conn.last_activity > idle_limit {
            self.sockets.get_mut::<tcp::Socket>(conn.handle).abort();
            self.conns.insert(key, conn);
            return;
        }

        self.flows.set_state(
            &key,
            if state == TcpState::Established {
                FlowState::Established
            } else {
                FlowState::Closing
            },
        );

        // Start the upstream connector once the guest handshake is complete.
        if !conn.started && state == TcpState::Established {
            conn.started = true;
            if !conn.local_dns {
                let (tx, rx) = mpsc::channel();
                let host = conn.host.clone().unwrap_or_default();
                let port = conn.dst_port;
                let timeout = self.config.connect_timeout;
                let socks_port = self.config.socks_port;
                let socks_isolation = self.config.socks_isolation;
                let action = conn.action;
                let _ = std::thread::Builder::new()
                    .name("saya-tun-connect".to_owned())
                    .spawn(move || {
                        let result = match action {
                            RuleAction::Tor => open_host_tunnel_isolated(
                                socks_port,
                                &host,
                                port,
                                timeout,
                                socks_isolation,
                            ),
                            RuleAction::Direct => open_direct_tunnel(&host, port, timeout),
                        };
                        let _ = tx.send(result);
                    });
                conn.connector = Some(rx);
            }
        }

        // Collect the connector result if it has arrived.
        let mut connector_failed = false;
        if let Some(rx) = &conn.connector {
            match rx.try_recv() {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nonblocking(true);
                    let _ = stream.set_nodelay(true);
                    conn.upstream = Some(stream);
                    conn.connector = None;
                    conn.last_activity = now;
                }
                Ok(Err(_)) => {
                    conn.connector = None;
                    connector_failed = true;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    conn.connector = None;
                    connector_failed = true;
                }
            }
        }
        if connector_failed {
            self.stats.connections_failed += 1;
            self.sockets.get_mut::<tcp::Socket>(conn.handle).abort();
            self.conns.insert(key, conn);
            return;
        }

        let mut upstream_dead = false;
        {
            let socket = self.sockets.get_mut::<tcp::Socket>(conn.handle);

            // Guest -> engine.
            if socket.may_recv() {
                if conn.local_dns {
                    while socket.can_recv() && conn.dns_in.len() < 16 * 1024 {
                        let mut buf = [0u8; 4096];
                        match socket.recv_slice(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                conn.dns_in.extend_from_slice(&buf[..n]);
                                conn.last_activity = now;
                            }
                            Err(_) => break,
                        }
                    }
                    let answered = process_dns_stream(
                        &mut conn.dns_in,
                        &mut self.fakeip,
                        now,
                        self.config.fake_ip_ttl,
                        &mut conn.pending_down,
                    );
                    self.stats.tcp_dns_answered += answered;
                } else if conn.upstream.is_some()
                    && conn.pending_up_len() < self.config.pending_limit
                {
                    while socket.can_recv() && conn.pending_up_len() < self.config.pending_limit {
                        let mut buf = [0u8; 16 * 1024];
                        match socket.recv_slice(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                conn.push_up(&buf[..n]);
                                conn.last_activity = now;
                            }
                            Err(_) => break,
                        }
                    }
                } else if conn.upstream_eof {
                    // Upstream is gone; drain and discard so the guest can finish.
                    while socket.can_recv() {
                        let mut buf = [0u8; 4096];
                        match socket.recv_slice(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => conn.last_activity = now,
                        }
                    }
                }
            }

            // The guest sent FIN and all its data has been drained.
            if socket.state() == TcpState::CloseWait && !socket.can_recv() {
                conn.guest_eof = true;
            }

            // Engine -> guest: flush pending bytes into the socket.
            if socket.may_send() {
                while socket.can_send() && conn.down_offset < conn.pending_down.len() {
                    let remaining = &conn.pending_down[conn.down_offset..];
                    match socket.send_slice(remaining) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            conn.consume_down(n);
                            conn.last_activity = now;
                        }
                    }
                }
            }

            // Decide whether our sending half can be closed.
            let send_drained = conn.down_offset >= conn.pending_down.len();
            let should_close = if conn.local_dns {
                conn.guest_eof && conn.dns_in.is_empty() && send_drained
            } else {
                conn.upstream_eof && send_drained
            };
            if should_close && !conn.close_sent && socket.may_send() {
                socket.close();
                conn.close_sent = true;
            }
        }

        // Flush guest -> upstream and read upstream -> guest.
        let mut upstream_opt = conn.upstream.take();
        if let Some(upstream) = upstream_opt.as_mut() {
            while conn.up_offset < conn.pending_up.len() {
                match upstream.write(&conn.pending_up[conn.up_offset..]) {
                    Ok(0) => {
                        upstream_dead = true;
                        break;
                    }
                    Ok(n) => {
                        conn.consume_up(n);
                        conn.last_activity = now;
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        upstream_dead = true;
                        break;
                    }
                }
            }
            if conn.pending_up_len() == 0 && conn.guest_eof && !conn.upstream_write_shutdown {
                let _ = upstream.shutdown(Shutdown::Write);
                conn.upstream_write_shutdown = true;
            }

            if !conn.upstream_eof && conn.pending_down_len() < self.config.pending_limit {
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match upstream.read(&mut buf) {
                        Ok(0) => {
                            conn.upstream_eof = true;
                            break;
                        }
                        Ok(n) => {
                            conn.push_down(&buf[..n]);
                            conn.last_activity = now;
                            if conn.pending_down_len() >= self.config.pending_limit {
                                break;
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            conn.upstream_eof = true;
                            break;
                        }
                    }
                }
            }
        }
        conn.upstream = upstream_opt;

        if upstream_dead {
            self.stats.connections_failed += 1;
            self.sockets.get_mut::<tcp::Socket>(conn.handle).abort();
        } else if conn.last_activity == now {
            self.flows.touch(&key, now);
        }
        self.conns.insert(key, conn);
    }

    fn cleanup(&mut self) {
        let closed: Vec<FlowKey> = self
            .conns
            .iter()
            .filter_map(|(key, conn)| {
                let state = self.sockets.get_mut::<tcp::Socket>(conn.handle).state();
                matches!(state, TcpState::Closed | TcpState::Listen).then_some(*key)
            })
            .collect();
        for key in closed {
            if let Some(conn) = self.conns.remove(&key) {
                self.flows.close(&key);
                let _ = self.sockets.remove(conn.handle);
            }
        }
    }
}

/// Parse length-prefixed DNS-over-TCP queries from `stream`, append
/// length-prefixed answers to `out`; returns the number of answered queries.
fn process_dns_stream(
    stream: &mut Vec<u8>,
    table: &mut FakeIpTable,
    now: f64,
    ttl: u32,
    out: &mut Vec<u8>,
) -> u64 {
    let mut answered = 0u64;
    loop {
        if stream.len() < 2 {
            break;
        }
        let len = u16::from_be_bytes([stream[0], stream[1]]) as usize;
        if len == 0 || len > 16 * 1024 {
            stream.clear();
            break;
        }
        if stream.len() < 2 + len {
            break;
        }
        let msg = stream[2..2 + len].to_vec();
        if let Some(reply) = dns::respond(&msg, table, now, ttl) {
            let reply_len = reply.len() as u16;
            out.extend_from_slice(&reply_len.to_be_bytes());
            out.extend_from_slice(&reply);
            answered += 1;
        }
        stream.drain(..2 + len);
    }
    answered
}

/// Run the TUN data path until `shutdown` becomes `true`.
///
/// The function is blocking and owns the device; when it returns the device is
/// dropped (closing the Wintun session). The caller is responsible for
/// restoring routes/DNS.
pub fn run_tunnel(
    device: Box<dyn TunDevice>,
    config: TunnelConfig,
    shutdown: Arc<AtomicBool>,
) -> TunnelStats {
    let port = Arc::new(AtomicU16::new(config.socks_port));
    run_tunnel_with_port(device, config, port, shutdown)
}

/// Same as [`run_tunnel`], but the Tor SOCKS5 port is read from a shared
/// atomic on every iteration so it can be updated after Tor auto-recovery.
pub fn run_tunnel_with_port(
    device: Box<dyn TunDevice>,
    config: TunnelConfig,
    socks_port: Arc<AtomicU16>,
    shutdown: Arc<AtomicBool>,
) -> TunnelStats {
    run_tunnel_with_options(device, config, socks_port, shutdown, None)
}

/// Same as [`run_tunnel_with_port`] with an optional split-tunneling
/// `RuleMatched` event sink.
pub fn run_tunnel_with_options(
    device: Box<dyn TunDevice>,
    config: TunnelConfig,
    socks_port: Arc<AtomicU16>,
    shutdown: Arc<AtomicBool>,
    rule_sink: Option<RuleEventSink>,
) -> TunnelStats {
    let read_timeout = config.read_timeout;
    let mut engine = TunnelEngine::new(config);
    if let Some(sink) = rule_sink {
        engine.set_rule_sink(sink);
    }
    let start = std::time::Instant::now();
    while !shutdown.load(Ordering::SeqCst) {
        engine.set_socks_port(socks_port.load(Ordering::Relaxed));
        let now = start.elapsed().as_secs_f64();
        let outputs = match device.read_packet(read_timeout) {
            Some(packet) => engine.feed(&packet, now),
            None => engine.tick(now),
        };
        for packet in outputs {
            let _ = device.write_packet(&packet);
        }
    }
    let now = start.elapsed().as_secs_f64();
    for packet in engine.shutdown(now) {
        let _ = device.write_packet(&packet);
    }
    engine.stats()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fakeip::is_fake_ip;
    use crate::packet::{build_ipv4, build_udp, internet_checksum, PROTO_ICMP};
    use crate::udp::DNS_PORT;
    use saya_core::{AppRule, MatchKind, SplitPolicy};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant as StdInstant;

    // ------------------------------------------------------- packet builders

    fn dns_query(name: &str) -> Vec<u8> {
        let mut msg = vec![0xAB, 0xCD, 0x01, 0x00];
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        msg.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        msg
    }

    const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);

    #[derive(Debug, Clone, Copy)]
    struct TcpSegment<'a> {
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &'a [u8],
    }

    impl TcpSegment<'_> {
        fn has_flag(&self, flag: u8) -> bool {
            self.flags & flag != 0
        }
    }

    const FIN: u8 = 0x01;
    const SYN: u8 = 0x02;
    const RST: u8 = 0x04;
    const PSH: u8 = 0x08;
    const ACK: u8 = 0x10;

    #[allow(clippy::too_many_arguments)]
    fn build_tcp_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = Vec::with_capacity(TCP_HEADER_LEN + payload.len());
        tcp.extend_from_slice(&src_port.to_be_bytes());
        tcp.extend_from_slice(&dst_port.to_be_bytes());
        tcp.extend_from_slice(&seq.to_be_bytes());
        tcp.extend_from_slice(&ack.to_be_bytes());
        tcp.push(0x50); // data offset 5 words
        tcp.push(flags);
        tcp.extend_from_slice(&65535u16.to_be_bytes());
        tcp.extend_from_slice(&[0, 0]); // checksum placeholder
        tcp.extend_from_slice(&[0, 0]); // urgent pointer
        tcp.extend_from_slice(payload);
        let mut pseudo = Vec::with_capacity(12 + tcp.len());
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.push(0);
        pseudo.push(PROTO_TCP);
        pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(&tcp);
        let checksum = internet_checksum(&pseudo);
        tcp[16..18].copy_from_slice(&checksum.to_be_bytes());
        build_ipv4(src, dst, PROTO_TCP, &tcp)
    }

    /// Owned TCP segment metadata used by the test client callbacks.
    #[derive(Debug, Clone)]
    struct OwnedSegment {
        src: Ipv4Addr,
        seq: u32,
        flags: u8,
        payload: Vec<u8>,
    }

    impl OwnedSegment {
        fn has_flag(&self, flag: u8) -> bool {
            self.flags & flag != 0
        }
    }

    fn parse_tcp_owned(packet: &[u8]) -> Option<OwnedSegment> {
        parse_tcp(packet).map(|seg| OwnedSegment {
            src: seg.src,
            seq: seg.seq,
            flags: seg.flags,
            payload: seg.payload.to_vec(),
        })
    }

    fn parse_tcp(packet: &[u8]) -> Option<TcpSegment<'_>> {
        let ip = parse_ipv4(packet)?;
        if ip.protocol != PROTO_TCP || ip.header_len + TCP_HEADER_LEN > ip.total_len {
            return None;
        }
        let base = ip.header_len;
        let data_offset = ((packet[base + 12] >> 4) as usize) * 4;
        if data_offset < TCP_HEADER_LEN || base + data_offset > ip.total_len {
            return None;
        }
        Some(TcpSegment {
            src: ip.src,
            dst: ip.dst,
            src_port: u16::from_be_bytes([packet[base], packet[base + 1]]),
            dst_port: u16::from_be_bytes([packet[base + 2], packet[base + 3]]),
            seq: u32::from_be_bytes([
                packet[base + 4],
                packet[base + 5],
                packet[base + 6],
                packet[base + 7],
            ]),
            ack: u32::from_be_bytes([
                packet[base + 8],
                packet[base + 9],
                packet[base + 10],
                packet[base + 11],
            ]),
            flags: packet[base + 13],
            payload: &packet[base + data_offset..ip.total_len],
        })
    }

    fn engine() -> TunnelEngine {
        TunnelEngine::new(TunnelConfig {
            socks_port: 1, // closed port unless overridden
            ..TunnelConfig::default()
        })
    }

    fn query_dns(engine: &mut TunnelEngine, name: &str, now: f64) -> Ipv4Addr {
        let packet = build_udp(CLIENT, STACK_DNS_ADDRESS, 50000, DNS_PORT, &dns_query(name));
        let out = engine.feed(&packet, now);
        assert_eq!(out.len(), 1, "expected one DNS reply");
        let reply = &out[0];
        let ip = parse_ipv4(reply).unwrap();
        assert_eq!(ip.src, STACK_DNS_ADDRESS);
        assert_eq!(ip.dst, CLIENT);
        let assigned = Ipv4Addr::new(
            reply[reply.len() - 4],
            reply[reply.len() - 3],
            reply[reply.len() - 2],
            reply[reply.len() - 1],
        );
        assert!(is_fake_ip(assigned));
        assigned
    }

    // ------------------------------------------------------------- tests

    #[test]
    fn udp_dns_is_answered_and_other_traffic_is_dropped() {
        let mut engine = engine();
        let fake = query_dns(&mut engine, "example.com", 1.0);
        assert_eq!(
            engine.fake_ip_table().lookup(fake, 2.0),
            Some("example.com")
        );
        assert_eq!(engine.stats().udp_dns_answered, 1);

        // Non-DNS UDP (QUIC-like) is silently dropped.
        let udp = build_udp(CLIENT, Ipv4Addr::new(1, 1, 1, 1), 50000, 443, &[0u8; 32]);
        assert!(engine.feed(&udp, 2.0).is_empty());

        // ICMP echo is dropped.
        let icmp = build_ipv4(
            CLIENT,
            Ipv4Addr::new(8, 8, 8, 8),
            PROTO_ICMP,
            &[8, 0, 0, 0, 0, 1, 0, 1],
        );
        assert!(engine.feed(&icmp, 2.0).is_empty());

        // IPv6 and malformed packets are dropped.
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        assert!(engine.feed(&v6, 2.0).is_empty());
        assert!(engine.feed(&[0u8; 5], 2.0).is_empty());
        assert!(engine.stats().packets_dropped >= 4);
    }

    #[test]
    fn fragmented_tcp_is_dropped() {
        let mut engine = engine();
        let mut syn = build_tcp_packet(
            CLIENT,
            Ipv4Addr::new(1, 2, 3, 4),
            40000,
            80,
            1000,
            0,
            SYN,
            &[],
        );
        syn[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(engine.feed(&syn, 1.0).is_empty());
        assert_eq!(engine.active_connections(), 0);
    }

    /// Minimal TCP client that drives the engine and tracks sequence numbers.
    struct TestClient {
        engine: TunnelEngine,
        now: f64,
        dst: Ipv4Addr,
        dst_port: u16,
        sport: u16,
        seq: u32,
        ack: u32,
        server_seq: Option<u32>,
    }

    impl TestClient {
        fn new(engine: TunnelEngine, dst: Ipv4Addr, dst_port: u16, sport: u16) -> Self {
            Self {
                engine,
                now: 1.0,
                dst,
                dst_port,
                sport,
                seq: 1000,
                ack: 0,
                server_seq: None,
            }
        }

        fn send(&mut self, flags: u8, payload: &[u8]) -> Vec<Vec<u8>> {
            let packet = build_tcp_packet(
                CLIENT,
                self.dst,
                self.sport,
                self.dst_port,
                self.seq,
                self.ack,
                flags,
                payload,
            );
            let out = self.engine.feed(&packet, self.now);
            if flags & SYN != 0 || flags & FIN != 0 {
                self.seq = self.seq.wrapping_add(1);
            }
            self.seq = self.seq.wrapping_add(payload.len() as u32);
            out
        }

        fn tick(&mut self) -> Vec<Vec<u8>> {
            self.now += 0.01;
            self.engine.tick(self.now)
        }

        fn tick_for(
            &mut self,
            duration_ms: u64,
            mut on_packet: impl FnMut(&mut Self, OwnedSegment),
        ) {
            let deadline = StdInstant::now() + Duration::from_millis(duration_ms);
            loop {
                for packet in self.tick() {
                    if let Some(seg) = parse_tcp_owned(&packet) {
                        on_packet(self, seg);
                    }
                }
                if StdInstant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        fn ack_server(&mut self, ack: u32) -> Vec<Vec<u8>> {
            let packet = build_tcp_packet(
                CLIENT,
                self.dst,
                self.sport,
                self.dst_port,
                self.seq,
                ack,
                ACK,
                &[],
            );
            self.engine.feed(&packet, self.now)
        }

        fn connect(&mut self) -> Vec<Vec<u8>> {
            let syn_out = self.send(SYN, &[]);
            let syn_ack = syn_out
                .iter()
                .filter_map(|p| parse_tcp(p))
                .find(|s| s.has_flag(SYN) && s.has_flag(ACK))
                .expect("SYN-ACK expected");
            assert_eq!(syn_ack.src, self.dst);
            assert_eq!(syn_ack.dst, CLIENT);
            assert_eq!(syn_ack.src_port, self.dst_port);
            assert_eq!(syn_ack.dst_port, self.sport);
            // `send` already advanced our sequence number past the SYN.
            assert_eq!(syn_ack.ack, self.seq);
            self.server_seq = Some(syn_ack.seq);
            self.ack = syn_ack.seq.wrapping_add(1);
            self.send(ACK, &[])
        }
    }

    /// Mock SOCKS5 server that echoes data back after a successful CONNECT.
    fn spawn_socks_echo(
        expected_host: &'static str,
        expected_port: u16,
    ) -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(AtomicUsize::new(0));
        let seen_clone = Arc::clone(&seen);
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut greet = [0u8; 3];
            if stream.read_exact(&mut greet).is_err() {
                return;
            }
            let _ = stream.write_all(&[5, 0]);
            let mut head = [0u8; 4];
            if stream.read_exact(&mut head).is_err() {
                return;
            }
            let host = match head[3] {
                3 => {
                    let mut len = [0u8; 1];
                    stream.read_exact(&mut len).unwrap();
                    let mut host = vec![0u8; len[0] as usize];
                    stream.read_exact(&mut host).unwrap();
                    String::from_utf8_lossy(&host).into_owned()
                }
                1 => {
                    let mut octets = [0u8; 4];
                    stream.read_exact(&mut octets).unwrap();
                    Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]).to_string()
                }
                other => panic!("unexpected ATYP={other}"),
            };
            let mut port_bytes = [0u8; 2];
            stream.read_exact(&mut port_bytes).unwrap();
            assert_eq!(host, expected_host);
            assert_eq!(u16::from_be_bytes(port_bytes), expected_port);
            let _ = stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80]);
            seen_clone.store(1, Ordering::SeqCst);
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
        (port, seen)
    }

    /// Plain TCP echo server used as the "direct" destination.
    fn spawn_direct_echo() -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(AtomicUsize::new(0));
        let seen_clone = Arc::clone(&seen);
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            seen_clone.store(1, Ordering::SeqCst);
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
        (port, seen)
    }

    /// Install a mock owner resolver returning the same owner for every flow.
    fn owner_lookup(owner: Option<FlowOwner>) -> Arc<dyn FlowOwnerLookup> {
        struct MockOwner(Option<FlowOwner>);
        impl FlowOwnerLookup for MockOwner {
            fn lookup_tcp(
                &self,
                _local_addr: Ipv4Addr,
                _local_port: u16,
                _remote_addr: Ipv4Addr,
                _remote_port: u16,
            ) -> Option<FlowOwner> {
                self.0.clone()
            }
        }
        Arc::new(MockOwner(owner))
    }

    /// Complete a TCP handshake, send `payload` and collect the echoed bytes.
    /// The connector thread may need a few ticks before data flows.
    fn echo_roundtrip(client: &mut TestClient, payload: &[u8], timeout_ms: u64) -> Vec<u8> {
        client.connect();
        client.send(PSH | ACK, payload);
        let mut echoed = Vec::new();
        let mut expected_server_seq = client.ack;
        let deadline = StdInstant::now() + Duration::from_millis(timeout_ms);
        while StdInstant::now() < deadline && echoed.len() < payload.len() {
            for packet in client.tick() {
                if let Some(seg) = parse_tcp_owned(&packet) {
                    if seg.src == client.dst && !seg.payload.is_empty() {
                        if seg.seq == expected_server_seq {
                            echoed.extend_from_slice(&seg.payload);
                            expected_server_seq =
                                expected_server_seq.wrapping_add(seg.payload.len() as u32);
                        }
                        let ack_end = seg.seq.wrapping_add(seg.payload.len() as u32);
                        let _ = client.ack_server(ack_end);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        client.ack = expected_server_seq;
        echoed
    }

    fn split_settings(policy: SplitPolicy, rules: Vec<AppRule>) -> SplitTunnelingSettings {
        SplitTunnelingSettings { policy, rules }
    }

    fn path_rule(app: &str, action: RuleAction) -> AppRule {
        AppRule {
            app: app.to_owned(),
            action,
            match_by: MatchKind::Path,
        }
    }

    #[test]
    fn split_direct_rule_connects_directly_without_tor() {
        let (echo_port, direct_seen) = spawn_direct_echo();
        let (socks_port, socks_seen) = spawn_socks_echo("127.0.0.1", echo_port);
        let split = split_settings(
            SplitPolicy::AllExceptListed,
            vec![path_rule(r"C:\Apps\direct.exe", RuleAction::Direct)],
        );
        let mut engine = TunnelEngine::new(TunnelConfig {
            socks_port,
            split_tunneling: Some(split),
            ..TunnelConfig::default()
        });
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let events_clone = Arc::clone(&events);
        engine.set_rule_sink(Arc::new(move |event| {
            events_clone.lock().unwrap().push(event);
        }));
        engine.set_owner_lookup(owner_lookup(Some(FlowOwner::with_path(
            7,
            Some(r"C:\Apps\direct.exe".to_owned()),
        ))));

        // Resolve a hostname to a fake IP, then connect to it: the Direct
        // connector resolves the hostname through the system resolver.
        let fake = query_dns(&mut engine, "127.0.0.1", 0.5);
        let mut client = TestClient::new(engine, fake, echo_port, 41000);
        let echoed = echo_roundtrip(&mut client, b"direct", 1500);
        assert_eq!(echoed, b"direct");
        assert_eq!(direct_seen.load(Ordering::SeqCst), 1, "direct echo used");
        assert_eq!(socks_seen.load(Ordering::SeqCst), 0, "Tor SOCKS untouched");
        assert_eq!(client.engine.stats().connections_direct, 1);
        assert_eq!(client.engine.stats().connections_tor, 0);
        assert_eq!(client.engine.stats().rules_matched, 1);
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, RuleAction::Direct);
        assert!(events[0].process.contains("direct.exe"));
    }

    #[test]
    fn split_unknown_owner_falls_back_to_tor_default_not_direct() {
        let (socks_port, socks_seen) = spawn_socks_echo("1.2.3.4", 80);
        let split = split_settings(
            SplitPolicy::AllExceptListed,
            vec![path_rule(r"C:\Apps\direct.exe", RuleAction::Direct)],
        );
        let mut engine = TunnelEngine::new(TunnelConfig {
            socks_port,
            split_tunneling: Some(split),
            ..TunnelConfig::default()
        });
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let events_clone = Arc::clone(&events);
        engine.set_rule_sink(Arc::new(move |event| {
            events_clone.lock().unwrap().push(event);
        }));
        engine.set_owner_lookup(owner_lookup(None));

        let mut client = TestClient::new(engine, Ipv4Addr::new(1, 2, 3, 4), 80, 41001);
        let echoed = echo_roundtrip(&mut client, b"tor-default", 1500);
        assert_eq!(echoed, b"tor-default");
        assert_eq!(socks_seen.load(Ordering::SeqCst), 1, "default must use Tor");
        assert!(events.lock().unwrap().is_empty());
        assert_eq!(client.engine.stats().connections_tor, 1);
        assert_eq!(client.engine.stats().connections_direct, 0);
        assert_eq!(client.engine.stats().rules_matched, 0);
    }

    #[test]
    fn split_only_listed_routes_matching_process_to_tor() {
        let (socks_port, socks_seen) = spawn_socks_echo("1.2.3.4", 80);
        let split = split_settings(
            SplitPolicy::OnlyListed,
            vec![path_rule(r"C:\Apps\torapp.exe", RuleAction::Tor)],
        );
        let mut engine = TunnelEngine::new(TunnelConfig {
            socks_port,
            split_tunneling: Some(split),
            ..TunnelConfig::default()
        });
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let events_clone = Arc::clone(&events);
        engine.set_rule_sink(Arc::new(move |event| {
            events_clone.lock().unwrap().push(event);
        }));
        engine.set_owner_lookup(owner_lookup(Some(FlowOwner::with_path(
            8,
            Some(r"C:\Apps\torapp.exe".to_owned()),
        ))));

        let mut client = TestClient::new(engine, Ipv4Addr::new(1, 2, 3, 4), 80, 41002);
        let echoed = echo_roundtrip(&mut client, b"only-tor", 1500);
        assert_eq!(echoed, b"only-tor");
        assert_eq!(socks_seen.load(Ordering::SeqCst), 1);
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, RuleAction::Tor);
        assert!(events[0].process.contains("torapp.exe"));
    }

    #[test]
    fn split_only_listed_unlisted_process_goes_direct() {
        let (echo_port, direct_seen) = spawn_direct_echo();
        let (socks_port, socks_seen) = spawn_socks_echo("127.0.0.1", echo_port);
        let split = split_settings(
            SplitPolicy::OnlyListed,
            vec![path_rule(r"C:\Apps\torapp.exe", RuleAction::Tor)],
        );
        let mut engine = TunnelEngine::new(TunnelConfig {
            socks_port,
            split_tunneling: Some(split),
            ..TunnelConfig::default()
        });
        engine.set_owner_lookup(owner_lookup(Some(FlowOwner::with_path(
            9,
            Some(r"C:\Apps\browser.exe".to_owned()),
        ))));
        let fake = query_dns(&mut engine, "127.0.0.1", 0.5);
        let mut client = TestClient::new(engine, fake, echo_port, 41003);
        let echoed = echo_roundtrip(&mut client, b"default-direct", 1500);
        assert_eq!(echoed, b"default-direct");
        assert_eq!(direct_seen.load(Ordering::SeqCst), 1);
        assert_eq!(socks_seen.load(Ordering::SeqCst), 0);
        assert_eq!(client.engine.stats().connections_direct, 1);
        assert_eq!(client.engine.stats().connections_tor, 0);
        assert_eq!(client.engine.stats().rules_matched, 0);
    }

    /// Mock SOCKS5 server that rejects every CONNECT.
    fn spawn_socks_reject() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut greet = [0u8; 3];
                let _ = stream.read_exact(&mut greet);
                let _ = stream.write_all(&[5, 0]);
                let mut buf = [0u8; 300];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
            }
        });
        port
    }

    #[test]
    fn tcp_connection_is_relayed_through_mock_socks_with_half_close() {
        let (socks_port, seen) = spawn_socks_echo("example.com", 80);
        let engine = TunnelEngine::new(TunnelConfig {
            socks_port,
            idle_timeout: Duration::from_secs(30),
            ..TunnelConfig::default()
        });
        let mut client = TestClient::new(engine, Ipv4Addr::new(1, 2, 3, 4), 80, 40000);
        // Resolve example.com to a fake IP first, then connect to it.
        client.engine.config.socks_port = socks_port;
        let fake = {
            let packet = build_udp(
                CLIENT,
                STACK_DNS_ADDRESS,
                50000,
                DNS_PORT,
                &dns_query("example.com"),
            );
            let out = client.engine.feed(&packet, 0.5);
            let reply = &out[0];
            Ipv4Addr::new(
                reply[reply.len() - 4],
                reply[reply.len() - 3],
                reply[reply.len() - 2],
                reply[reply.len() - 1],
            )
        };
        client.dst = fake;

        client.connect();
        assert_eq!(client.engine.active_connections(), 1);

        // Send data right after the handshake; the connector attaches in the
        // background and forwards it to the echo server. Acknowledge every
        // server segment so no retransmission duplicates the echo.
        client.send(PSH | ACK, b"ping");
        let mut echoed = Vec::new();
        let mut expected_server_seq = client.ack;
        let deadline = StdInstant::now() + Duration::from_millis(1500);
        while StdInstant::now() < deadline && echoed.len() < 4 {
            for packet in client.tick() {
                if let Some(seg) = parse_tcp_owned(&packet) {
                    if seg.src == fake && !seg.payload.is_empty() {
                        if seg.seq == expected_server_seq {
                            echoed.extend_from_slice(&seg.payload);
                            expected_server_seq =
                                expected_server_seq.wrapping_add(seg.payload.len() as u32);
                        }
                        let ack_end = seg.seq.wrapping_add(seg.payload.len() as u32);
                        let _ = client.ack_server(ack_end);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(seen.load(Ordering::SeqCst), 1, "SOCKS CONNECT happened");
        assert_eq!(echoed, b"ping");
        // Keep our ACK number current before closing.
        client.ack = expected_server_seq;
        let _ = client.ack_server(expected_server_seq);

        // Half-close from the guest side; the echo server answers with FIN.
        client.send(FIN | ACK, &[]);
        let mut saw_fin = false;
        let deadline = StdInstant::now() + Duration::from_millis(1200);
        while StdInstant::now() < deadline && !saw_fin {
            for packet in client.tick() {
                if let Some(seg) = parse_tcp_owned(&packet) {
                    if seg.src == fake && seg.has_flag(FIN) {
                        saw_fin = true;
                        let _ = client.ack_server(seg.seq.wrapping_add(1));
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            saw_fin,
            "server side must close with FIN after guest half-close"
        );

        // Finish the close handshake so the connection is recycled.
        let mut closed = false;
        for _ in 0..100 {
            for packet in client.tick() {
                if let Some(seg) = parse_tcp_owned(&packet) {
                    if seg.src == fake && seg.has_flag(FIN) {
                        let _ = client.ack_server(seg.seq.wrapping_add(1));
                    }
                }
            }
            if client.engine.active_connections() == 0 {
                closed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(closed, "connection should be cleaned up after close");
    }

    #[test]
    fn failed_socks_connect_resets_guest_connection() {
        let socks_port = spawn_socks_reject();
        let engine = TunnelEngine::new(TunnelConfig {
            socks_port,
            ..TunnelConfig::default()
        });
        let mut client = TestClient::new(engine, Ipv4Addr::new(1, 2, 3, 4), 80, 40001);
        client.connect();
        let mut saw_rst = false;
        client.tick_for(1500, |_client, seg| {
            if seg.src == Ipv4Addr::new(1, 2, 3, 4) && seg.has_flag(RST) {
                saw_rst = true;
            }
        });
        assert!(saw_rst, "failed upstream CONNECT must reset the guest");
        let mut cleaned = false;
        for _ in 0..100 {
            for _ in client.tick() {}
            if client.engine.active_connections() == 0 {
                cleaned = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(cleaned);
        assert_eq!(client.engine.stats().connections_failed, 1);
    }

    #[test]
    fn tcp_dns_to_virtual_address_is_answered_locally() {
        let engine = engine(); // SOCKS port is closed; must not be used
        let mut client = TestClient::new(engine, STACK_DNS_ADDRESS, DNS_PORT, 40002);
        client.connect();

        let query = dns_query("tcp.example");
        let mut framed = Vec::new();
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(&query);
        let out = client.send(PSH | ACK, &framed);
        // The answer might be emitted immediately or on a following tick.
        let mut dns_bytes = Vec::new();
        for packet in out {
            if let Some(seg) = parse_tcp(&packet) {
                if seg.src == STACK_DNS_ADDRESS && !seg.payload.is_empty() {
                    dns_bytes.extend_from_slice(seg.payload);
                }
            }
        }
        if dns_bytes.len() < 2 {
            client.tick_for(200, |_client, seg| {
                if seg.src == STACK_DNS_ADDRESS && !seg.payload.is_empty() {
                    dns_bytes.extend_from_slice(&seg.payload);
                }
            });
        }
        assert!(dns_bytes.len() >= 2, "expected DNS-over-TCP response");
        let len = u16::from_be_bytes([dns_bytes[0], dns_bytes[1]]) as usize;
        assert!(dns_bytes.len() >= 2 + len);
        let reply = &dns_bytes[2..2 + len];
        // Response flags: QR=1, RCODE=0.
        assert_eq!(reply[2] & 0x80, 0x80);
        assert_eq!(reply[3] & 0x0F, 0);
        let ip = Ipv4Addr::new(
            reply[reply.len() - 4],
            reply[reply.len() - 3],
            reply[reply.len() - 2],
            reply[reply.len() - 1],
        );
        assert!(is_fake_ip(ip));
        assert_eq!(
            client.engine.fake_ip_table().lookup(ip, 2.0),
            Some("tcp.example")
        );
        assert_eq!(client.engine.stats().tcp_dns_answered, 1);
    }

    #[test]
    fn flow_limit_drops_extra_syns() {
        let mut engine = TunnelEngine::new(TunnelConfig {
            max_flows: 1,
            ..TunnelConfig::default()
        });
        let syn1 = build_tcp_packet(CLIENT, Ipv4Addr::new(1, 1, 1, 1), 40000, 80, 1, 0, SYN, &[]);
        let out1 = engine.feed(&syn1, 1.0);
        assert!(out1
            .iter()
            .filter_map(|p| parse_tcp(p))
            .any(|s| s.has_flag(SYN)));
        let syn2 = build_tcp_packet(CLIENT, Ipv4Addr::new(1, 1, 1, 1), 40001, 80, 1, 0, SYN, &[]);
        assert!(engine.feed(&syn2, 1.0).is_empty());
        assert_eq!(engine.active_connections(), 1);
    }

    #[derive(Default)]
    struct MockTunState {
        rx: VecDeque<Vec<u8>>,
        tx: Vec<Vec<u8>>,
    }

    #[derive(Clone)]
    struct MockTun(Arc<std::sync::Mutex<MockTunState>>);

    impl TunDevice for MockTun {
        fn read_packet(&self, timeout: Duration) -> Option<Vec<u8>> {
            if let Some(packet) = self.0.lock().unwrap().rx.pop_front() {
                return Some(packet);
            }
            std::thread::sleep(timeout.min(Duration::from_millis(2)));
            self.0.lock().unwrap().rx.pop_front()
        }
        fn write_packet(&self, packet: &[u8]) -> bool {
            self.0.lock().unwrap().tx.push(packet.to_vec());
            true
        }
        fn name(&self) -> &str {
            "SayaTest"
        }
    }

    #[test]
    fn run_tunnel_exchanges_packets_with_tun_device() {
        let state = Arc::new(std::sync::Mutex::new(MockTunState::default()));
        let device = MockTun(Arc::clone(&state));
        let query = build_udp(
            CLIENT,
            STACK_DNS_ADDRESS,
            50000,
            DNS_PORT,
            &dns_query("run.test"),
        );
        state.lock().unwrap().rx.push_back(query);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_thread = Arc::clone(&shutdown);
        let handle = std::thread::spawn(move || {
            run_tunnel(
                Box::new(device),
                TunnelConfig {
                    read_timeout: Duration::from_millis(5),
                    ..TunnelConfig::default()
                },
                shutdown_thread,
            )
        });
        let deadline = StdInstant::now() + Duration::from_secs(2);
        while StdInstant::now() < deadline {
            if !state.lock().unwrap().tx.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        shutdown.store(true, Ordering::SeqCst);
        let stats = handle.join().unwrap();
        assert_eq!(stats.udp_dns_answered, 1);
        let tx = state.lock().unwrap().tx.clone();
        assert_eq!(tx.len(), 1);
        assert!(parse_ipv4(&tx[0]).is_some());
    }
}
