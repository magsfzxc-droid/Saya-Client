//! M8 Android core (`cdylib`, JNI).
//!
//! The Kotlin `VpnService` creates the Android TUN interface and passes its
//! file descriptor to [`Java_com_saya_client_MobileCore_nativeStart`].  This
//! crate then:
//!
//! 1. bootstraps an embedded **Arti** Tor client (pure Rust, `rustls`) with
//!    private state/cache directories supplied by the app;
//! 2. exposes a loopback SOCKS5 proxy (`127.0.0.1:<socks_port>`, default 9150)
//!    backed by `TorClient::connect` (domain targets are resolved by Tor);
//! 3. runs the Saya userspace TCP/IP engine from `saya-tunnel` over the TUN fd
//!    (DNS fake-IP, TCP through Tor, UDP/ICMP/IPv6 fail-closed), with the
//!    Android VpnService providing per-app routing and IPv6 blocking.
//!
//! Status/logs are exposed to Kotlin as a JSON snapshot via
//! [`Java_com_saya_client_MobileCore_nativeStatus`].

// Android-only implementation. On host targets (used by workspace-wide
// `cargo clippy`/`cargo test` in CI) this crate is intentionally empty: the
// JNI/TUN code needs Android's libc and would otherwise drag the whole Arti
// graph into every host build.
#![cfg(target_os = "android")]

use std::collections::BTreeSet;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BridgeConfigBuilder, CfgPath, PtTransportName, TorClientConfigBuilder};
use arti_client::status::{BlockageKind, BootstrapStatus};
use arti_client::{BootstrapBehavior, TorClient, TorClientConfig};
use futures::StreamExt;
use jni::objects::{JObject, JString};
use jni::sys::{jint, jstring};
use jni::JNIEnv;
use saya_platform::TunDevice;
use saya_tunnel::{run_tunnel_with_options, TunnelConfig};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const DEFAULT_SOCKS_PORT: u16 = 9150;
const MAX_LOGS: usize = 64;
/// Direct Tor bootstrap should normally finish well within a minute; if the
/// network silently drops Tor traffic, fail visibly instead of spinning
/// forever in the "bootstrapping" state.
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(120);
/// Snowflake/WebTunnel obfuscation needs extra time to find a working bridge.
const BRIDGE_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(180);
const BOOTSTRAP_TICK: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Serialize)]
struct MobileStatus {
    state: String,
    message: String,
    socks_port: u16,
    bootstrapped: bool,
    logs: Vec<String>,
}

static STATUS: Mutex<MobileStatus> = Mutex::new(MobileStatus {
    state: String::new(),
    message: String::new(),
    socks_port: 0,
    bootstrapped: false,
    logs: Vec::new(),
});
static CORE: Mutex<Option<CoreHandle>> = Mutex::new(None);
static NEXT_GEN: AtomicU64 = AtomicU64::new(1);
static CURRENT_GEN: AtomicU64 = AtomicU64::new(0);

struct CoreHandle {
    shutdown: Arc<AtomicBool>,
    socks_port: Arc<AtomicU16>,
    tun_state: Arc<Mutex<TunFdState>>,
    thread: Option<JoinHandle<()>>,
}

/// Shared ownership of the VpnService TUN descriptor. Kotlin detaches the fd
/// and hands it to Rust; `nativeStop` can close it immediately (even while
/// Arti is still bootstrapping) so the VPN interface is torn down at once.
struct TunFdState {
    fd: RawFd,
    closed: bool,
}

impl TunFdState {
    fn close(&mut self) {
        if !self.closed && self.fd >= 0 {
            // SAFETY: fd is owned by this state and is closed at most once.
            unsafe {
                libc::close(self.fd);
            }
        }
        self.fd = -1;
        self.closed = true;
    }
}

/// Closes the TUN fd on every `run_core` exit path, including bootstrap errors.
struct TunGuard {
    state: Arc<Mutex<TunFdState>>,
}

impl Drop for TunGuard {
    fn drop(&mut self) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).close();
    }
}

fn log_line(message: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut status = STATUS.lock().unwrap_or_else(|p| p.into_inner());
    status.logs.push(format!("[{now}] {message}"));
    if status.logs.len() > MAX_LOGS {
        let excess = status.logs.len() - MAX_LOGS;
        status.logs.drain(0..excess);
    }
}

fn set_status(state: &str, message: &str, socks_port: Option<u16>, bootstrapped: Option<bool>) {
    {
        let mut status = STATUS.lock().unwrap_or_else(|p| p.into_inner());
        state.clone_into(&mut status.state);
        message.clone_into(&mut status.message);
        if let Some(port) = socks_port {
            status.socks_port = port;
        }
        if let Some(done) = bootstrapped {
            status.bootstrapped = done;
        }
    }
    log_line(&format!("{state}: {message}"));
}

fn blockage_ru(kind: BlockageKind) -> &'static str {
    match kind {
        BlockageKind::Disabled => "ожидание запуска",
        BlockageKind::Offline => "нет доступа к сети",
        BlockageKind::Filtering => "соединение фильтруется",
        BlockageKind::CantReachTor => "сеть Tor недоступна",
        BlockageKind::ClockSkewed => "неверные дата/время устройства",
        BlockageKind::CantBootstrap => "не удаётся получить данные сети Tor",
        _ => "Tor не может продолжить подключение",
    }
}

fn bootstrap_message(status: &BootstrapStatus) -> String {
    let percent = (status.as_frac() * 100.0).round().clamp(0.0, 100.0) as u32;
    match status.blocked() {
        Some(blocked) => format!("Tor: {percent}% — {}", blockage_ru(blocked.kind())),
        None => format!("Tor: {percent}%"),
    }
}

fn current_status_json() -> String {
    let status = STATUS.lock().unwrap_or_else(|p| p.into_inner()).clone();
    serde_json::to_string(&status).unwrap_or_else(|_| {
        "{\"state\":\"error\",\"message\":\"status serialization failed\",\"socks_port\":0,\"bootstrapped\":false,\"logs\":[]}".to_owned()
    })
}

/// Android TUN device backed by the shared VpnService fd.
struct AndroidTun {
    state: Arc<Mutex<TunFdState>>,
    name: String,
}

impl AndroidTun {
    fn new(state: Arc<Mutex<TunFdState>>) -> Self {
        Self {
            state,
            name: "saya-android0".to_owned(),
        }
    }
}

impl TunDevice for AndroidTun {
    fn read_packet(&self, timeout: Duration) -> Option<Vec<u8>> {
        // The lock is held at most for the poll timeout (5 ms in the tunnel
        // thread), so `nativeStop` can close the fd without a long UI stall.
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closed || state.fd < 0 {
            return None;
        }
        let fd = state.fd;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: pfd is a valid pollfd for the duration of the call.
        let ready = unsafe { libc::poll(&mut pfd, 1, millis) };
        if ready <= 0 {
            return None;
        }
        if (pfd.revents & libc::POLLNVAL) != 0 {
            state.close();
            return None;
        }
        if (pfd.revents & libc::POLLIN) == 0 {
            return None;
        }
        let mut buf = vec![0u8; 65_536];
        // SAFETY: buf is writable for its full length.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            buf.truncate(n as usize);
            Some(buf)
        } else {
            None
        }
    }

    fn write_packet(&self, packet: &[u8]) -> bool {
        if packet.is_empty() {
            return false;
        }
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closed || state.fd < 0 {
            return false;
        }
        let fd = state.fd;
        // SAFETY: packet is readable for its full length.
        let n = unsafe { libc::write(fd, packet.as_ptr().cast(), packet.len()) };
        n == packet.len() as isize
    }

    fn name(&self) -> &str {
        &self.name
    }
}

/// Start the embedded Arti Tor client and the Saya tunnel engine.
///
/// Returns `0` when the background thread was started, negative on immediate
/// argument errors (details are available via `nativeStatus`).
#[no_mangle]
pub extern "system" fn Java_com_saya_client_MobileCore_nativeStart(
    mut env: JNIEnv,
    _this: JObject,
    fd: jint,
    state_dir: JString,
    cache_dir: JString,
    socks_port: jint,
    bridge_lines: JString,
    pt_path: JString,
) -> jint {
    if fd < 0 {
        set_status("error", "некорректный TUN-дескриптор", None, Some(false));
        return -1;
    }
    let state_dir: String = match env.get_string(&state_dir) {
        Ok(value) => value.into(),
        Err(_) => {
            set_status("error", "не передана директория state", None, Some(false));
            return -2;
        }
    };
    let cache_dir: String = match env.get_string(&cache_dir) {
        Ok(value) => value.into(),
        Err(_) => {
            set_status("error", "не передана директория cache", None, Some(false));
            return -2;
        }
    };
    let bridge_lines: String = match env.get_string(&bridge_lines) {
        Ok(value) => value.into(),
        Err(_) => {
            set_status("error", "не переданы строки мостов", None, Some(false));
            return -2;
        }
    };
    let pt_path: String = match env.get_string(&pt_path) {
        Ok(value) => value.into(),
        Err(_) => {
            set_status("error", "не передан путь к PT-бинарнику", None, Some(false));
            return -2;
        }
    };
    let requested_port = u16::try_from(socks_port).unwrap_or(DEFAULT_SOCKS_PORT);
    let mut core = CORE.lock().unwrap_or_else(|p| p.into_inner());
    if core.is_some() {
        log_line("nativeStart вызван повторно при работающем ядре");
        return 1;
    }
    let generation = NEXT_GEN.fetch_add(1, Ordering::SeqCst);
    CURRENT_GEN.store(generation, Ordering::SeqCst);
    let shutdown = Arc::new(AtomicBool::new(false));
    let socks_atomic = Arc::new(AtomicU16::new(0));
    set_status("starting", "запуск Arti и TUN-движка", Some(0), Some(false));
    if let Err(err) = std::fs::create_dir_all(&state_dir) {
        set_status(
            "error",
            &format!("не удалось создать state dir: {err}"),
            None,
            Some(false),
        );
        return -3;
    }
    if let Err(err) = std::fs::create_dir_all(&cache_dir) {
        set_status(
            "error",
            &format!("не удалось создать cache dir: {err}"),
            None,
            Some(false),
        );
        return -3;
    }
    let tun_state = Arc::new(Mutex::new(TunFdState { fd, closed: false }));
    let thread_shutdown = Arc::clone(&shutdown);
    let thread_socks = Arc::clone(&socks_atomic);
    let thread_tun = Arc::clone(&tun_state);
    let thread = std::thread::Builder::new()
        .name("saya-mobile-core".to_owned())
        .spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                run_core(
                    generation,
                    thread_tun,
                    state_dir,
                    cache_dir,
                    requested_port,
                    bridge_lines,
                    pt_path,
                    thread_shutdown,
                    thread_socks,
                );
            }));
            if result.is_err() {
                log_line("core thread panicked");
                if CURRENT_GEN.load(Ordering::SeqCst) == generation {
                    set_status(
                        "error",
                        "внутренняя ошибка ядра Android (panic); подробности в logcat",
                        None,
                        Some(false),
                    );
                }
            }
        });
    match thread {
        Ok(handle) => {
            *core = Some(CoreHandle {
                shutdown,
                socks_port: socks_atomic,
                tun_state,
                thread: Some(handle),
            });
            0
        }
        Err(err) => {
            CURRENT_GEN.store(0, Ordering::SeqCst);
            set_status(
                "error",
                &format!("не удалось запустить поток ядра: {err}"),
                None,
                Some(false),
            );
            -4
        }
    }
}

fn run_core(
    generation: u64,
    tun_state: Arc<Mutex<TunFdState>>,
    state_dir: String,
    cache_dir: String,
    requested_port: u16,
    bridge_lines: String,
    pt_path: String,
    shutdown: Arc<AtomicBool>,
    socks_atomic: Arc<AtomicU16>,
) {
    // Owns the TUN fd for the whole lifetime of this run and closes it on every
    // return path (runtime/config/bootstrap/bind/spawn errors and normal stop).
    let _tun_guard = TunGuard {
        state: Arc::clone(&tun_state),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            log_line(&format!("tokio runtime error: {err}"));
            if CURRENT_GEN.load(Ordering::SeqCst) == generation {
                set_status(
                    "error",
                    "не удалось создать Tokio runtime",
                    None,
                    Some(false),
                );
            }
            return;
        }
    };
    let bridge_count = bridge_lines
        .lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        })
        .count();
    let use_bridges = bridge_count > 0;
    let bootstrap_timeout = if use_bridges {
        BRIDGE_BOOTSTRAP_TIMEOUT
    } else {
        BOOTSTRAP_TIMEOUT
    };
    if use_bridges {
        log_line(&format!("Tor: настроено мостов: {bridge_count}"));
    }
    let shutdown_after = Arc::clone(&shutdown);
    runtime.block_on(async move {
        let config = match build_tor_config(&state_dir, &cache_dir, &bridge_lines, &pt_path) {
            Ok(cfg) => cfg,
            Err(err) => {
                log_line(&format!("config error: {err}"));
                if CURRENT_GEN.load(Ordering::SeqCst) == generation {
                    set_status(
                        "error",
                        &format!("ошибка конфигурации Tor: {err}"),
                        None,
                        Some(false),
                    );
                }
                return;
            }
        };
        // Use manual bootstrap so the UI can show Arti's real progress instead
        // of an opaque "connecting" state. `create_bootstrapped` can retry
        // forever when Tor traffic is silently dropped (common on mobile
        // networks/firewalls), so the loop below also has a hard deadline.
        let tor = match TorClient::builder()
            .config(config)
            .bootstrap_behavior(BootstrapBehavior::Manual)
            .create_unbootstrapped_async()
            .await
        {
            Ok(client) => client,
            Err(err) => {
                log_line(&format!("arti client create error: {err}"));
                if CURRENT_GEN.load(Ordering::SeqCst) == generation {
                    set_status(
                        "error",
                        &format!("не удалось создать клиент Tor: {err}"),
                        None,
                        Some(false),
                    );
                }
                return;
            }
        };
        if shutdown.load(Ordering::SeqCst) {
            return;
        }
        set_status("bootstrapping", "Tor: 0%", Some(0), Some(false));
        let mut bootstrap_events = tor.bootstrap_events();
        let bootstrap = tor.bootstrap();
        tokio::pin!(bootstrap);
        let mut ticker = tokio::time::interval(BOOTSTRAP_TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let deadline = tokio::time::sleep(bootstrap_timeout);
        tokio::pin!(deadline);
        let mut last_message = String::new();
        loop {
            tokio::select! {
                result = &mut bootstrap => {
                    match result {
                        Ok(()) => {
                            log_line("Arti bootstrap завершён");
                            break;
                        }
                        Err(err) => {
                            log_line(&format!("arti bootstrap error: {err}"));
                            if CURRENT_GEN.load(Ordering::SeqCst) == generation {
                                set_status(
                                    "error",
                                    &format!("не удалось подключиться к Tor: {err}"),
                                    None,
                                    Some(false),
                                );
                            }
                            return;
                        }
                    }
                }
                maybe_status = bootstrap_events.next() => {
                    if let Some(status) = maybe_status {
                        let message = bootstrap_message(&status);
                        if message != last_message {
                            last_message = message;
                            if CURRENT_GEN.load(Ordering::SeqCst) == generation {
                                set_status("bootstrapping", &last_message, Some(0), Some(false));
                            }
                        }
                    }
                }
                _ = ticker.tick() => {
                    if shutdown.load(Ordering::SeqCst) {
                        log_line("bootstrap отменён остановкой VPN");
                        return;
                    }
                }
                _ = &mut deadline => {
                    let detail = if last_message.is_empty() {
                        "нет прогресса".to_owned()
                    } else {
                        last_message
                    };
                    log_line(&format!("arti bootstrap timeout: {detail}"));
                    if CURRENT_GEN.load(Ordering::SeqCst) == generation {
                        set_status(
                            "error",
                            &format!(
                                "Tor не подключился за {} с: {detail}",
                                bootstrap_timeout.as_secs()
                            ),
                            None,
                            Some(false),
                        );
                    }
                    return;
                }
            }
        }
        if shutdown.load(Ordering::SeqCst) {
            return;
        }
        let listener = match bind_socks(requested_port).await {
            Ok(listener) => listener,
            Err(err) => {
                log_line(&format!("SOCKS bind error: {err}"));
                if CURRENT_GEN.load(Ordering::SeqCst) == generation {
                    set_status(
                        "error",
                        &format!("не удалось открыть SOCKS5-порт: {err}"),
                        None,
                        Some(true),
                    );
                }
                return;
            }
        };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        socks_atomic.store(port, Ordering::SeqCst);
        if CURRENT_GEN.load(Ordering::SeqCst) == generation {
            set_status(
                "connected",
                &format!("Tor подключён; SOCKS5 127.0.0.1:{port}; VPN-туннель активен"),
                Some(port),
                Some(true),
            );
        }
        let tun_shutdown = Arc::clone(&shutdown);
        let tun_socks = Arc::clone(&socks_atomic);
        let tun_device = AndroidTun::new(Arc::clone(&tun_state));
        let tun = std::thread::Builder::new()
            .name("saya-mobile-tun".to_owned())
            .spawn(move || {
                let mut cfg = TunnelConfig::default();
                cfg.socks_port = port;
                cfg.read_timeout = Duration::from_millis(5);
                cfg.split_tunneling = None;
                let _stats = run_tunnel_with_options(
                    Box::new(tun_device),
                    cfg,
                    tun_socks,
                    tun_shutdown,
                    None,
                );
            });
        let tun_handle = match tun {
            Ok(handle) => Some(handle),
            Err(err) => {
                log_line(&format!("TUN thread spawn error: {err}"));
                if CURRENT_GEN.load(Ordering::SeqCst) == generation {
                    set_status(
                        "error",
                        "не удалось запустить TUN-поток",
                        Some(port),
                        Some(true),
                    );
                }
                None
            }
        };
        // Runs until `nativeStop` sets `shutdown`; do not time this out, or the
        // VPN would silently die a couple of seconds after connecting.
        run_socks(listener, Arc::clone(&tor), Arc::clone(&shutdown)).await;
        shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = tun_handle {
            let _ = handle.join();
        }
    });
    // Only replace the status with "idle" for a normal stop. On bootstrap/bind/
    // runtime errors the error status must survive so Kotlin's poller can show
    // it and tear the service down; otherwise it was immediately overwritten
    // and the UI looked like it was still starting forever.
    if shutdown_after.load(Ordering::SeqCst) && CURRENT_GEN.load(Ordering::SeqCst) == generation {
        set_status("idle", "ядро остановлено", Some(0), Some(false));
    }
}

fn build_tor_config(
    state_dir: &str,
    cache_dir: &str,
    bridge_lines: &str,
    pt_path: &str,
) -> Result<TorClientConfig, String> {
    let mut builder = TorClientConfigBuilder::from_directories(state_dir, cache_dir);
    let mut bridges: Vec<BridgeConfigBuilder> = Vec::new();
    let mut transports: BTreeSet<String> = BTreeSet::new();
    for (index, raw) in bridge_lines.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parsed: BridgeConfigBuilder = line
            .parse()
            .map_err(|err| format!("строка моста {}: {err}", index + 1))?;
        if let Some(transport) = parsed.get_transport() {
            let transport = transport.trim();
            if !transport.is_empty()
                && transport != "-"
                && !transport.eq_ignore_ascii_case("bridge")
            {
                transports.insert(transport.to_ascii_lowercase());
            }
        }
        bridges.push(parsed);
    }
    if !transports.is_empty() {
        if pt_path.trim().is_empty() {
            return Err("для PT-мостов не найден бинарник liblyrebird.so".to_owned());
        }
        let path_str = pt_path.trim();
        let path = PathBuf::from(path_str);
        if !path.is_file() {
            return Err(format!("PT-бинарник не найден: {}", path.display()));
        }
        let protocols = transports
            .iter()
            .map(|name| {
                name.parse::<PtTransportName>()
                    .map_err(|err| format!("неизвестный плагин '{name}': {err}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut transport = TransportConfigBuilder::default();
        transport
            .protocols(protocols)
            .path(CfgPath::new(path_str.to_owned()))
            .run_on_startup(true);
        builder.bridges().transports().push(transport);
    }
    for bridge in bridges {
        builder.bridges().bridges().push(bridge);
    }
    builder
        .build()
        .map_err(|err| format!("конфигурация Tor: {err}"))
}

async fn bind_socks(requested: u16) -> io::Result<TcpListener> {
    match TcpListener::bind(("127.0.0.1", requested)).await {
        Ok(listener) => Ok(listener),
        Err(first_err) => TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|second_err| {
                io::Error::new(
                    second_err.kind(),
                    format!("{first_err}; fallback: {second_err}"),
                )
            }),
    }
}

async fn run_socks(
    listener: TcpListener,
    tor: Arc<TorClient<tor_rtcompat::PreferredRuntime>>,
    shutdown: Arc<AtomicBool>,
) {
    loop {
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(200)) => {}
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let tor = Arc::clone(&tor);
                        tokio::spawn(async move {
                            if let Err(err) = handle_socks(stream, tor).await {
                                log_line(&format!("SOCKS: {err}"));
                            }
                        });
                    }
                    Err(err) => {
                        log_line(&format!("SOCKS accept: {err}"));
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }
}

async fn handle_socks(
    mut stream: TcpStream,
    tor: Arc<TorClient<tor_rtcompat::PreferredRuntime>>,
) -> io::Result<()> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    // No authentication (loopback only, app-private UID).
    stream.write_all(&[5, 0]).await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Ok(());
    }
    let command = head[1];
    let host = match head[3] {
        1 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        4 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            Ipv6Addr::from(octets).to_string()
        }
        _ => {
            let _ = socks_reply(&mut stream, 8).await;
            return Ok(());
        }
    };
    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);
    if command != 1 {
        let _ = socks_reply(&mut stream, 7).await;
        return Ok(());
    }

    // `(&str, u16)` accepts both domain names and IP literals; Arti maps a
    // literal IP to `TorAddr::Ip` so the exit connects without DNS on its side.
    match tor.connect((host.as_str(), port)).await {
        Ok(mut tor_stream) => {
            socks_reply(&mut stream, 0).await?;
            tokio::io::copy_bidirectional(&mut stream, &mut tor_stream).await?;
        }
        Err(err) => {
            log_line(&format!("Tor connect {host}:{port} failed: {err}"));
            let _ = socks_reply(&mut stream, 5).await;
        }
    }
    Ok(())
}

async fn socks_reply(stream: &mut TcpStream, code: u8) -> io::Result<()> {
    stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// Stop the running core. The current run's thread exits asynchronously (at
/// worst after an in-flight bootstrap attempt); its status updates are ignored.
#[no_mangle]
pub extern "system" fn Java_com_saya_client_MobileCore_nativeStop(_env: JNIEnv, _this: JObject) {
    CURRENT_GEN.store(0, Ordering::SeqCst);
    let mut core = CORE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(handle) = core.take() {
        handle.shutdown.store(true, Ordering::SeqCst);
        // Close the TUN fd now, even if Arti is still bootstrapping, so the
        // VPN interface and its routes/DNS are restored immediately.
        handle
            .tun_state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .close();
        // Never block the UI thread on bootstrap/join.
        drop(handle.thread);
    }
    set_status("idle", "остановлено", Some(0), Some(false));
}

/// Return a JSON snapshot of the core state, SOCKS port and recent logs.
#[no_mangle]
pub extern "system" fn Java_com_saya_client_MobileCore_nativeStatus(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    let json = current_status_json();
    match env.new_string(json) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Expose the SOCKS5 port currently bound by the core (0 when not ready).
#[no_mangle]
pub extern "system" fn Java_com_saya_client_MobileCore_nativeSocksPort(
    _env: JNIEnv,
    _this: JObject,
) -> jint {
    let core = CORE.lock().unwrap_or_else(|p| p.into_inner());
    core.as_ref()
        .map(|handle| i32::from(handle.socks_port.load(Ordering::SeqCst)))
        .unwrap_or(0)
}
