//! Daemon orchestration: connects Tor, inbounds and platform guards behind one
//! API and fans out typed events to frontends.
//!
//! This is the in-process daemon used by `saya-tui` (and, in M6, exported over
//! `saya-ipc`). It owns the [`TorManager`], the settings snapshot, the system
//! proxy guard and the event bus.

#![forbid(unsafe_code)]

pub mod inbound;
pub mod remote;
pub mod tunnel;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use saya_core::{AppPaths, DaemonEvent, DaemonState, LogLevel, Settings, TorMode, WorkMode};
use saya_net::TorPorts;
use saya_platform::PlatformError;
use saya_tor::{EventSink, TorManager};

pub use inbound::{
    InboundBackend, InboundHandle, InboundStatusSink, InboundStatusSnapshot,
    PlatformInboundBackend, ShadowsocksStartContext, WireguardStartContext,
};
pub use remote::{DaemonClient, RemoteClient};
pub use tunnel::{PlatformTunnel, TunnelBackend, TunnelHandle, TunnelStartContext};

/// Errors returned by daemon commands.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// The requested work mode is not implemented yet.
    #[error("{0}")]
    Unsupported(String),
    /// Settings validation/IO error.
    #[error(transparent)]
    Core(#[from] saya_core::CoreError),
    /// Platform (system proxy) error.
    #[error(transparent)]
    Platform(#[from] PlatformError),
}

/// Whether a work mode can be started in the current build.
///
/// `proxy` (M2) and `tun` (M3) are implemented; `tun-split` and the VPN
/// inbounds arrive in later milestones.
pub const fn work_mode_supported(mode: WorkMode) -> bool {
    matches!(
        mode,
        WorkMode::Proxy
            | WorkMode::Tun
            | WorkMode::TunSplit
            | WorkMode::Wireguard
            | WorkMode::Shadowsocks
    )
}

/// Human-readable reason a mode is unavailable.
pub fn work_mode_unavailable(mode: WorkMode) -> String {
    match mode {
        WorkMode::Proxy
        | WorkMode::Tun
        | WorkMode::TunSplit
        | WorkMode::Wireguard
        | WorkMode::Shadowsocks => String::new(),
    }
}

/// Abstraction over the OS system-proxy controls so the daemon is testable.
pub trait SystemProxy: Send + Sync {
    /// Whether system proxy management is available on this platform.
    fn supported(&self) -> bool;
    /// Whether a pre-existing backup file is present.
    fn has_backup(&self, backup: &Path) -> bool;
    /// Enable the proxy, backing up the original values if needed.
    fn enable(&self, http_port: u16, socks_port: u16, backup: &Path) -> Result<(), PlatformError>;
    /// Restore the original values from the backup.
    fn restore(&self, backup: &Path) -> bool;
}

/// Real system-proxy controller backed by `saya-platform`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformProxy;

impl SystemProxy for PlatformProxy {
    fn supported(&self) -> bool {
        saya_platform::is_supported()
    }

    fn has_backup(&self, backup: &Path) -> bool {
        saya_platform::has_backup(backup)
    }

    fn enable(&self, http_port: u16, socks_port: u16, backup: &Path) -> Result<(), PlatformError> {
        saya_platform::enable_system_proxy(http_port, socks_port, backup, None).map(|_| ())
    }

    fn restore(&self, backup: &Path) -> bool {
        saya_platform::restore_system_proxy(backup)
    }
}

struct DaemonShared {
    paths: AppPaths,
    settings: Mutex<Settings>,
    subscribers: Mutex<Vec<Sender<DaemonEvent>>>,
    proxy: Box<dyn SystemProxy>,
    proxy_active: AtomicBool,
    last_ports: Mutex<Option<TorPorts>>,
    tunnel: Box<dyn TunnelBackend>,
    tunnel_handle: Mutex<Option<Box<dyn TunnelHandle>>>,
    stale_tunnel_recovered: AtomicBool,
    inbound: Box<dyn InboundBackend>,
    inbound_handle: Mutex<Option<Box<dyn InboundHandle>>>,
}

/// In-process orchestrator.
#[derive(Clone)]
pub struct SayaDaemon {
    shared: Arc<DaemonShared>,
    manager: TorManager,
}

impl SayaDaemon {
    /// Create a daemon with an explicit system-proxy controller (tests inject a
    /// fake; production uses [`PlatformProxy`]) and the platform TUN backend.
    pub fn new(paths: AppPaths, settings: Settings, proxy: Box<dyn SystemProxy>) -> Self {
        Self::with_backends(paths, settings, proxy, Box::new(PlatformTunnel))
    }

    /// Create a daemon with explicit system-proxy and TUN backends.
    pub fn with_backends(
        paths: AppPaths,
        settings: Settings,
        proxy: Box<dyn SystemProxy>,
        tunnel: Box<dyn TunnelBackend>,
    ) -> Self {
        Self::with_backends_opts(paths, settings, proxy, tunnel, true)
    }

    /// Create a daemon with explicit backends and auto-recovery toggle.
    pub fn with_backends_opts(
        paths: AppPaths,
        settings: Settings,
        proxy: Box<dyn SystemProxy>,
        tunnel: Box<dyn TunnelBackend>,
        auto_recover: bool,
    ) -> Self {
        Self::with_all_backends(
            paths,
            settings,
            proxy,
            tunnel,
            Box::new(PlatformInboundBackend),
            auto_recover,
        )
    }

    /// Create a daemon with explicit proxy, tunnel and inbound backends.
    pub fn with_all_backends(
        paths: AppPaths,
        settings: Settings,
        proxy: Box<dyn SystemProxy>,
        tunnel: Box<dyn TunnelBackend>,
        inbound: Box<dyn InboundBackend>,
        auto_recover: bool,
    ) -> Self {
        let settings = sanitize(settings);
        // Crash recovery for the TUN guard happens before anything else.
        let stale_tunnel_recovered = tunnel.recover_stale(&paths.tun_backup_file());
        let shared = Arc::new(DaemonShared {
            paths: paths.clone(),
            settings: Mutex::new(settings.clone()),
            subscribers: Mutex::new(Vec::new()),
            proxy,
            proxy_active: AtomicBool::new(false),
            last_ports: Mutex::new(None),
            tunnel,
            tunnel_handle: Mutex::new(None),
            stale_tunnel_recovered: AtomicBool::new(stale_tunnel_recovered),
            inbound,
            inbound_handle: Mutex::new(None),
        });
        let (event_tx, event_rx) = mpsc::channel::<DaemonEvent>();
        let emit: EventSink = Arc::new(move |event| {
            let _ = event_tx.send(event);
        });
        let manager = TorManager::new(paths, settings, emit, None, auto_recover);
        // Deliver manager events through a dedicated thread so tunnel startup
        // and teardown never block Tor's event emitter.
        let pump_shared = Arc::clone(&shared);
        let pump_manager = manager.clone();
        let _ = std::thread::Builder::new()
            .name("saya-daemon-events".to_owned())
            .spawn(move || {
                while let Ok(event) = event_rx.recv() {
                    on_event(&pump_shared, &pump_manager, event);
                }
            });
        Self { shared, manager }
    }

    /// Create a daemon using the real platform system-proxy controls.
    pub fn with_platform_proxy(paths: AppPaths, settings: Settings) -> Self {
        Self::new(paths, settings, Box::new(PlatformProxy))
    }

    /// Same as [`SayaDaemon::with_platform_proxy`] with an explicit
    /// auto-recovery toggle (CLI scripts disable it).
    pub fn with_platform_proxy_opts(
        paths: AppPaths,
        settings: Settings,
        auto_recover: bool,
    ) -> Self {
        Self::with_backends_opts(
            paths,
            settings,
            Box::new(PlatformProxy),
            Box::new(PlatformTunnel),
            auto_recover,
        )
    }

    /// Whether leftover TUN routes/DNS were restored during startup.
    pub fn stale_tunnel_recovered(&self) -> bool {
        self.shared.stale_tunnel_recovered.load(Ordering::SeqCst)
    }

    /// Subscribe to the daemon event stream. An initial `StateChanged` with the
    /// current state is sent immediately.
    pub fn subscribe(&self) -> Receiver<DaemonEvent> {
        let (tx, rx) = mpsc::channel();
        let initial = DaemonEvent::StateChanged {
            state: self.state(),
            message: String::new(),
            hints: Vec::new(),
        };
        let _ = tx.send(initial);
        if self
            .shared
            .stale_tunnel_recovered
            .swap(false, Ordering::SeqCst)
        {
            let _ = tx.send(DaemonEvent::Log {
                level: LogLevel::Info,
                target: "saya_daemon".to_owned(),
                text: "Восстановлены маршруты и DNS TUN после прошлого запуска.".to_owned(),
            });
        }
        self.shared
            .subscribers
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .push(tx);
        rx
    }

    /// Current settings snapshot.
    pub fn settings(&self) -> Settings {
        self.shared
            .settings
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Current lifecycle state.
    pub fn state(&self) -> DaemonState {
        self.manager.state()
    }

    /// Allocated Tor ports, if a connection has been prepared.
    pub fn ports(&self) -> Option<TorPorts> {
        self.manager.ports()
    }

    /// Mode of the current/last connection.
    pub fn current_mode(&self) -> Option<TorMode> {
        self.manager.current_mode()
    }

    /// Whether the daemon currently manages the system proxy.
    pub fn system_proxy_active(&self) -> bool {
        self.shared.proxy_active.load(Ordering::SeqCst)
    }

    /// Start connecting.
    pub fn connect(&self, mode: Option<TorMode>) -> bool {
        self.manager.connect(mode)
    }

    /// Cancel the connection and stop Tor. Explicit disconnect also tears the
    /// TUN tunnel down and restores routes/DNS.
    pub fn disconnect(&self) {
        self.manager.disconnect();
        stop_inbound(&self.shared);
        self.stop_tunnel();
        self.restore_proxy();
    }

    /// Stop everything and restore the system proxy and TUN routes/DNS.
    pub fn shutdown(&self, timeout: Duration) {
        self.manager.shutdown(timeout);
        stop_inbound(&self.shared);
        self.stop_tunnel();
        self.restore_proxy();
    }

    /// Whether a VPN inbound (Shadowsocks/WireGuard) is currently running.
    pub fn inbound_active(&self) -> bool {
        self.shared
            .inbound_handle
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .is_some()
    }

    /// Whether the TUN tunnel is currently active.
    pub fn tunnel_active(&self) -> bool {
        self.shared
            .tunnel_handle
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .is_some()
    }

    /// Re-run the exit-IP check.
    pub fn refresh_ip(&self) -> bool {
        self.manager.refresh_ip_async()
    }

    /// Switch the Tor transport mode.
    pub fn set_tor_mode(&self, mode: TorMode) -> Result<(), DaemonError> {
        let mut settings = self.settings();
        settings.tor_mode = mode;
        self.update_settings(settings)
    }

    /// Switch the work mode (`proxy`, `tun` and `tun-split` are available).
    pub fn set_work_mode(&self, mode: WorkMode) -> Result<(), DaemonError> {
        if !work_mode_supported(mode) {
            return Err(DaemonError::Unsupported(work_mode_unavailable(mode)));
        }
        let mut settings = self.settings();
        settings.work_mode = mode;
        self.update_settings(settings)
    }

    /// Validate, persist and apply a full settings snapshot.
    pub fn update_settings(&self, settings: Settings) -> Result<(), DaemonError> {
        let previous = self.settings();
        let settings = sanitize(settings);
        settings.validate()?;
        settings.save(&self.shared.paths.settings_file())?;
        *self
            .shared
            .settings
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = settings.clone();
        self.manager.update_settings(settings.clone());

        // Re-evaluate guards for the new settings.
        let connected = self.state() == DaemonState::Connected
            || self.system_proxy_active()
            || self.tunnel_active();
        if connected {
            // Changing TUN mode or split rules requires rebuilding the data
            // path so the new policy takes effect immediately.
            let tunnel_changed = previous.work_mode != settings.work_mode
                || previous.split_tunneling != settings.split_tunneling;
            stop_inbound(&self.shared);
            match settings.work_mode {
                WorkMode::Proxy => {
                    stop_tunnel(&self.shared);
                    if settings.system_proxy {
                        self.enable_proxy_if_needed();
                    } else {
                        self.restore_proxy();
                    }
                }
                mode if mode.requires_tun() => {
                    self.restore_proxy();
                    if tunnel_changed {
                        stop_tunnel(&self.shared);
                    }
                    if let Err(err) = start_tunnel_if_needed(&self.shared, &settings) {
                        emit_log(
                            &self.shared,
                            LogLevel::Error,
                            format!(
                                "Не удалось запустить TUN-туннель: {err}. Подключение будет остановлено."
                            ),
                        );
                        self.manager.disconnect();
                    }
                }
                _ => {
                    self.restore_proxy();
                    stop_tunnel(&self.shared);
                }
            }
            if settings.work_mode == WorkMode::Wireguard {
                if let Err(err) = start_wireguard_if_needed(&self.shared, &settings) {
                    emit_log(
                        &self.shared,
                        LogLevel::Error,
                        format!(
                            "Не удалось запустить WireGuard-вход: {err}. Подключение будет остановлено."
                        ),
                    );
                    self.manager.disconnect();
                }
            }
            if settings.work_mode == WorkMode::Shadowsocks {
                if let Err(err) = start_shadowsocks_if_needed(&self.shared, &settings) {
                    emit_log(
                        &self.shared,
                        LogLevel::Error,
                        format!(
                            "Не удалось запустить Shadowsocks-вход: {err}. Подключение будет остановлено."
                        ),
                    );
                    self.manager.disconnect();
                }
            }
        }
        Ok(())
    }

    // ---------------------------------------------------------- proxy guard

    fn enable_proxy_if_needed(&self) {
        enable_proxy(&self.shared);
    }

    fn restore_proxy(&self) {
        restore_proxy(&self.shared);
    }

    fn stop_tunnel(&self) {
        stop_tunnel(&self.shared);
    }

    /// Test hook: deliver an event through the same path as the TorManager.
    #[cfg(test)]
    fn deliver(&self, event: DaemonEvent) {
        on_event(&self.shared, &self.manager, event);
    }
}

fn sanitize(mut settings: Settings) -> Settings {
    settings.sanitize();
    settings
}

fn forward(shared: &DaemonShared, event: &DaemonEvent) {
    let mut subscribers = shared
        .subscribers
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    subscribers.retain(|sender| sender.send(event.clone()).is_ok());
}

fn emit_log(shared: &DaemonShared, level: LogLevel, text: String) {
    forward(
        shared,
        &DaemonEvent::Log {
            level,
            target: "saya_daemon".to_owned(),
            text,
        },
    );
}

/// Shared event handler: forwards events and applies system-proxy / TUN
/// guard side effects.
fn on_event(shared: &Arc<DaemonShared>, manager: &TorManager, event: DaemonEvent) {
    let state_change = match &event {
        DaemonEvent::StateChanged { state, .. } => Some(*state),
        _ => None,
    };

    if let DaemonEvent::Ports {
        socks,
        http,
        control,
        ..
    } = &event
    {
        *shared
            .last_ports
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) =
            Some(TorPorts::new(*socks, *http, *control));
    }

    match state_change {
        Some(DaemonState::Connected) => {
            let settings = shared
                .settings
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .clone();
            match settings.work_mode {
                WorkMode::Proxy => {
                    forward(shared, &event);
                    enable_proxy(shared);
                }
                mode if mode.requires_tun() => {
                    // TUN mode never touches the WinINET system proxy. Start
                    // the tunnel *before* announcing `Connected`: frontends
                    // must never see Connected unless the tunnel is active.
                    restore_proxy(shared);
                    match start_tunnel_if_needed(shared, &settings) {
                        Ok(started) => {
                            forward(shared, &event);
                            if started {
                                if let Some(ports) = *shared
                                    .last_ports
                                    .lock()
                                    .unwrap_or_else(|poison| poison.into_inner())
                                {
                                    emit_log(
                                        shared,
                                        LogLevel::Ok,
                                        format!(
                                            "TUN-туннель запущен: весь IPv4-трафик идёт через Tor (SOCKS5 127.0.0.1:{}), IPv6 блокируется.",
                                            ports.socks
                                        ),
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            emit_log(
                                shared,
                                LogLevel::Error,
                                format!(
                                    "Не удалось запустить TUN-туннель: {err}. Подключение будет остановлено."
                                ),
                            );
                            manager.disconnect();
                        }
                    }
                }
                WorkMode::Wireguard => {
                    restore_proxy(shared);
                    match start_wireguard_if_needed(shared, &settings) {
                        Ok(started) => {
                            forward(shared, &event);
                            if started {
                                emit_log(
                                    shared,
                                    LogLevel::Ok,
                                    format!(
                                        "WireGuard-вход запущен на {} (клиент 10.66.66.2, DNS 10.66.66.1, MTU {}).",
                                        settings.inbound.wireguard.listen, settings.inbound.wireguard.mtu
                                    ),
                                );
                            }
                        }
                        Err(err) => {
                            emit_log(
                                shared,
                                LogLevel::Error,
                                format!(
                                    "Не удалось запустить WireGuard-вход: {err}. Подключение будет остановлено."
                                ),
                            );
                            manager.disconnect();
                        }
                    }
                }
                WorkMode::Shadowsocks => {
                    restore_proxy(shared);
                    match start_shadowsocks_if_needed(shared, &settings) {
                        Ok(started) => {
                            forward(shared, &event);
                            if started {
                                if let Some(ports) = *shared
                                    .last_ports
                                    .lock()
                                    .unwrap_or_else(|poison| poison.into_inner())
                                {
                                    emit_log(
                                        shared,
                                        LogLevel::Ok,
                                        format!(
                                            "Shadowsocks-вход запущен на {} (выход через Tor SOCKS5 127.0.0.1:{}, UDP не поддерживается).",
                                            settings.inbound.shadowsocks.listen, ports.socks
                                        ),
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            emit_log(
                                shared,
                                LogLevel::Error,
                                format!(
                                    "Не удалось запустить Shadowsocks-вход: {err}. Подключение будет остановлено."
                                ),
                            );
                            manager.disconnect();
                        }
                    }
                }
                _ => {
                    forward(shared, &event);
                    restore_proxy(shared);
                }
            }
        }
        Some(DaemonState::Disconnecting) | Some(DaemonState::Idle) => {
            forward(shared, &event);
            // Explicit disconnect / shutdown: restore everything.
            stop_inbound(shared);
            stop_tunnel(shared);
            restore_proxy(shared);
        }
        Some(_) => {
            forward(shared, &event);
            // Preparing / Connecting / Error: the system proxy is restored as
            // before, while an active TUN tunnel stays in place and drops
            // packets (fail-closed) during Tor auto-recovery or after an error.
            restore_proxy(shared);
        }
        None => forward(shared, &event),
    }
}

fn start_tunnel_if_needed(
    shared: &Arc<DaemonShared>,
    settings: &Settings,
) -> Result<bool, PlatformError> {
    if !settings.work_mode.requires_tun() {
        return Ok(false);
    }
    let Some(ports) = *shared
        .last_ports
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
    else {
        return Ok(false);
    };
    let mut slot = shared
        .tunnel_handle
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if let Some(handle) = slot.as_ref() {
        // Already running (e.g. after Tor auto-recovery): refresh the SOCKS port.
        handle.set_socks_port(ports.socks);
        return Ok(false);
    }
    let split_tunneling =
        (settings.work_mode == WorkMode::TunSplit).then(|| settings.split_tunneling.clone());
    let rule_sink: Option<saya_tunnel::RuleEventSink> = split_tunneling.as_ref().map(|_| {
        let weak = Arc::downgrade(shared);
        Arc::new(move |event: saya_tunnel::RuleMatchEvent| {
            if let Some(shared) = weak.upgrade() {
                forward(
                    &shared,
                    &DaemonEvent::RuleMatched {
                        process: event.process,
                        action: event.action,
                    },
                );
            }
        }) as saya_tunnel::RuleEventSink
    });
    let ctx = TunnelStartContext {
        socks_port: ports.socks,
        backup_path: shared.paths.tun_backup_file(),
        saya_bin: Some(shared.paths.bin_dir()),
        split_tunneling,
        rule_sink,
    };
    let handle = shared.tunnel.start(ctx)?;
    *slot = Some(handle);
    Ok(true)
}

fn stop_tunnel(shared: &DaemonShared) {
    let handle = shared
        .tunnel_handle
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .take();
    let Some(handle) = handle else {
        return;
    };
    match handle.stop() {
        Ok(()) => emit_log(
            shared,
            LogLevel::Info,
            "TUN-туннель остановлен, маршруты и DNS восстановлены.".to_owned(),
        ),
        Err(err) => emit_log(
            shared,
            LogLevel::Warn,
            format!("Не удалось полностью восстановить маршруты/DNS TUN: {err}"),
        ),
    }
}

fn start_shadowsocks_if_needed(
    shared: &Arc<DaemonShared>,
    settings: &Settings,
) -> Result<bool, PlatformError> {
    if settings.work_mode != WorkMode::Shadowsocks {
        return Ok(false);
    }
    let Some(ports) = *shared
        .last_ports
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
    else {
        return Ok(false);
    };
    let mut slot = shared
        .inbound_handle
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if let Some(handle) = slot.as_ref() {
        handle.set_socks_port(ports.socks);
        return Ok(false);
    }
    let listen: SocketAddr = settings
        .inbound
        .shadowsocks
        .listen
        .parse()
        .map_err(|_| PlatformError::Other("некорректный inbound.shadowsocks.listen".into()))?;
    let secrets = saya_inbounds::load_or_create_secrets(&shared.paths.inbounds_file())
        .map_err(|err| PlatformError::Other(format!("секреты inbound недоступны: {err}")))?;
    let weak = Arc::downgrade(shared);
    let status_sink: InboundStatusSink = Arc::new(move |snapshot: InboundStatusSnapshot| {
        if let Some(shared) = weak.upgrade() {
            forward(
                &shared,
                &DaemonEvent::InboundStatus {
                    kind: saya_core::InboundKind::Shadowsocks,
                    running: snapshot.running,
                    listen: snapshot.listen,
                    connections: snapshot.connections,
                },
            );
        }
    });
    let ctx = ShadowsocksStartContext {
        listen,
        method: settings.inbound.shadowsocks.method,
        password: secrets.shadowsocks_password,
        socks_port: ports.socks,
        status_sink,
    };
    let handle = shared.inbound.start_shadowsocks(ctx)?;
    *slot = Some(handle);
    Ok(true)
}

fn start_wireguard_if_needed(
    shared: &Arc<DaemonShared>,
    settings: &Settings,
) -> Result<bool, PlatformError> {
    if settings.work_mode != WorkMode::Wireguard {
        return Ok(false);
    }
    let Some(ports) = *shared
        .last_ports
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
    else {
        return Ok(false);
    };
    let mut slot = shared
        .inbound_handle
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if let Some(handle) = slot.as_ref() {
        handle.set_socks_port(ports.socks);
        return Ok(false);
    }
    let listen: SocketAddr = settings
        .inbound
        .wireguard
        .listen
        .parse()
        .map_err(|_| PlatformError::Other("некорректный inbound.wireguard.listen".into()))?;
    let secrets = saya_inbounds::load_or_create_secrets(&shared.paths.inbounds_file())
        .map_err(|err| PlatformError::Other(format!("секреты inbound недоступны: {err}")))?;
    let weak = Arc::downgrade(shared);
    let status_sink: InboundStatusSink = Arc::new(move |snapshot: InboundStatusSnapshot| {
        if let Some(shared) = weak.upgrade() {
            forward(
                &shared,
                &DaemonEvent::InboundStatus {
                    kind: saya_core::InboundKind::Wireguard,
                    running: snapshot.running,
                    listen: snapshot.listen,
                    connections: snapshot.connections,
                },
            );
        }
    });
    let keys = saya_inbounds::WireguardKeys {
        server_private_key: secrets.wireguard_private_key,
        server_public_key: secrets.wireguard_public_key,
        client_public_key: secrets.wireguard_client_public_key,
        preshared_key: Some(secrets.wireguard_preshared_key).filter(|value| !value.is_empty()),
    };
    let ctx = WireguardStartContext {
        listen,
        mtu: settings.inbound.wireguard.mtu,
        socks_port: ports.socks,
        keys,
        status_sink,
    };
    let handle = shared.inbound.start_wireguard(ctx)?;
    *slot = Some(handle);
    Ok(true)
}

fn stop_inbound(shared: &DaemonShared) {
    let handle = shared
        .inbound_handle
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .take();
    if let Some(handle) = handle {
        handle.stop();
    }
}

fn enable_proxy(shared: &DaemonShared) {
    let settings = shared
        .settings
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone();
    if settings.work_mode != WorkMode::Proxy || !settings.system_proxy {
        return;
    }
    if !shared.proxy.supported() {
        return;
    }
    if shared.proxy_active.load(Ordering::SeqCst) {
        return;
    }
    let Some(ports) = *shared
        .last_ports
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
    else {
        return;
    };
    let backup = shared.paths.proxy_backup_file();
    match shared.proxy.enable(ports.http, ports.socks, &backup) {
        Ok(()) => {
            shared.proxy_active.store(true, Ordering::SeqCst);
            emit_log(
                shared,
                LogLevel::Ok,
                "Системный прокси Windows включён (российские сайты идут напрямую, в обход Tor)."
                    .to_owned(),
            );
        }
        Err(err) => {
            emit_log(
                shared,
                LogLevel::Warn,
                format!("Не удалось включить системный прокси: {err}"),
            );
        }
    }
}

fn restore_proxy(shared: &DaemonShared) {
    if !shared.proxy_active.swap(false, Ordering::SeqCst) {
        return;
    }
    if shared.proxy.restore(&shared.paths.proxy_backup_file()) {
        emit_log(
            shared,
            LogLevel::Info,
            "Настройки системного прокси восстановлены.".to_owned(),
        );
    } else {
        emit_log(
            shared,
            LogLevel::Warn,
            "Не удалось восстановить настройки системного прокси.".to_owned(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use saya_core::Settings;

    #[derive(Default)]
    struct FakeProxy {
        supported: bool,
        enabled: Mutex<Vec<(u16, u16)>>,
        restored: Mutex<u32>,
        fail_enable: bool,
    }

    struct SharedFake(Arc<FakeProxy>);

    impl SystemProxy for SharedFake {
        fn supported(&self) -> bool {
            self.0.supported
        }
        fn has_backup(&self, _backup: &Path) -> bool {
            false
        }
        fn enable(&self, http: u16, socks: u16, _backup: &Path) -> Result<(), PlatformError> {
            if self.0.fail_enable {
                return Err(PlatformError::Unsupported("fake failure".into()));
            }
            self.0.enabled.lock().unwrap().push((http, socks));
            Ok(())
        }
        fn restore(&self, _backup: &Path) -> bool {
            *self.0.restored.lock().unwrap() += 1;
            true
        }
    }

    #[derive(Default)]
    struct FakeTunnelState {
        recovered: Mutex<u32>,
        stale_result: AtomicBool,
        fail_start: AtomicBool,
        starts: Mutex<Vec<u16>>,
        stops: Mutex<Vec<u16>>,
        set_ports: Mutex<Vec<u16>>,
        split_seen: AtomicBool,
        rule_sink_seen: AtomicBool,
        emit_rule_event: AtomicBool,
    }

    struct FakeTunnel(Arc<FakeTunnelState>);

    struct FakeTunnelHandle {
        state: Arc<FakeTunnelState>,
        socks_port: u16,
    }

    impl TunnelHandle for FakeTunnelHandle {
        fn set_socks_port(&self, port: u16) {
            self.state.set_ports.lock().unwrap().push(port);
        }

        fn stop(self: Box<Self>) -> Result<(), PlatformError> {
            self.state.stops.lock().unwrap().push(self.socks_port);
            Ok(())
        }
    }

    impl TunnelBackend for FakeTunnel {
        fn recover_stale(&self, _backup: &Path) -> bool {
            *self.0.recovered.lock().unwrap() += 1;
            self.0.stale_result.load(Ordering::SeqCst)
        }

        fn start(&self, ctx: TunnelStartContext) -> Result<Box<dyn TunnelHandle>, PlatformError> {
            let TunnelStartContext {
                socks_port,
                split_tunneling,
                rule_sink,
                ..
            } = ctx;
            if self.0.fail_start.load(Ordering::SeqCst) {
                return Err(PlatformError::Other("fake tunnel failure".into()));
            }
            if split_tunneling.is_some() {
                self.0.split_seen.store(true, Ordering::SeqCst);
            }
            if let Some(sink) = rule_sink {
                self.0.rule_sink_seen.store(true, Ordering::SeqCst);
                if self.0.emit_rule_event.load(Ordering::SeqCst) {
                    sink(saya_tunnel::RuleMatchEvent {
                        process: "C:\\Apps\\test.exe".into(),
                        action: saya_core::RuleAction::Direct,
                    });
                }
            }
            self.0.starts.lock().unwrap().push(socks_port);
            Ok(Box::new(FakeTunnelHandle {
                state: Arc::clone(&self.0),
                socks_port,
            }))
        }
    }

    fn temp_paths() -> (tempfile::TempDir, AppPaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(dir.path().join("home"));
        (dir, paths)
    }

    fn daemon_with_all(
        supported: bool,
        settings: Settings,
    ) -> (
        tempfile::TempDir,
        SayaDaemon,
        Arc<FakeProxy>,
        Arc<FakeTunnelState>,
    ) {
        let (dir, paths) = temp_paths();
        let proxy = Arc::new(FakeProxy {
            supported,
            ..FakeProxy::default()
        });
        let tunnel = Arc::new(FakeTunnelState::default());
        let daemon = SayaDaemon::with_backends(
            paths,
            settings,
            Box::new(SharedFake(Arc::clone(&proxy))),
            Box::new(FakeTunnel(Arc::clone(&tunnel))),
        );
        (dir, daemon, proxy, tunnel)
    }

    fn daemon_with_fake(
        supported: bool,
        settings: Settings,
    ) -> (tempfile::TempDir, SayaDaemon, Arc<FakeProxy>) {
        let (dir, daemon, proxy, _tunnel) = daemon_with_all(supported, settings);
        (dir, daemon, proxy)
    }

    fn ports_event(socks: u16) -> DaemonEvent {
        DaemonEvent::Ports {
            socks,
            http: socks + 1,
            control: socks + 2,
            inbound: saya_core::InboundPorts::default(),
        }
    }

    fn tunnel_settings() -> Settings {
        Settings {
            work_mode: WorkMode::Tun,
            ..Settings::default()
        }
    }

    #[test]
    fn work_mode_gating_allows_proxy_tun_and_tun_split() {
        assert!(work_mode_supported(WorkMode::Proxy));
        assert!(work_mode_supported(WorkMode::Tun));
        assert!(work_mode_supported(WorkMode::TunSplit));
        assert!(work_mode_supported(WorkMode::Shadowsocks));
        assert!(work_mode_supported(WorkMode::Wireguard));
        for mode in [
            WorkMode::Proxy,
            WorkMode::Tun,
            WorkMode::TunSplit,
            WorkMode::Wireguard,
            WorkMode::Shadowsocks,
        ] {
            assert!(work_mode_unavailable(mode).is_empty());
        }
    }

    #[derive(Default)]
    struct FakeInboundState {
        starts: Mutex<Vec<(u16, String)>>,
        stops: Mutex<u32>,
    }
    struct FakeInbound(Arc<FakeInboundState>);
    struct FakeInboundHandle {
        state: Arc<FakeInboundState>,
    }
    impl InboundHandle for FakeInboundHandle {
        fn set_socks_port(&self, _port: u16) {}
        fn stop(self: Box<Self>) {
            *self.state.stops.lock().unwrap() += 1;
        }
    }
    impl InboundBackend for FakeInbound {
        fn start_shadowsocks(
            &self,
            ctx: ShadowsocksStartContext,
        ) -> Result<Box<dyn InboundHandle>, PlatformError> {
            assert!(
                !ctx.password.is_empty(),
                "LAN/SS must always have a password"
            );
            self.0
                .starts
                .lock()
                .unwrap()
                .push((ctx.socks_port, ctx.listen.to_string()));
            Ok(Box::new(FakeInboundHandle {
                state: Arc::clone(&self.0),
            }))
        }
        fn start_wireguard(
            &self,
            ctx: WireguardStartContext,
        ) -> Result<Box<dyn InboundHandle>, PlatformError> {
            assert!(!ctx.keys.client_public_key.is_empty());
            self.0
                .starts
                .lock()
                .unwrap()
                .push((ctx.socks_port, ctx.listen.to_string()));
            Ok(Box::new(FakeInboundHandle {
                state: Arc::clone(&self.0),
            }))
        }
    }

    #[test]
    fn shadowsocks_inbound_starts_with_tor_ports_and_stops_on_disconnect() {
        let (dir, paths) = temp_paths();
        let proxy = Arc::new(FakeProxy {
            supported: true,
            ..FakeProxy::default()
        });
        let tunnel = Arc::new(FakeTunnelState::default());
        let inbound = Arc::new(FakeInboundState::default());
        let settings = Settings {
            work_mode: WorkMode::Shadowsocks,
            ..Settings::default()
        };
        let daemon = SayaDaemon::with_all_backends(
            paths,
            settings,
            Box::new(SharedFake(Arc::clone(&proxy))),
            Box::new(FakeTunnel(Arc::clone(&tunnel))),
            Box::new(FakeInbound(Arc::clone(&inbound))),
            true,
        );
        daemon.deliver(ports_event(9150));
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: String::new(),
            hints: vec![],
        });
        assert!(daemon.inbound_active());
        assert!(!daemon.system_proxy_active());
        assert_eq!(
            *inbound.starts.lock().unwrap(),
            vec![(9150, "127.0.0.1:8388".to_owned())]
        );
        assert!(daemon.shared.paths.inbounds_file().exists());
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Disconnecting,
            message: String::new(),
            hints: vec![],
        });
        assert!(!daemon.inbound_active());
        assert_eq!(*inbound.stops.lock().unwrap(), 1);
        drop(dir);
    }

    #[test]
    fn subscribe_sends_initial_state() {
        let (_dir, daemon, _proxy) = daemon_with_fake(true, Settings::default());
        let rx = daemon.subscribe();
        let event = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        match event {
            DaemonEvent::StateChanged { state, .. } => assert_eq!(state, DaemonState::Idle),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn set_tor_mode_persists_settings() {
        let (dir, daemon, _proxy) = daemon_with_fake(true, Settings::default());
        daemon.set_tor_mode(TorMode::Snowflake).unwrap();
        assert_eq!(daemon.settings().tor_mode, TorMode::Snowflake);
        let saved = Settings::load(&daemon.shared.paths.settings_file()).unwrap();
        assert_eq!(saved.tor_mode, TorMode::Snowflake);
        drop(dir);
    }

    #[test]
    fn set_work_mode_accepts_wireguard() {
        let (_dir, daemon, _proxy) = daemon_with_fake(true, Settings::default());
        daemon.set_work_mode(WorkMode::Wireguard).unwrap();
        assert_eq!(daemon.settings().work_mode, WorkMode::Wireguard);
        daemon.set_work_mode(WorkMode::Proxy).unwrap();
    }

    fn tun_split_settings() -> Settings {
        Settings {
            work_mode: WorkMode::TunSplit,
            split_tunneling: saya_core::SplitTunnelingSettings {
                policy: saya_core::SplitPolicy::AllExceptListed,
                rules: vec![saya_core::AppRule {
                    app: r"C:\Apps\direct.exe".into(),
                    action: saya_core::RuleAction::Direct,
                    match_by: saya_core::MatchKind::Path,
                }],
            },
            ..Settings::default()
        }
    }

    #[test]
    fn tun_split_passes_policy_and_forwards_rule_matched_events() {
        let (_dir, daemon, proxy, tunnel) = daemon_with_all(true, tun_split_settings());
        tunnel.emit_rule_event.store(true, Ordering::SeqCst);
        let rx = daemon.subscribe();
        let _initial = rx.recv_timeout(Duration::from_secs(1)).unwrap();

        daemon.deliver(ports_event(9150));
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: String::new(),
            hints: vec![],
        });
        assert!(daemon.tunnel_active());
        assert!(tunnel.split_seen.load(Ordering::SeqCst));
        assert!(tunnel.rule_sink_seen.load(Ordering::SeqCst));
        assert!(!daemon.system_proxy_active());
        assert!(proxy.enabled.lock().unwrap().is_empty());

        let mut rule_event = None;
        while let Ok(event) = rx.try_recv() {
            if let DaemonEvent::RuleMatched { process, action } = event {
                rule_event = Some((process, action));
            }
        }
        assert_eq!(
            rule_event,
            Some((
                r"C:\Apps\test.exe".to_owned(),
                saya_core::RuleAction::Direct
            ))
        );
    }

    #[test]
    fn changing_split_rules_restarts_active_tunnel() {
        let (_dir, daemon, _proxy, tunnel) = daemon_with_all(true, tun_split_settings());
        daemon.deliver(ports_event(9150));
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: String::new(),
            hints: vec![],
        });
        assert_eq!(*tunnel.starts.lock().unwrap(), vec![9150]);

        // Changing the policy/rule set rebuilds the data path.
        let mut settings = daemon.settings();
        settings.split_tunneling.policy = saya_core::SplitPolicy::OnlyListed;
        daemon.update_settings(settings).unwrap();
        assert_eq!(*tunnel.starts.lock().unwrap(), vec![9150, 9150]);
        assert_eq!(*tunnel.stops.lock().unwrap(), vec![9150]);
        assert!(daemon.tunnel_active());

        // Saving identical settings does not restart the tunnel.
        let settings = daemon.settings();
        daemon.update_settings(settings).unwrap();
        assert_eq!(*tunnel.starts.lock().unwrap(), vec![9150, 9150]);
    }

    #[test]
    fn set_work_mode_accepts_tun_and_persists_settings() {
        let (dir, daemon, _proxy) = daemon_with_fake(true, Settings::default());
        daemon.set_work_mode(WorkMode::Tun).unwrap();
        assert_eq!(daemon.settings().work_mode, WorkMode::Tun);
        let saved = Settings::load(&daemon.shared.paths.settings_file()).unwrap();
        assert_eq!(saved.work_mode, WorkMode::Tun);
        drop(dir);
    }

    #[test]
    fn custom_mode_without_bridges_is_rejected() {
        let (_dir, daemon, _proxy) = daemon_with_fake(true, Settings::default());
        let err = daemon.set_tor_mode(TorMode::Custom).unwrap_err();
        assert!(matches!(err, DaemonError::Core(_)));
    }

    #[test]
    fn connected_event_enables_proxy_and_idle_restores_it() {
        let (_dir, daemon, proxy) = daemon_with_fake(true, Settings::default());
        let _rx = daemon.subscribe();

        daemon.deliver(DaemonEvent::Ports {
            socks: 9150,
            http: 9080,
            control: 9151,
            inbound: saya_core::InboundPorts::default(),
        });
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: "Подключено".into(),
            hints: vec![],
        });
        assert!(daemon.system_proxy_active());
        assert_eq!(*proxy.enabled.lock().unwrap(), vec![(9080, 9150)]);

        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Idle,
            message: "Отключено".into(),
            hints: vec![],
        });
        assert!(!daemon.system_proxy_active());
        assert_eq!(*proxy.restored.lock().unwrap(), 1);
    }

    #[test]
    fn proxy_not_enabled_for_tun_work_mode_and_tunnel_starts() {
        let (_dir, daemon, proxy, tunnel) = daemon_with_all(true, tunnel_settings());
        daemon.deliver(ports_event(9150));
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: "Подключено".into(),
            hints: vec![],
        });
        assert!(!daemon.system_proxy_active());
        assert!(proxy.enabled.lock().unwrap().is_empty());
        assert!(daemon.tunnel_active());
        assert_eq!(*tunnel.starts.lock().unwrap(), vec![9150]);
        assert_eq!(*tunnel.recovered.lock().unwrap(), 1);
    }

    #[test]
    fn tun_tunnel_starts_on_connected_and_stops_on_disconnect() {
        let (_dir, daemon, _proxy, tunnel) = daemon_with_all(true, tunnel_settings());
        daemon.deliver(ports_event(9150));
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: String::new(),
            hints: vec![],
        });
        assert!(daemon.tunnel_active());
        // A second Connected (e.g. after auto-recovery) updates the port
        // instead of starting a second tunnel.
        daemon.deliver(ports_event(9155));
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: String::new(),
            hints: vec![],
        });
        assert_eq!(*tunnel.starts.lock().unwrap(), vec![9150]);
        assert_eq!(*tunnel.set_ports.lock().unwrap(), vec![9155]);

        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Disconnecting,
            message: String::new(),
            hints: vec![],
        });
        assert!(!daemon.tunnel_active());
        assert_eq!(*tunnel.stops.lock().unwrap(), vec![9150]);
        // Idle is idempotent.
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Idle,
            message: String::new(),
            hints: vec![],
        });
        assert_eq!(*tunnel.stops.lock().unwrap(), vec![9150]);
    }

    #[test]
    fn tun_tunnel_stays_fail_closed_during_tor_recovery_and_error() {
        let (_dir, daemon, _proxy, tunnel) = daemon_with_all(true, tunnel_settings());
        daemon.deliver(ports_event(9150));
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: String::new(),
            hints: vec![],
        });
        // Tor died and auto-recovery started: tunnel must stay active so no
        // traffic leaks outside Tor.
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Connecting,
            message: "Восстановление соединения…".into(),
            hints: vec![],
        });
        assert!(daemon.tunnel_active());
        assert!(tunnel.stops.lock().unwrap().is_empty());
        // Exhausted recovery attempts: still fail-closed until explicit stop.
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Error,
            message: "Соединение с Tor прервано".into(),
            hints: vec![],
        });
        assert!(daemon.tunnel_active());
        assert!(tunnel.stops.lock().unwrap().is_empty());
        // Explicit disconnect restores routes/DNS.
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Disconnecting,
            message: String::new(),
            hints: vec![],
        });
        assert!(!daemon.tunnel_active());
        assert_eq!(*tunnel.stops.lock().unwrap(), vec![9150]);
    }

    #[test]
    fn tun_start_failure_logs_error_and_keeps_no_handle() {
        let (_dir, daemon, _proxy, tunnel) = daemon_with_all(true, tunnel_settings());
        tunnel.fail_start.store(true, Ordering::SeqCst);
        let rx = daemon.subscribe();
        // Initial state event.
        let _ = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        daemon.deliver(ports_event(9150));
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: String::new(),
            hints: vec![],
        });
        assert!(!daemon.tunnel_active());
        let mut saw_error = false;
        while let Ok(event) = rx.try_recv() {
            if let DaemonEvent::Log { level, text, .. } = event {
                if level == LogLevel::Error && text.contains("TUN") {
                    saw_error = true;
                }
            }
        }
        assert!(
            saw_error,
            "startup failure must be reported as an error log"
        );
    }

    #[test]
    fn stale_tunnel_recovery_reported_on_subscribe() {
        let (dir, paths) = temp_paths();
        let proxy = Arc::new(FakeProxy {
            supported: false,
            ..FakeProxy::default()
        });
        let tunnel = Arc::new(FakeTunnelState::default());
        tunnel.stale_result.store(true, Ordering::SeqCst);
        let daemon = SayaDaemon::with_backends(
            paths,
            tunnel_settings(),
            Box::new(SharedFake(Arc::clone(&proxy))),
            Box::new(FakeTunnel(Arc::clone(&tunnel))),
        );
        assert!(daemon.stale_tunnel_recovered());
        assert_eq!(*tunnel.recovered.lock().unwrap(), 1);
        let rx = daemon.subscribe();
        let first = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(first, DaemonEvent::StateChanged { .. }));
        let second = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        match second {
            DaemonEvent::Log { level, text, .. } => {
                assert_eq!(level, LogLevel::Info);
                assert!(text.contains("TUN"));
            }
            other => panic!("unexpected {other:?}"),
        }
        drop(dir);
    }

    #[test]
    fn switching_work_mode_while_connected_reconciles_tunnel_and_proxy() {
        let (_dir, daemon, proxy, tunnel) = daemon_with_all(true, Settings::default());
        daemon.deliver(ports_event(9080));
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: String::new(),
            hints: vec![],
        });
        assert!(daemon.system_proxy_active());
        assert!(!daemon.tunnel_active());

        let mut settings = daemon.settings();
        settings.work_mode = WorkMode::Tun;
        daemon.update_settings(settings).unwrap();
        assert!(!daemon.system_proxy_active());
        assert_eq!(*proxy.enabled.lock().unwrap(), vec![(9081, 9080)]);
        assert!(daemon.tunnel_active());
        assert_eq!(*tunnel.starts.lock().unwrap(), vec![9080]);

        let mut settings = daemon.settings();
        settings.work_mode = WorkMode::Proxy;
        daemon.update_settings(settings).unwrap();
        assert!(daemon.system_proxy_active());
        assert!(!daemon.tunnel_active());
        assert_eq!(*tunnel.stops.lock().unwrap(), vec![9080]);
    }

    #[test]
    fn enable_failure_keeps_guard_clear() {
        let (_dir, paths) = temp_paths();
        let proxy = Arc::new(FakeProxy {
            supported: true,
            fail_enable: true,
            ..FakeProxy::default()
        });
        let daemon = SayaDaemon::new(paths, Settings::default(), Box::new(SharedFake(proxy)));
        daemon.deliver(DaemonEvent::Ports {
            socks: 9150,
            http: 9080,
            control: 9151,
            inbound: saya_core::InboundPorts::default(),
        });
        daemon.deliver(DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: String::new(),
            hints: vec![],
        });
        assert!(!daemon.system_proxy_active());
    }

    #[test]
    fn events_are_fanned_out_to_all_subscribers() {
        let (_dir, daemon, _proxy) = daemon_with_fake(true, Settings::default());
        let rx1 = daemon.subscribe();
        let rx2 = daemon.subscribe();
        daemon.deliver(DaemonEvent::Progress {
            percent: 42,
            detail: "test".into(),
        });
        for rx in [rx1, rx2] {
            // First event is the initial state; second is the delivered one.
            let _initial = rx.recv_timeout(Duration::from_secs(1)).unwrap();
            let next = rx.recv_timeout(Duration::from_secs(1)).unwrap();
            assert!(matches!(next, DaemonEvent::Progress { percent: 42, .. }));
        }
    }

    #[test]
    fn dropped_subscriber_is_pruned() {
        let (_dir, daemon, _proxy) = daemon_with_fake(true, Settings::default());
        {
            let _rx = daemon.subscribe();
        }
        daemon.deliver(DaemonEvent::Progress {
            percent: 1,
            detail: "x".into(),
        });
        assert_eq!(daemon.shared.subscribers.lock().unwrap().len(), 0);
    }

    #[test]
    fn last_ports_track_ports_event() {
        let (_dir, daemon, _proxy) = daemon_with_fake(true, Settings::default());
        daemon.deliver(DaemonEvent::Ports {
            socks: 1,
            http: 2,
            control: 3,
            inbound: saya_core::InboundPorts::default(),
        });
        let ports = daemon.shared.last_ports.lock().unwrap().unwrap();
        assert_eq!(ports.as_array(), [1, 2, 3]);
    }
}
