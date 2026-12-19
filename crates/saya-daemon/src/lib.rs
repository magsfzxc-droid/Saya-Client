//! Daemon orchestration: connects Tor, inbounds and platform guards behind one
//! API and fans out typed events to frontends.
//!
//! This is the in-process daemon used by `saya-tui` (and, in M6, exported over
//! `saya-ipc`). It owns the [`TorManager`], the settings snapshot, the system
//! proxy guard and the event bus.

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use saya_core::{AppPaths, DaemonEvent, DaemonState, LogLevel, Settings, TorMode, WorkMode};
use saya_net::TorPorts;
use saya_platform::PlatformError;
use saya_tor::{EventSink, TorManager};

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
/// Only `proxy` is implemented (M2); TUN and the VPN inbounds arrive in later
/// milestones.
pub const fn work_mode_supported(mode: WorkMode) -> bool {
    matches!(mode, WorkMode::Proxy)
}

/// Human-readable reason a mode is unavailable.
pub fn work_mode_unavailable(mode: WorkMode) -> String {
    match mode {
        WorkMode::Proxy => String::new(),
        WorkMode::Tun | WorkMode::TunSplit => {
            "Режим TUN будет добавлен в следующих версиях.".to_owned()
        }
        WorkMode::Wireguard => "WireGuard-вход будет добавлен в следующих версиях.".to_owned(),
        WorkMode::Shadowsocks => "Shadowsocks-вход будет добавлен в следующих версиях.".to_owned(),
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
}

/// In-process orchestrator.
#[derive(Clone)]
pub struct SayaDaemon {
    shared: Arc<DaemonShared>,
    manager: TorManager,
}

impl SayaDaemon {
    /// Create a daemon with an explicit system-proxy controller (tests inject a
    /// fake; production uses [`PlatformProxy`]).
    pub fn new(paths: AppPaths, settings: Settings, proxy: Box<dyn SystemProxy>) -> Self {
        let settings = sanitize(settings);
        let shared = Arc::new(DaemonShared {
            paths: paths.clone(),
            settings: Mutex::new(settings.clone()),
            subscribers: Mutex::new(Vec::new()),
            proxy,
            proxy_active: AtomicBool::new(false),
            last_ports: Mutex::new(None),
        });
        let emit: EventSink = {
            let shared = Arc::clone(&shared);
            Arc::new(move |event| on_event(&shared, event))
        };
        let manager = TorManager::new(paths, settings, emit, None, true);
        Self { shared, manager }
    }

    /// Create a daemon using the real platform system-proxy controls.
    pub fn with_platform_proxy(paths: AppPaths, settings: Settings) -> Self {
        Self::new(paths, settings, Box::new(PlatformProxy))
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

    /// Cancel the connection and stop Tor.
    pub fn disconnect(&self) {
        self.manager.disconnect();
    }

    /// Stop everything and restore the system proxy if it was changed.
    pub fn shutdown(&self, timeout: Duration) {
        self.manager.shutdown(timeout);
        self.restore_proxy();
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

    /// Switch the work mode (only `proxy` is available in this milestone).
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
        let settings = sanitize(settings);
        settings.validate()?;
        settings.save(&self.shared.paths.settings_file())?;
        *self
            .shared
            .settings
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = settings.clone();
        self.manager.update_settings(settings.clone());

        // Re-evaluate the system-proxy guard for the new settings.
        if self.state() == DaemonState::Connected {
            if settings.work_mode == WorkMode::Proxy && settings.system_proxy {
                self.enable_proxy_if_needed();
            } else {
                self.restore_proxy();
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

    /// Test hook: deliver an event through the same path as the TorManager.
    #[cfg(test)]
    fn deliver(&self, event: DaemonEvent) {
        on_event(&self.shared, event);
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

/// Shared event handler: forwards events and applies system-proxy side effects.
fn on_event(shared: &DaemonShared, event: DaemonEvent) {
    let is_connected = matches!(
        &event,
        DaemonEvent::StateChanged { state, .. } if *state == DaemonState::Connected
    );
    let is_leaving_connected = matches!(
        &event,
        DaemonEvent::StateChanged { state, .. } if *state != DaemonState::Connected
    );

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

    forward(shared, &event);

    if is_connected {
        enable_proxy(shared);
    } else if is_leaving_connected {
        restore_proxy(shared);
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

    fn temp_paths() -> (tempfile::TempDir, AppPaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(dir.path().join("home"));
        (dir, paths)
    }

    fn daemon_with_fake(
        supported: bool,
        settings: Settings,
    ) -> (tempfile::TempDir, SayaDaemon, Arc<FakeProxy>) {
        let (dir, paths) = temp_paths();
        let proxy = Arc::new(FakeProxy {
            supported,
            ..FakeProxy::default()
        });
        let daemon = SayaDaemon::new(paths, settings, Box::new(SharedFake(Arc::clone(&proxy))));
        (dir, daemon, proxy)
    }

    #[test]
    fn work_mode_gating_allows_only_proxy() {
        assert!(work_mode_supported(WorkMode::Proxy));
        assert!(!work_mode_supported(WorkMode::Tun));
        assert!(!work_mode_supported(WorkMode::TunSplit));
        assert!(!work_mode_supported(WorkMode::Wireguard));
        assert!(!work_mode_supported(WorkMode::Shadowsocks));
        assert!(work_mode_unavailable(WorkMode::Tun).contains("TUN"));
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
    fn set_work_mode_rejects_unimplemented() {
        let (_dir, daemon, _proxy) = daemon_with_fake(true, Settings::default());
        let err = daemon.set_work_mode(WorkMode::Tun).unwrap_err();
        assert!(matches!(err, DaemonError::Unsupported(_)));
        assert_eq!(daemon.settings().work_mode, WorkMode::Proxy);
        daemon.set_work_mode(WorkMode::Proxy).unwrap();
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
    fn proxy_not_enabled_for_non_proxy_work_mode() {
        let settings = Settings {
            work_mode: WorkMode::Tun,
            ..Settings::default()
        };
        let (_dir, daemon, proxy) = daemon_with_fake(true, settings);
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
        assert!(!daemon.system_proxy_active());
        assert!(proxy.enabled.lock().unwrap().is_empty());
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
