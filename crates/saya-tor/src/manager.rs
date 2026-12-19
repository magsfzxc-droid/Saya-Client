//! High-level Tor lifecycle orchestration.
//!
//! [`TorManager`] owns the Tor process, the ControlPort connection, mode
//! selection, background recovery and the fresh-bridge cache. Events are
//! delivered through a callback as [`DaemonEvent`]s.
//!
//! Concurrency notes:
//! - `launch_lock` serialises `connect`, `disconnect`, `shutdown` and the
//!   recovery worker.
//! - Events are queued in an [`Emitter`] and dispatched from [`Emitter::flush`]
//!   *after* the relevant locks are released, so a callback may safely call
//!   back into the manager without deadlocking.

use std::collections::{HashSet, VecDeque};
use std::net::TcpStream;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use saya_core::constants::{
    AUTO_RECOVERY_DELAY_SECS, AUTO_RECOVERY_MAX_ATTEMPTS, AUTO_RECOVERY_WINDOW_SECS,
};
use saya_core::{AppPaths, DaemonEvent, DaemonState, InboundPorts, LogLevel, Settings, TorMode};
use saya_net::{
    allocate_ports, check_exit, detect_working_local_proxy, local_port_is_open, TorPorts,
};

use crate::bootstrap::{BootstrapTracker, Tracking};
use crate::bridges::{fetch_fresh_bridges_via_local, normalize_bridge_lines};
use crate::bundle::TorInstall;
use crate::control::{authenticate_control, control_query};
use crate::downloader::ensure_bundle;
use crate::fresh::{
    clear_fresh_bridges, fresh_bridges_age, load_fresh_bridges_ttl, save_fresh_bridges,
    FRESH_BRIDGES_REFRESH_AFTER_SECS,
};
use crate::pid::cleanup_stale_processes;
use crate::supervisor::{spawn_tor_process, stop_tor_run, ExitCallback, LineCallback, SpawnedTor};

/// Callback receiving lifecycle events.
pub type EventSink = Arc<dyn Fn(DaemonEvent) + Send + Sync>;
/// Callback invoked with the mode name after a successful connection.
pub type ModeCallback = Arc<dyn Fn(&str) + Send + Sync>;

const MAX_TAIL_LINES: usize = 80;
const LOCAL_PROXY_TIMEOUT: Duration = Duration::from_millis(3500);
const IP_CHECK_TIMEOUT: Duration = Duration::from_secs(18);
const MOAT_TIMEOUT: Duration = Duration::from_secs(25);
const SOCKS_READY_ATTEMPTS: usize = 40;
const LOCAL_ATTEMPTS: usize = 2;

/// Human-readable short label for a Tor mode (matches the reference).
pub fn mode_label(mode: TorMode) -> &'static str {
    match mode {
        TorMode::Auto => "Авто",
        TorMode::Fresh => "Свежие мосты",
        TorMode::Snowflake => "Snowflake",
        TorMode::Obfs4 => "obfs4",
        TorMode::Direct => "Напрямую",
        TorMode::Custom => "Свои мосты",
    }
}

fn level_from_str(level: &str) -> LogLevel {
    match level {
        "ok" => LogLevel::Ok,
        "warn" => LogLevel::Warn,
        "error" => LogLevel::Error,
        "debug" => LogLevel::Debug,
        "trace" => LogLevel::Trace,
        _ => LogLevel::Info,
    }
}

fn non_empty(value: String) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// Whether Tor reported that another process holds the data directory.
pub fn is_same_data_dir_error(lines: &[String]) -> bool {
    let text = lines.join("\n").to_lowercase();
    text.contains("same data directory") || text.contains("another tor process is running")
}

/// Whether Tor failed to bind a local listening port.
pub fn is_port_bind_error(lines: &[String]) -> bool {
    let text = lines.join("\n").to_lowercase();
    [
        "address already in use",
        "could not bind",
        "failed to bind",
        "unable to bind",
        "err creating listening port",
    ]
    .iter()
    .any(|marker| text.contains(marker))
}

/// Candidate modes for a connection request.
///
/// `fresh_available` reflects whether a usable fresh-bridge cache exists and
/// `custom_bridges` is the raw user input used for `custom`.
pub fn candidate_modes(
    requested: TorMode,
    fresh_available: bool,
    last_good: Option<TorMode>,
    custom_bridges: &str,
) -> Result<Vec<TorMode>, String> {
    if requested == TorMode::Auto {
        let mut order: Vec<TorMode> = Vec::new();
        if fresh_available {
            order.push(TorMode::Fresh);
        }
        if let Some(last) = last_good {
            if matches!(
                last,
                TorMode::Obfs4 | TorMode::Snowflake | TorMode::Direct | TorMode::Fresh
            ) && (last != TorMode::Fresh || !order.is_empty())
                && !order.contains(&last)
            {
                order.push(last);
            }
        }
        for mode in [TorMode::Snowflake, TorMode::Obfs4, TorMode::Direct] {
            if !order.contains(&mode) {
                order.push(mode);
            }
        }
        return Ok(order);
    }
    if requested == TorMode::Custom {
        let bridges = normalize_bridge_lines(custom_bridges).map_err(|err| err.to_string())?;
        if bridges.is_empty() {
            return Err(
                "Не добавлены свои мосты. Откройте «Настройки → Мои мосты», \
                 вставьте строки мостов и сохраните."
                    .to_owned(),
            );
        }
        return Ok(vec![TorMode::Custom]);
    }
    match requested {
        TorMode::Obfs4 | TorMode::Snowflake | TorMode::Direct => Ok(vec![requested]),
        other => Err(format!("Неизвестный режим: {}", other.as_str())),
    }
}

/// Result of the bootstrap loop.
enum BootstrapOutcome {
    Ready,
    Failed,
    Cancelled,
}

/// Rolling limiter for automatic reconnection attempts.
#[derive(Debug, Default)]
struct RecoveryLimiter {
    times: VecDeque<f64>,
}

impl RecoveryLimiter {
    /// Reserve an attempt within the window; returns the attempt number.
    fn reserve(&mut self, now: f64) -> Option<u32> {
        while let Some(front) = self.times.front().copied() {
            if now - front > AUTO_RECOVERY_WINDOW_SECS as f64 {
                self.times.pop_front();
            } else {
                break;
            }
        }
        if self.times.len() >= AUTO_RECOVERY_MAX_ATTEMPTS as usize {
            return None;
        }
        self.times.push_back(now);
        Some(self.times.len() as u32)
    }

    fn clear(&mut self) {
        self.times.clear();
    }
}

/// Handle used to enqueue events re-entrantly (e.g. from a callback).
#[derive(Clone, Default)]
struct EmitterHandle {
    pending: Arc<Mutex<VecDeque<DaemonEvent>>>,
}

impl EmitterHandle {
    /// Enqueue an event (safe to call from inside a dispatched callback).
    #[allow(dead_code)]
    fn push(&self, event: DaemonEvent) {
        if let Ok(mut queue) = self.pending.lock() {
            queue.push_back(event);
        }
    }
}

/// Serialises event delivery so callbacks never run while manager locks are
/// held and re-entrant emission does not recurse.
struct Emitter {
    sink: EventSink,
    pending: Arc<Mutex<VecDeque<DaemonEvent>>>,
    dispatching: AtomicBool,
}

impl Emitter {
    fn new(sink: EventSink) -> Self {
        let pending = EmitterHandle::default();
        Self {
            sink,
            pending: pending.pending,
            dispatching: AtomicBool::new(false),
        }
    }

    /// A cloneable handle for re-entrant event emission.
    #[allow(dead_code)]
    fn handle(&self) -> EmitterHandle {
        EmitterHandle {
            pending: Arc::clone(&self.pending),
        }
    }

    fn push(&self, event: DaemonEvent) {
        if let Ok(mut queue) = self.pending.lock() {
            queue.push_back(event);
        }
    }

    fn flush(&self) {
        if self.dispatching.swap(true, Ordering::SeqCst) {
            return;
        }
        struct Guard<'a>(&'a AtomicBool);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _guard = Guard(&self.dispatching);
        loop {
            let next = self
                .pending
                .lock()
                .ok()
                .and_then(|mut queue| queue.pop_front());
            match next {
                Some(event) => (self.sink)(event),
                None => break,
            }
        }
    }
}

#[derive(Default)]
struct ProcState {
    proc: Option<SpawnedTor>,
    control: Option<TcpStream>,
    stop_flag: bool,
    unexpected_handled: Option<u64>,
}

#[derive(Default)]
struct Threads {
    connect: Option<JoinHandle<()>>,
    disconnect: Option<JoinHandle<()>>,
    recovery: Option<JoinHandle<()>>,
    disconnect_scheduled: bool,
}

struct ManagerInner {
    paths: AppPaths,
    settings: Mutex<Settings>,
    emitter: Emitter,
    on_success: Option<ModeCallback>,
    auto_recover: bool,
    state: Mutex<DaemonState>,
    launch_lock: Mutex<()>,
    cancel: Arc<AtomicBool>,
    proc: Mutex<ProcState>,
    recover: Mutex<RecoveryLimiter>,
    ports: Mutex<Option<TorPorts>>,
    bundle: Mutex<Option<TorInstall>>,
    current_mode: Mutex<Option<TorMode>>,
    detected_upstream: Mutex<String>,
    refreshing: Arc<AtomicBool>,
    last_lines: Mutex<VecDeque<String>>,
    threads: Mutex<Threads>,
    run_counter: AtomicU64,
    recovery_seq: AtomicU64,
    recovery_start: Instant,
}

/// Async Tor lifecycle manager.
#[derive(Clone)]
pub struct TorManager {
    inner: Arc<ManagerInner>,
}

impl TorManager {
    /// Create a manager. `emit` receives every event; `on_success` is called
    /// with the mode name after a successful connection.
    pub fn new(
        paths: AppPaths,
        settings: Settings,
        emit: EventSink,
        on_success: Option<ModeCallback>,
        auto_recover: bool,
    ) -> Self {
        Self {
            inner: Arc::new(ManagerInner {
                paths,
                settings: Mutex::new(settings),
                emitter: Emitter::new(emit),
                on_success,
                auto_recover,
                state: Mutex::new(DaemonState::Idle),
                launch_lock: Mutex::new(()),
                cancel: Arc::new(AtomicBool::new(false)),
                proc: Mutex::new(ProcState::default()),
                recover: Mutex::new(RecoveryLimiter::default()),
                ports: Mutex::new(None),
                bundle: Mutex::new(None),
                current_mode: Mutex::new(None),
                detected_upstream: Mutex::new(String::new()),
                refreshing: Arc::new(AtomicBool::new(false)),
                last_lines: Mutex::new(VecDeque::new()),
                threads: Mutex::new(Threads::default()),
                run_counter: AtomicU64::new(0),
                recovery_seq: AtomicU64::new(0),
                recovery_start: Instant::now(),
            }),
        }
    }

    /// Current lifecycle state.
    pub fn state(&self) -> DaemonState {
        *self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Allocated Tor ports, if a connection has been prepared.
    pub fn ports(&self) -> Option<TorPorts> {
        *self
            .inner
            .ports
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Mode of the current (or last successful) connection.
    pub fn current_mode(&self) -> Option<TorMode> {
        *self
            .inner
            .current_mode
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Snapshot of the most recent Tor output lines.
    pub fn last_tor_lines(&self) -> Vec<String> {
        self.inner
            .last_lines
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    /// Snapshot of the current settings.
    pub fn settings(&self) -> Settings {
        self.inner
            .settings
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Replace the settings snapshot used by subsequent connections.
    ///
    /// The value is expected to be sanitized; the manager does not persist it.
    pub fn update_settings(&self, settings: Settings) {
        let mut guard = self
            .inner
            .settings
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *guard = settings;
    }

    /// Start connecting; returns `false` when a connect/disconnect is already
    /// in progress.
    pub fn connect(&self, mode: Option<TorMode>) -> bool {
        let inner = &self.inner;
        let guard = inner
            .launch_lock
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if matches!(
            self.state(),
            DaemonState::Preparing
                | DaemonState::Connecting
                | DaemonState::Connected
                | DaemonState::Disconnecting
        ) {
            return false;
        }
        inner.cancel.store(false, Ordering::SeqCst);
        inner
            .recover
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clear();
        inner.recovery_seq.fetch_add(1, Ordering::SeqCst);
        inner
            .threads
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .recovery = None;

        self.set_state(DaemonState::Preparing, "Подготовка…", Vec::new());
        let chosen = mode.unwrap_or_else(|| self.settings().tor_mode);
        drop(guard);
        self.launch_connect_thread(chosen);
        self.flush();
        true
    }

    /// Cancel any active connection and stop Tor.
    pub fn disconnect(&self) {
        let inner = &self.inner;
        let guard = inner
            .launch_lock
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let state = self.state();
        if state == DaemonState::Idle {
            return;
        }
        inner.cancel.store(true, Ordering::SeqCst);
        if state != DaemonState::Disconnecting {
            self.set_state(DaemonState::Disconnecting, "Отключение…", Vec::new());
        }
        let (connect_alive, disconnect_alive, scheduled) = {
            let threads = inner
                .threads
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            (
                threads
                    .connect
                    .as_ref()
                    .is_some_and(|handle| !handle.is_finished()),
                threads
                    .disconnect
                    .as_ref()
                    .is_some_and(|handle| !handle.is_finished()),
                threads.disconnect_scheduled,
            )
        };
        if connect_alive || disconnect_alive || scheduled {
            drop(guard);
            self.flush();
            return;
        }
        inner
            .threads
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .disconnect_scheduled = true;
        drop(guard);
        self.flush();

        let worker = Arc::clone(inner);
        let spawned = thread::Builder::new()
            .name("saya-disconnect".to_owned())
            .spawn(move || TorManager { inner: worker }.disconnect_worker());
        let mut threads = inner
            .threads
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Ok(handle) = spawned {
            threads.disconnect = Some(handle);
        }
        threads.disconnect_scheduled = false;
    }

    /// Stop everything synchronously (used on application shutdown).
    pub fn shutdown(&self, timeout: Duration) {
        let inner = &self.inner;
        inner.cancel.store(true, Ordering::SeqCst);
        inner.recovery_seq.fetch_add(1, Ordering::SeqCst);

        let recovery = inner
            .threads
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .recovery
            .take();
        if let Some(handle) = recovery {
            join_with_timeout(handle, timeout.min(Duration::from_millis(1500)));
        }
        let connect = inner
            .threads
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .connect
            .take();
        if let Some(handle) = connect {
            join_with_timeout(handle, timeout.min(Duration::from_secs(2)));
        }
        {
            let _guard = inner
                .launch_lock
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            self.stop_tor();
        }
        self.set_state(DaemonState::Idle, "Отключено", Vec::new());
        self.flush();
    }

    /// Re-run the exit-IP check when connected.
    pub fn refresh_ip_async(&self) -> bool {
        if self.state() != DaemonState::Connected || self.ports().is_none() {
            return false;
        }
        self.check_ip_async();
        true
    }

    // ---------------------------------------------------------------- workers

    fn launch_connect_thread(&self, chosen: TorMode) {
        let inner = Arc::clone(&self.inner);
        let spawned = thread::Builder::new()
            .name("saya-connect".to_owned())
            .spawn(move || TorManager { inner }.connect_worker(chosen));
        if let Ok(handle) = spawned {
            self.inner
                .threads
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .connect = Some(handle);
        }
    }

    fn connect_worker(&self, requested: TorMode) {
        let result =
            std::panic::catch_unwind(AssertUnwindSafe(|| self.connect_worker_inner(requested)));
        if result.is_err() {
            self.stop_tor();
            if self.inner.cancel.load(Ordering::SeqCst) {
                self.finish_cancel();
            } else {
                self.log_line(LogLevel::Error, "Непредвиденная ошибка: внутренняя ошибка");
                self.set_state(
                    DaemonState::Error,
                    "Ошибка подключения",
                    vec!["внутренняя ошибка".to_owned()],
                );
                self.flush();
            }
        }
    }

    fn connect_worker_inner(&self, requested: TorMode) {
        self.stop_tor();
        let stale = cleanup_stale_processes(&self.inner.paths, None, None, None, None, None);
        if !stale.is_empty() {
            self.log_line(
                LogLevel::Info,
                &format!(
                    "Остановлены зависшие процессы Tor от прошлого запуска ({} шт.).",
                    stale.len()
                ),
            );
            self.flush();
        }
        if self.inner.cancel.load(Ordering::SeqCst) {
            self.finish_cancel();
            return;
        }

        let settings = self.settings();
        let prefs = TorPorts::new(
            settings.socks_port,
            settings.http_port,
            settings.control_port,
        );
        let ports = match allocate_ports(prefs) {
            Ok(ports) => ports,
            Err(err) => {
                self.log_line(LogLevel::Error, &format!("Непредвиденная ошибка: {err}"));
                self.set_state(
                    DaemonState::Error,
                    "Ошибка подключения",
                    vec![err.to_string()],
                );
                self.flush();
                return;
            }
        };
        *self
            .inner
            .ports
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(ports);
        self.push_ports(ports);
        self.flush();

        self.log_line(LogLevel::Info, "Подготовка Tor Expert Bundle…");
        self.flush();
        let manual_dir = settings.tor_dir.clone();
        let bundle = {
            let inner = Arc::clone(&self.inner);
            let log_inner = Arc::clone(&self.inner);
            let progress = move |percent: u8, detail: &str| {
                TorManager {
                    inner: Arc::clone(&inner),
                }
                .progress(percent, detail);
            };
            let log = move |level: &str, text: &str| {
                let manager = TorManager {
                    inner: Arc::clone(&log_inner),
                };
                manager.log_line(level_from_str(level), text);
                manager.flush();
            };
            let cancel = Arc::clone(&self.inner.cancel);
            ensure_bundle(
                &self.inner.paths,
                progress,
                log,
                &manual_dir,
                Some(&cancel),
                false,
            )
        };
        let bundle = match bundle {
            Ok(bundle) => bundle,
            Err(err) if err.is_cancelled() => {
                self.finish_cancel();
                return;
            }
            Err(err) => {
                self.log_line(LogLevel::Error, &format!("Непредвиденная ошибка: {err}"));
                self.set_state(
                    DaemonState::Error,
                    "Ошибка подключения",
                    vec![err.to_string()],
                );
                self.flush();
                return;
            }
        };
        *self
            .inner
            .bundle
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(bundle);
        if self.inner.cancel.load(Ordering::SeqCst) {
            self.finish_cancel();
            return;
        }

        let fresh_available = !load_fresh_bridges_ttl(&self.inner.paths).is_empty();
        let candidates = match candidate_modes(
            requested,
            fresh_available,
            settings.last_good_mode,
            &settings.custom_bridges,
        ) {
            Ok(candidates) => candidates,
            Err(message) => {
                self.set_state(
                    DaemonState::Error,
                    &message,
                    vec!["Откройте «Настройки → Мои мосты» и добавьте строки мостов.".to_owned()],
                );
                self.flush();
                return;
            }
        };
        let total = candidates.len() as u8;
        let configured_upstream = settings.upstream_proxy.trim().to_owned();

        let first_upstream = if !configured_upstream.is_empty() {
            configured_upstream.clone()
        } else {
            self.inner
                .detected_upstream
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .clone()
        };
        let mut rounds: Vec<(String, bool)> = vec![(
            first_upstream.clone(),
            !first_upstream.is_empty() && configured_upstream.is_empty(),
        )];
        let mut tried: HashSet<String> = HashSet::new();
        tried.insert(first_upstream.clone());

        let mut round_idx = 0;
        while round_idx < rounds.len() {
            let (upstream, is_local) = rounds[round_idx].clone();
            round_idx += 1;
            for (idx, mode) in candidates.iter().enumerate() {
                if self.inner.cancel.load(Ordering::SeqCst) {
                    break;
                }
                let label = mode_label(*mode);
                let ok = self.run_attempt(*mode, &upstream, (idx + 1) as u8, total, is_local);
                if self.inner.cancel.load(Ordering::SeqCst) {
                    break;
                }
                if ok {
                    if is_local {
                        *self
                            .inner
                            .detected_upstream
                            .lock()
                            .unwrap_or_else(|poison| poison.into_inner()) = upstream.clone();
                    }
                    *self
                        .inner
                        .current_mode
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner()) = Some(*mode);
                    self.set_state(DaemonState::Connected, "Подключено", Vec::new());
                    self.progress(100, "Защищённое соединение установлено");
                    let ports = self.ports().unwrap_or(TorPorts::new(0, 0, 0));
                    self.log_line(
                        LogLevel::Ok,
                        &format!(
                            "Подключено: {label}. SOCKS5 127.0.0.1:{}, HTTP 127.0.0.1:{}",
                            ports.socks, ports.http
                        ),
                    );
                    self.inner
                        .settings
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .last_good_mode = Some(*mode);
                    self.flush();
                    if let Some(callback) = &self.inner.on_success {
                        callback(mode.as_str());
                    }
                    self.check_ip_async();
                    self.maybe_refresh_fresh_bridges(ports);
                    return;
                }

                if *mode == TorMode::Fresh && !self.inner.cancel.load(Ordering::SeqCst) {
                    clear_fresh_bridges(&self.inner.paths);
                }
                self.log_line(LogLevel::Warn, &format!("Способ «{label}» не сработал."));
                self.stop_tor();
                if (idx as u8) + 1 < total {
                    self.log_line(LogLevel::Info, "Пробую следующий способ…");
                    self.progress(0, "Переключение способа подключения…");
                }
                self.flush();
            }

            if self.inner.cancel.load(Ordering::SeqCst)
                || !configured_upstream.is_empty()
                || is_local
            {
                continue;
            }

            self.log_line(
                LogLevel::Info,
                "Ищу локальный прокси на компьютере (Clash, v2ray, sing-box и др.)…",
            );
            self.progress(0, "Поиск локального прокси…");
            self.flush();
            let exclude = self.ports().map(TorPorts::as_array).unwrap_or([0, 0, 0]);
            let found = detect_working_local_proxy(None, LOCAL_PROXY_TIMEOUT, &exclude);
            if self.inner.cancel.load(Ordering::SeqCst) {
                break;
            }
            match found {
                Some(found) => {
                    *self
                        .inner
                        .detected_upstream
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner()) = found.clone();
                    if tried.contains(&found) {
                        self.log_line(
                            LogLevel::Info,
                            &format!("Локальный прокси {found} уже проверен и не помог."),
                        );
                    } else {
                        tried.insert(found.clone());
                        self.log_line(
                            LogLevel::Ok,
                            &format!(
                                "Найден рабочий локальный прокси {found}. Пробую подключиться через него."
                            ),
                        );
                        rounds.push((found, true));
                    }
                }
                None => {
                    self.log_line(LogLevel::Info, "Работающий локальный прокси не найден.");
                }
            }
            self.flush();
        }

        self.stop_tor();
        if self.inner.cancel.load(Ordering::SeqCst) {
            self.finish_cancel();
            return;
        }
        let hints = vec![
            "Проверьте, есть ли интернет в браузере без «Воли».".to_owned(),
            "Попробуйте вручную режимы Snowflake или obfs4.".to_owned(),
            "Получите свежие мосты: Telegram @GetBridgesBot, письмо на bridges@torproject.org \
             или сайт bridges.torproject.org — и добавьте их в «Настройки → Мои мосты»."
                .to_owned(),
            "Попробуйте другую сеть: мобильный интернет или Wi-Fi другой сети.".to_owned(),
            "Если у вас уже работает VPN или локальный прокси (Clash, v2ray, sing-box), \
             программа пробует найти его сама; можно указать его вручную в \
             «Настройки → Подключение → Вышестоящий прокси»."
                .to_owned(),
        ];
        self.set_state(DaemonState::Error, "Не удалось подключиться", hints);
        self.log_line(LogLevel::Error, "Все способы подключения исчерпаны.");
        self.flush();
    }

    fn run_attempt(
        &self,
        mode: TorMode,
        upstream: &str,
        index: u8,
        total: u8,
        via_local: bool,
    ) -> bool {
        let label = mode_label(mode);
        let Some(bundle) = self
            .inner
            .bundle
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
        else {
            return false;
        };
        self.inner.emitter.push(DaemonEvent::Attempt {
            tor_mode: mode,
            index,
            total,
            via_local_proxy: via_local,
        });
        self.set_state(
            DaemonState::Connecting,
            &format!("{label}: подключение…"),
            Vec::new(),
        );
        let suffix = if via_local {
            " (через локальный прокси)"
        } else {
            ""
        };
        self.log_line(
            LogLevel::Info,
            &format!("Попытка {index}/{total}: {label}{suffix}"),
        );
        self.progress(0, &format!("{label}: запуск Tor…"));
        self.flush();

        for local_try in 0..LOCAL_ATTEMPTS {
            if let Err(err) = self.start_tor(&bundle, mode, upstream) {
                self.record_line(format!("Ошибка запуска: {err}"));
                self.log_line(
                    LogLevel::Error,
                    &format!("Не удалось запустить Tor ({label}): {err}"),
                );
                self.stop_tor();
                self.flush();
                return false;
            }
            let started = true;
            if matches!(self.wait_bootstrapped(mode, label), BootstrapOutcome::Ready) {
                return true;
            }
            if self.inner.cancel.load(Ordering::SeqCst) {
                return false;
            }
            let failed_lines = self.last_lines_snapshot();
            self.stop_tor();
            if local_try + 1 >= LOCAL_ATTEMPTS {
                break;
            }
            if started && is_same_data_dir_error(&failed_lines) {
                let cleaned = cleanup_stale_processes(
                    &self.inner.paths,
                    Some(&bundle.tor_exe),
                    Some(&bundle.lyrebird_exe),
                    None,
                    None,
                    None,
                );
                if !cleaned.is_empty() {
                    self.log_line(
                        LogLevel::Warn,
                        &format!(
                            "Папка данных Tor была занята зависшим процессом — остановил его \
                             ({} шт.) и пробую снова…",
                            cleaned.len()
                        ),
                    );
                    self.progress(0, &format!("{label}: повторный запуск Tor…"));
                    self.flush();
                    continue;
                }
            }
            if is_port_bind_error(&failed_lines) {
                self.log_line(
                    LogLevel::Warn,
                    "Локальный порт для Tor оказался занят — подбираю свободные порты и пробую снова…",
                );
                let settings = self.settings();
                let prefs = TorPorts::new(
                    settings.socks_port,
                    settings.http_port,
                    settings.control_port,
                );
                if let Ok(new_ports) = allocate_ports(prefs) {
                    *self
                        .inner
                        .ports
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner()) = Some(new_ports);
                    self.push_ports(new_ports);
                }
                self.progress(0, &format!("{label}: повторный запуск Tor…"));
                self.flush();
                continue;
            }
            break;
        }
        false
    }

    fn start_tor(&self, bundle: &TorInstall, mode: TorMode, upstream: &str) -> Result<(), String> {
        std::fs::create_dir_all(self.inner.paths.tor_data_dir()).map_err(|err| err.to_string())?;
        let settings = self.settings();
        let fresh_text = if mode == TorMode::Fresh {
            load_fresh_bridges_ttl(&self.inner.paths).join("\n")
        } else {
            String::new()
        };
        let ports = self.ports().unwrap_or(TorPorts::new(0, 0, 0));
        let text = crate::torrc::build_torrc(
            &self.inner.paths,
            bundle,
            mode.as_str(),
            &ports,
            &settings.custom_bridges,
            upstream,
            &fresh_text,
        )
        .map_err(|err| err.to_string())?;

        let run_id = self.inner.run_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let line_manager = self.clone();
        let on_line: LineCallback = Arc::new(move |_run_id, text| {
            line_manager.record_tor_line(text);
        });
        let exit_manager = self.clone();
        let on_exit: ExitCallback = Arc::new(move |run_id| {
            exit_manager.handle_unexpected_tor_exit(run_id);
        });
        let spawned = spawn_tor_process(&self.inner.paths, bundle, &text, run_id, on_line, on_exit)
            .map_err(|err| err.to_string())?;

        let mut proc = self
            .inner
            .proc
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        proc.stop_flag = false;
        proc.unexpected_handled = None;
        proc.proc = Some(spawned);
        drop(proc);
        self.clear_lines();
        Ok(())
    }

    fn wait_bootstrapped(&self, mode: TorMode, label: &str) -> BootstrapOutcome {
        let start = Instant::now();
        let mut tracker = BootstrapTracker::new(label, mode.as_str(), start);
        let mut socket: Option<TcpStream> = None;
        loop {
            if self.inner.cancel.load(Ordering::SeqCst) {
                return BootstrapOutcome::Cancelled;
            }
            let proc = self
                .inner
                .proc
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .proc
                .clone();
            let Some(proc) = proc else {
                return BootstrapOutcome::Failed;
            };
            if proc.has_exited() {
                let code = proc.exit_code().unwrap_or(-1);
                self.log_line(
                    LogLevel::Error,
                    &format!("Tor завершился с кодом {code} ({label})."),
                );
                let lines = self.last_lines_snapshot();
                if is_same_data_dir_error(&lines) {
                    self.log_line(
                        LogLevel::Error,
                        "Папка данных Tor занята другим процессом tor.exe (например, запущен второй \
                         экземпляр «Воли» или остался старый процесс). Закройте лишний экземпляр \
                         программы и повторите.",
                    );
                }
                for line in lines.iter().rev().take(4) {
                    let low = line.to_lowercase();
                    if low.contains("[err]") || low.contains("[warn]") {
                        let snippet: String = line.chars().take(300).collect();
                        self.log_line(LogLevel::Debug, &format!("Tor: {snippet}"));
                    }
                }
                self.flush();
                return BootstrapOutcome::Failed;
            }

            let now = Instant::now();
            if tracker.timed_out(now) {
                self.log_line(LogLevel::Warn, &tracker.timeout_warning());
                self.flush();
                return BootstrapOutcome::Failed;
            }
            if socket.is_none() {
                let cookie = self.inner.paths.tor_data_dir().join("control_auth_cookie");
                let control_port = self.ports().map(|ports| ports.control).unwrap_or(0);
                socket = authenticate_control(control_port, &cookie);
                if socket.is_none() {
                    if tracker.stalled(now) {
                        self.log_line(LogLevel::Warn, &tracker.controlport_warning());
                        self.flush();
                        return BootstrapOutcome::Failed;
                    }
                    thread::sleep(Duration::from_millis(300));
                    continue;
                }
            }

            let reply = match socket.as_mut() {
                Some(stream) => control_query(stream, "GETINFO status/bootstrap-phase"),
                None => continue,
            };
            let reply = match reply {
                Ok(reply) => reply,
                Err(_) => {
                    socket = None;
                    continue;
                }
            };

            match tracker.on_reply(now, &reply) {
                Tracking::Progress { percent, detail } => {
                    self.progress(percent, &detail);
                    self.flush();
                }
                Tracking::Ready => {
                    let mut ready = false;
                    for _ in 0..SOCKS_READY_ATTEMPTS {
                        if self.inner.cancel.load(Ordering::SeqCst) {
                            return BootstrapOutcome::Cancelled;
                        }
                        let alive = self
                            .inner
                            .proc
                            .lock()
                            .unwrap_or_else(|poison| poison.into_inner())
                            .proc
                            .as_ref()
                            .is_some_and(|proc| !proc.has_exited());
                        if !alive {
                            return BootstrapOutcome::Failed;
                        }
                        if let Some(ports) = self.ports() {
                            if local_port_is_open(ports.socks, Duration::from_millis(200)) {
                                ready = true;
                                break;
                            }
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                    if !ready {
                        self.log_line(LogLevel::Warn, &tracker.socks_warning());
                        self.flush();
                        return BootstrapOutcome::Failed;
                    }
                    self.inner
                        .proc
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .control = socket.take();
                    return BootstrapOutcome::Ready;
                }
                Tracking::Idle => {}
            }

            if tracker.stalled(now) {
                self.log_line(LogLevel::Warn, &tracker.stall_warning());
                self.flush();
                return BootstrapOutcome::Failed;
            }
            thread::sleep(Duration::from_millis(350));
        }
    }

    fn stop_tor(&self) {
        let (control, proc) = {
            let mut state = self
                .inner
                .proc
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let control = state.control.take();
            let proc = state.proc.take();
            state.stop_flag = true;
            (control, proc)
        };
        stop_tor_run(control, proc.as_ref(), &self.inner.paths);
        self.inner
            .proc
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .stop_flag = false;
    }

    fn disconnect_worker(&self) {
        self.stop_tor();
        self.finish_cancel();
    }

    fn check_ip_async(&self) {
        let Some(ports) = self.ports() else {
            return;
        };
        let manager = self.clone();
        let cancel = Arc::clone(&self.inner.cancel);
        let spawned = thread::Builder::new()
            .name("saya-ip-check".to_owned())
            .spawn(move || {
                let event = match check_exit(ports.socks, IP_CHECK_TIMEOUT) {
                    Ok(info) => DaemonEvent::ExitIp {
                        ip: non_empty(info.ip),
                        is_tor: info.is_tor,
                        country: non_empty(info.country),
                        country_name: non_empty(info.country_name),
                        city: non_empty(info.city),
                        org: non_empty(info.org),
                        error: None,
                    },
                    Err(err) => DaemonEvent::ExitIp {
                        ip: None,
                        is_tor: None,
                        country: None,
                        country_name: None,
                        city: None,
                        org: None,
                        error: Some(err.to_string()),
                    },
                };
                if cancel.load(Ordering::SeqCst) {
                    return;
                }
                manager.inner.emitter.push(event);
                manager.flush();
            });
        let _ = spawned;
    }

    fn maybe_refresh_fresh_bridges(&self, ports: TorPorts) {
        if self.inner.refreshing.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(age) = fresh_bridges_age(&self.inner.paths) {
            if age < FRESH_BRIDGES_REFRESH_AFTER_SECS {
                self.inner.refreshing.store(false, Ordering::SeqCst);
                return;
            }
        }
        if ports.http == 0 {
            self.inner.refreshing.store(false, Ordering::SeqCst);
            return;
        }
        let manager = self.clone();
        let refreshing = Arc::clone(&self.inner.refreshing);
        let cancel = Arc::clone(&self.inner.cancel);
        let paths = self.inner.paths.clone();
        let spawned = thread::Builder::new()
            .name("saya-refresh-bridges".to_owned())
            .spawn(move || {
                struct Reset(Arc<AtomicBool>);
                impl Drop for Reset {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::SeqCst);
                    }
                }
                let _reset = Reset(refreshing);
                let mut lines: Vec<String> = Vec::new();
                let mut last_error: Option<String> = None;
                for attempt in 0..2 {
                    match fetch_fresh_bridges_via_local(ports.http, MOAT_TIMEOUT, "ru") {
                        Ok(found) if !found.is_empty() => {
                            lines = found;
                            break;
                        }
                        Ok(_) => {}
                        Err(err) => last_error = Some(err.to_string()),
                    }
                    if attempt == 0 {
                        thread::sleep(Duration::from_millis(1500));
                    }
                }
                if !lines.is_empty() {
                    let _ = save_fresh_bridges(&paths, &lines);
                    if !cancel.load(Ordering::SeqCst) {
                        manager.log_line(
                            LogLevel::Info,
                            &format!(
                                "Получены свежие мосты ({} шт.) — следующее подключение будет быстрее.",
                                lines.len()
                            ),
                        );
                        manager.flush();
                    }
                } else if let Some(err) = last_error {
                    if !cancel.load(Ordering::SeqCst) {
                        manager.log_line(
                            LogLevel::Debug,
                            &format!("Не удалось получить свежие мосты: {err}"),
                        );
                        manager.flush();
                    }
                }
            });
        let _ = spawned;
    }

    // -------------------------------------------------------------- recovery

    fn reserve_recovery_attempt(&self) -> Option<u32> {
        if !self.inner.auto_recover {
            return None;
        }
        let now = self.inner.recovery_start.elapsed().as_secs_f64();
        self.inner
            .recover
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .reserve(now)
    }

    fn claim_unexpected_exit(&self, run_id: u64) -> bool {
        let mut state = self
            .inner
            .proc
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let Some(current) = state.proc.as_ref() else {
            return false;
        };
        if current.run_id != run_id {
            return false;
        }
        if state.stop_flag {
            return false;
        }
        if self.state() != DaemonState::Connected {
            return false;
        }
        if state.unexpected_handled == Some(run_id) {
            return false;
        }
        state.unexpected_handled = Some(run_id);
        true
    }

    fn handle_unexpected_tor_exit(&self, run_id: u64) {
        if !self.claim_unexpected_exit(run_id) {
            return;
        }
        self.stop_tor();
        let guard = self
            .inner
            .launch_lock
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if self.inner.cancel.load(Ordering::SeqCst) || self.state() != DaemonState::Connected {
            return;
        }
        self.log_line(LogLevel::Error, "Процесс Tor завершился неожиданно.");
        if let Some(attempt) = self.reserve_recovery_attempt() {
            self.log_line(
                LogLevel::Warn,
                &format!(
                    "Автоматически переподключаюсь (попытка {attempt}/{AUTO_RECOVERY_MAX_ATTEMPTS})…"
                ),
            );
            self.set_state(
                DaemonState::Connecting,
                "Восстановление соединения…",
                Vec::new(),
            );
            let token = self.inner.recovery_seq.fetch_add(1, Ordering::SeqCst) + 1;
            drop(guard);
            self.flush();
            self.start_recovery_worker(token);
            return;
        }
        self.set_state(
            DaemonState::Error,
            "Соединение с Tor прервано",
            vec![
                "Нажмите «Подключиться», чтобы попробовать снова.".to_owned(),
                "Проверьте интернет и при необходимости перезапустите «Волю».".to_owned(),
            ],
        );
        drop(guard);
        self.flush();
    }

    fn start_recovery_worker(&self, token: u64) {
        let manager = self.clone();
        let cancel = Arc::clone(&self.inner.cancel);
        let current_id = thread::current().id();
        let spawned = thread::Builder::new()
            .name("saya-auto-recover".to_owned())
            .spawn(move || {
                let deadline = Instant::now() + Duration::from_secs_f64(AUTO_RECOVERY_DELAY_SECS);
                while Instant::now() < deadline {
                    if cancel.load(Ordering::SeqCst) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                let guard = manager
                    .inner
                    .launch_lock
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                {
                    let threads = manager
                        .inner
                        .threads
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    let belongs = threads.recovery.as_ref().map(|handle| handle.thread().id())
                        == Some(current_id);
                    if !belongs {
                        return;
                    }
                }
                if manager.inner.recovery_seq.load(Ordering::SeqCst) != token
                    || manager.inner.cancel.load(Ordering::SeqCst)
                    || manager.state() != DaemonState::Connecting
                {
                    return;
                }
                manager
                    .inner
                    .threads
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .recovery = None;
                let chosen = manager.settings().tor_mode;
                manager.inner.cancel.store(false, Ordering::SeqCst);
                manager.set_state(DaemonState::Preparing, "Подготовка…", Vec::new());
                drop(guard);
                manager.flush();
                manager.launch_connect_thread(chosen);
            });
        if let Ok(handle) = spawned {
            self.inner
                .threads
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .recovery = Some(handle);
        }
    }

    // --------------------------------------------------------------- helpers

    fn finish_cancel(&self) {
        self.set_state(DaemonState::Idle, "Отключено", Vec::new());
        self.flush();
    }

    fn set_state(&self, state: DaemonState, message: &str, hints: Vec<String>) {
        {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            *guard = state;
        }
        self.inner.emitter.push(DaemonEvent::StateChanged {
            state,
            message: message.to_owned(),
            hints,
        });
    }

    fn log_line(&self, level: LogLevel, text: &str) {
        self.inner.emitter.push(DaemonEvent::Log {
            level,
            target: "saya_tor::manager".to_owned(),
            text: text.to_owned(),
        });
    }

    fn progress(&self, percent: u8, detail: &str) {
        self.inner.emitter.push(DaemonEvent::Progress {
            percent: percent.min(100),
            detail: detail.to_owned(),
        });
    }

    fn push_ports(&self, ports: TorPorts) {
        self.inner.emitter.push(DaemonEvent::Ports {
            socks: ports.socks,
            http: ports.http,
            control: ports.control,
            inbound: InboundPorts::default(),
        });
    }

    fn flush(&self) {
        self.inner.emitter.flush();
    }

    fn record_tor_line(&self, text: &str) {
        {
            let mut lines = self
                .inner
                .last_lines
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if lines.len() >= MAX_TAIL_LINES {
                lines.pop_front();
            }
            lines.push_back(text.to_owned());
        }
        let low = text.to_lowercase();
        if low.contains("[warn]") || low.contains("[err]") {
            let snippet: String = text.chars().take(300).collect();
            self.log_line(LogLevel::Debug, &format!("Tor: {snippet}"));
            self.flush();
        }
    }

    fn record_line(&self, text: String) {
        let mut lines = self
            .inner
            .last_lines
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if lines.len() >= MAX_TAIL_LINES {
            lines.pop_front();
        }
        lines.push_back(text);
    }

    fn last_lines_snapshot(&self) -> Vec<String> {
        self.inner
            .last_lines
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    fn clear_lines(&self) {
        self.inner
            .last_lines
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clear();
    }
}

fn join_with_timeout(handle: JoinHandle<()>, timeout: Duration) {
    if handle.thread().id() == thread::current().id() {
        return;
    }
    let deadline = Instant::now() + timeout;
    while !handle.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    if handle.is_finished() {
        let _ = handle.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use saya_core::constants::{BOOTSTRAP_TIMEOUT_SNOWFLAKE_SECS, STALL_TIMEOUT_FRESH_SECS};

    fn settings() -> Settings {
        Settings::default()
    }

    fn manager(events: Arc<Mutex<Vec<DaemonEvent>>>) -> TorManager {
        let sink: EventSink = Arc::new(move |event| {
            events.lock().unwrap().push(event);
        });
        let dir = std::env::temp_dir().join(format!("saya-manager-{}", std::process::id()));
        TorManager::new(AppPaths::new(dir), settings(), sink, None, false)
    }

    #[test]
    fn candidate_modes_auto_ordering() {
        let order = candidate_modes(TorMode::Auto, false, None, "").unwrap();
        assert_eq!(
            order,
            vec![TorMode::Snowflake, TorMode::Obfs4, TorMode::Direct]
        );
        let order = candidate_modes(TorMode::Auto, false, Some(TorMode::Obfs4), "").unwrap();
        assert_eq!(
            order,
            vec![TorMode::Obfs4, TorMode::Snowflake, TorMode::Direct]
        );
        let order = candidate_modes(TorMode::Auto, true, Some(TorMode::Snowflake), "").unwrap();
        assert_eq!(
            order,
            vec![
                TorMode::Fresh,
                TorMode::Snowflake,
                TorMode::Obfs4,
                TorMode::Direct
            ]
        );
        // `last_good = fresh` without a fresh cache is skipped.
        let order = candidate_modes(TorMode::Auto, false, Some(TorMode::Fresh), "").unwrap();
        assert_eq!(
            order,
            vec![TorMode::Snowflake, TorMode::Obfs4, TorMode::Direct]
        );
        // `last_good = custom` is ignored in auto.
        let order = candidate_modes(TorMode::Auto, false, Some(TorMode::Custom), "").unwrap();
        assert_eq!(
            order,
            vec![TorMode::Snowflake, TorMode::Obfs4, TorMode::Direct]
        );
    }

    #[test]
    fn candidate_modes_fixed_and_errors() {
        assert_eq!(
            candidate_modes(TorMode::Direct, false, None, "").unwrap(),
            vec![TorMode::Direct]
        );
        assert_eq!(
            candidate_modes(TorMode::Obfs4, false, None, "").unwrap(),
            vec![TorMode::Obfs4]
        );
        let err = candidate_modes(TorMode::Custom, false, None, "").unwrap_err();
        assert!(err.contains("Не добавлены свои мосты"));
        let custom = candidate_modes(
            TorMode::Custom,
            false,
            None,
            "obfs4 1.2.3.4:443 FP cert=abc iat-mode=0",
        )
        .unwrap();
        assert_eq!(custom, vec![TorMode::Custom]);
        let err = candidate_modes(TorMode::Fresh, false, None, "").unwrap_err();
        assert_eq!(err, "Неизвестный режим: fresh");
    }

    #[test]
    fn detectors_match_reference_markers() {
        assert!(is_same_data_dir_error(&[
            "err: another Tor process is running with the same data directory".to_owned()
        ]));
        assert!(!is_same_data_dir_error(&["all good".to_owned()]));
        assert!(is_port_bind_error(&[
            "Could not bind to 127.0.0.1:9150: Address already in use".to_owned()
        ]));
        assert!(!is_port_bind_error(&["nothing here".to_owned()]));
    }

    #[test]
    fn recovery_limiter_allows_three_per_window() {
        let mut limiter = RecoveryLimiter::default();
        assert_eq!(limiter.reserve(0.0), Some(1));
        assert_eq!(limiter.reserve(1.0), Some(2));
        assert_eq!(limiter.reserve(2.0), Some(3));
        assert_eq!(limiter.reserve(3.0), None);
        // After the window passes the oldest attempts are pruned.
        assert_eq!(
            limiter.reserve(AUTO_RECOVERY_WINDOW_SECS as f64 + 1.0),
            Some(3)
        );
        limiter.clear();
        assert_eq!(limiter.reserve(1000.0), Some(1));
    }

    #[test]
    fn emitter_preserves_order_and_handles_reentrancy() {
        let seen: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let emitter = Emitter::new({
            let seen = Arc::clone(&seen);
            Arc::new(move |event| {
                if let DaemonEvent::Log { text, .. } = &event {
                    seen.lock()
                        .unwrap()
                        .push(if text == "a" { "a" } else { "b" });
                }
            })
        });
        emitter.push(DaemonEvent::Log {
            level: LogLevel::Info,
            target: "test".into(),
            text: "a".into(),
        });
        emitter.push(DaemonEvent::Log {
            level: LogLevel::Info,
            target: "test".into(),
            text: "b".into(),
        });
        emitter.flush();
        assert_eq!(*seen.lock().unwrap(), vec!["a", "b"]);

        // Events pushed during dispatch are still delivered by the same flush.
        let handle = emitter.handle();
        let nested: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let nested_sink: EventSink = {
            let handle = handle.clone();
            let nested = Arc::clone(&nested);
            Arc::new(move |event| {
                if let DaemonEvent::Log { text, .. } = &event {
                    if text == "first" {
                        handle.push(DaemonEvent::Log {
                            level: LogLevel::Info,
                            target: "test".into(),
                            text: "second".into(),
                        });
                        nested.lock().unwrap().push("first");
                    } else {
                        nested.lock().unwrap().push("second");
                    }
                }
            })
        };
        let emitter2 = Emitter {
            sink: nested_sink,
            pending: emitter.pending.clone(),
            dispatching: AtomicBool::new(false),
        };
        emitter2.push(DaemonEvent::Log {
            level: LogLevel::Info,
            target: "test".into(),
            text: "first".into(),
        });
        emitter2.flush();
        assert_eq!(*nested.lock().unwrap(), vec!["first", "second"]);
    }

    #[test]
    fn connect_is_rejected_while_active_or_connected() {
        let events = Arc::new(Mutex::new(Vec::new()));
        for state in [
            DaemonState::Connected,
            DaemonState::Preparing,
            DaemonState::Connecting,
            DaemonState::Disconnecting,
        ] {
            let manager = manager(events.clone());
            *manager
                .inner
                .state
                .lock()
                .unwrap_or_else(|poison| poison.into_inner()) = state;
            assert!(
                !manager.connect(None),
                "connect must be rejected in {}",
                state.as_str()
            );
        }
    }

    #[test]
    fn disconnect_from_idle_is_noop() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let manager = manager(events);
        manager.disconnect();
        assert_eq!(manager.state(), DaemonState::Idle);
    }

    #[test]
    fn mode_labels_and_timeout_constants_are_expected() {
        assert_eq!(mode_label(TorMode::Auto), "Авто");
        assert_eq!(mode_label(TorMode::Custom), "Свои мосты");
        assert_eq!(mode_label(TorMode::Direct), "Напрямую");
        assert_eq!(BOOTSTRAP_TIMEOUT_SNOWFLAKE_SECS, 110);
        assert_eq!(STALL_TIMEOUT_FRESH_SECS, 30);
    }

    #[test]
    fn settings_snapshot_reflects_updates() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let manager = manager(events);
        assert_eq!(manager.settings().tor_mode, TorMode::Auto);
        manager
            .inner
            .settings
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .last_good_mode = Some(TorMode::Obfs4);
        assert_eq!(manager.settings().last_good_mode, Some(TorMode::Obfs4));
    }
}
