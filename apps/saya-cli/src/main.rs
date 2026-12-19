//! Saya Client command-line interface.
//!
//! Subcommands mirror the reference «Воля» console mode: `connect`, `status`,
//! `disconnect`, `doctor` (self-check) and `restore-proxy`.

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use saya_core::{
    country_name, AppPaths, AppRule, DaemonEvent, DaemonState, LogLevel, MatchKind, RuleAction,
    Settings, SplitPolicy, TorMode, WorkMode, APP_NAME, APP_VERSION,
};
use saya_daemon::DaemonClient;
use saya_inbounds::{
    load_or_create_secrets, shadowsocks_profile_json, shadowsocks_uri, wireguard_client_config,
};
use saya_net::{allocate_ports, local_port_is_open, TorPorts};
use saya_platform::{
    get_current, has_backup, is_supported, process_alive, restore_stale_proxy, restore_system_proxy,
};
use saya_tor::{
    cleanup_stale_processes, fresh_bridges_age, load_tor_pid, normalize_bridge_lines,
    resolve_install,
};

#[derive(Parser, Debug)]
#[command(
    name = "saya",
    version,
    about = "Saya Client — клиент для обхода блокировок на базе Tor"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Подключить Tor и выбранный режим работы
    Connect(ConnectArgs),
    /// Показать текущее состояние без запуска Tor
    Status,
    /// Остановить зависшие процессы Tor и восстановить системный прокси
    Disconnect,
    /// Выполнить самопроверку окружения
    Doctor,
    /// Восстановить настройки системного прокси из резервной копии
    RestoreProxy,
    /// Правила раздельного туннелирования по приложениям (режим tun-split)
    Apps(AppsArgs),
    /// Показать или экспортировать конфиг Shadowsocks-входа (содержит пароль!)
    Shadowsocks(ShadowsocksArgs),
    /// Показать или экспортировать клиентский конфиг WireGuard-входа (содержит ключ!)
    Wireguard(WireguardArgs),
    /// Запросить состояние у запущенного IPC-демона sayad
    DaemonStatus,
}

#[derive(clap::Args, Debug)]
struct WireguardArgs {
    /// Записать wg-saya.conf в файл вместо вывода в консоль
    #[arg(long)]
    out: Option<std::path::PathBuf>,
}

#[derive(clap::Args, Debug)]
struct ShadowsocksArgs {
    /// Вывести JSON-профиль для Clash/sing-box вместо ss:// URI
    #[arg(long)]
    json: bool,
    /// Записать конфиг в файл вместо вывода в консоль
    #[arg(long)]
    out: Option<std::path::PathBuf>,
}

#[derive(clap::Args, Debug)]
struct AppsArgs {
    #[command(subcommand)]
    command: AppsCommand,
}

#[derive(Subcommand, Debug)]
enum AppsCommand {
    /// Показать политику и список правил
    List,
    /// Добавить или обновить правило для приложения
    Add {
        /// Полный путь к exe (или имя файла с --by-name)
        app: String,
        /// Маршрут приложения: tor или direct
        #[arg(long, value_parser = parse_action_cli, default_value = "direct")]
        via: RuleAction,
        /// Сопоставлять по имени файла (менее безопасно)
        #[arg(long)]
        by_name: bool,
    },
    /// Удалить правило по приложению
    Remove {
        /// Путь или имя, указанные при добавлении правила
        app: String,
    },
    /// Установить политику по умолчанию
    Policy {
        /// all-except-listed или only-listed
        #[arg(value_parser = parse_policy_cli)]
        policy: SplitPolicy,
    },
}

fn parse_action_cli(value: &str) -> Result<RuleAction, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "tor" => Ok(RuleAction::Tor),
        "direct" => Ok(RuleAction::Direct),
        other => Err(format!(
            "неизвестное действие «{other}» (допустимы tor, direct)"
        )),
    }
}

fn parse_policy_cli(value: &str) -> Result<SplitPolicy, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "all-except-listed" => Ok(SplitPolicy::AllExceptListed),
        "only-listed" => Ok(SplitPolicy::OnlyListed),
        other => Err(format!(
            "неизвестная политика «{other}» (допустимы all-except-listed, only-listed)"
        )),
    }
}

#[derive(clap::Args, Debug)]
struct ConnectArgs {
    /// Способ подключения Tor (по умолчанию из настроек)
    #[arg(long = "tor-mode", value_parser = parse_tor_mode_cli)]
    tor_mode: Option<TorMode>,
    /// Режим работы: proxy или tun (по умолчанию из настроек; tun требует прав администратора)
    #[arg(long = "work-mode", value_parser = parse_work_mode_cli)]
    work_mode: Option<WorkMode>,
    /// Сколько секунд ждать подключения (по умолчанию 300)
    #[arg(long, default_value_t = 300)]
    timeout: u64,
    /// Автоматически отключиться через N секунд после подключения
    #[arg(long)]
    duration: Option<u64>,
    /// Не менять системный прокси (WinINET на Windows, GSettings на Linux)
    #[arg(long = "no-system-proxy")]
    no_system_proxy: bool,
    /// Показывать технические сообщения Tor
    #[arg(long, short)]
    verbose: bool,
    /// Работать через IPC-демон sayad (для TUN/системного прокси без прав администратора у CLI)
    #[arg(long)]
    remote: bool,
}

/// Parse a CLI work mode (only implemented modes are accepted).
fn parse_work_mode_cli(value: &str) -> Result<WorkMode, String> {
    match value {
        "proxy" => Ok(WorkMode::Proxy),
        "tun" => Ok(WorkMode::Tun),
        "tun-split" => Ok(WorkMode::TunSplit),
        "shadowsocks" => Ok(WorkMode::Shadowsocks),
        "wireguard" => Ok(WorkMode::Wireguard),
        other => Err(format!(
            "неизвестный режим работы «{other}» (допустимы proxy, tun, tun-split, wireguard, shadowsocks)"
        )),
    }
}

/// Parse a CLI Tor mode (the service-only `fresh` mode is not accepted).
fn parse_tor_mode_cli(value: &str) -> Result<TorMode, String> {
    match value {
        "auto" => Ok(TorMode::Auto),
        "obfs4" => Ok(TorMode::Obfs4),
        "snowflake" => Ok(TorMode::Snowflake),
        "direct" => Ok(TorMode::Direct),
        "custom" => Ok(TorMode::Custom),
        other => Err(format!(
            "неизвестный режим «{other}» (допустимы auto, obfs4, snowflake, direct, custom)"
        )),
    }
}

fn state_ru(state: DaemonState) -> &'static str {
    match state {
        DaemonState::Preparing => "Подготовка",
        DaemonState::Connecting => "Подключение",
        DaemonState::Connected => "Подключено",
        DaemonState::Disconnecting => "Отключение",
        DaemonState::Idle => "Отключено",
        DaemonState::Error => "Ошибка",
    }
}

fn level_ru(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Error => "ошибка",
        LogLevel::Warn => "вним",
        LogLevel::Info => "инфо",
        LogLevel::Ok => "ок",
        LogLevel::Debug => "отладка",
        LogLevel::Trace => "trace",
    }
}

fn country_ru(code: &str) -> Option<&'static str> {
    country_name(code)
}

fn open_txt(open: bool) -> &'static str {
    if open {
        "открыт"
    } else {
        "закрыт"
    }
}

/// Whether a progress percentage should be printed (`0`, `100` or a ≥10 step).
fn should_emit_progress(percent: i32, last: i32) -> bool {
    percent == 0 || percent == 100 || (percent - last).abs() >= 10
}

fn format_progress_line(percent: i32, detail: &str) -> String {
    format!("  … {percent:>3}%  {detail}")
}

/// Format the exit-IP line.
fn format_ip_line(
    ip: &str,
    is_tor: Option<bool>,
    country: Option<&str>,
    country_name: Option<&str>,
    city: Option<&str>,
) -> String {
    let cc = country.unwrap_or_default().to_uppercase();
    let name = country_name
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| country_ru(&cc).map(str::to_owned))
        .unwrap_or_else(|| cc.clone());
    let city = city.unwrap_or_default();
    let tor_txt = match is_tor {
        Some(true) => "да",
        None => "нет данных",
        Some(false) => "нет",
    };
    format!("[ip] Выходной IP: {ip} | {name} {city} | Tor: {tor_txt}")
}

/// Validate `custom` mode bridges before connecting.
fn check_custom_mode(bridges: &str) -> Result<(), String> {
    match normalize_bridge_lines(bridges) {
        Ok(lines) if !lines.is_empty() => Ok(()),
        Ok(_) => Err(
            "Режим custom: в настройках нет мостов. Добавьте их через GUI или отредактируйте \
             settings.json."
                .to_owned(),
        ),
        Err(err) => Err(format!("Ошибка в списке мостов: {err}")),
    }
}

fn effective_timeout(timeout: u64) -> u64 {
    timeout.max(30)
}

// ------------------------------------------------------------------- connect

struct ConnectCtx {
    connected_once: bool,
    connected_at: Instant,
    disconnect_sent: bool,
    exit_code: i32,
    last_pct: i32,
    verbose: bool,
}

#[derive(PartialEq, Eq)]
enum Action {
    Continue,
    Break,
}

fn handle_event(event: &DaemonEvent, ctx: &mut ConnectCtx, daemon: &DaemonClient) -> Action {
    match event {
        DaemonEvent::Log { level, text, .. } => {
            if *level == LogLevel::Debug && !ctx.verbose {
                return Action::Continue;
            }
            println!("[{}] {text}", level_ru(*level));
        }
        DaemonEvent::Progress { percent, detail } => {
            let pct = i32::from(*percent);
            if should_emit_progress(pct, ctx.last_pct) {
                ctx.last_pct = pct;
                println!("{}", format_progress_line(pct, detail));
            }
        }
        DaemonEvent::ExitIp {
            ip,
            is_tor,
            country,
            country_name,
            city,
            error,
            ..
        } => match ip {
            Some(ip) => println!(
                "{}",
                format_ip_line(
                    ip,
                    *is_tor,
                    country.as_deref(),
                    country_name.as_deref(),
                    city.as_deref()
                )
            ),
            None => println!(
                "[вним] Не удалось проверить IP: {}",
                error.clone().unwrap_or_default()
            ),
        },
        DaemonEvent::StateChanged {
            state,
            message,
            hints,
        } => {
            let text = if message.is_empty() {
                state.as_str()
            } else {
                message.as_str()
            };
            println!("[{}] {text}", state_ru(*state));
            match state {
                DaemonState::Connected => {
                    ctx.connected_once = true;
                    ctx.connected_at = Instant::now();
                    if let Some(ports) = daemon.ports() {
                        println!(
                            "  SOCKS5: 127.0.0.1:{}   HTTP: 127.0.0.1:{}",
                            ports.socks, ports.http
                        );
                    }
                    if daemon.settings().work_mode.requires_tun() {
                        println!(
                            "[инфо] TUN-туннель активен: маршруты и DNS применяются, IPv6 \
                             блокируется; прогресс и логи — в TUI (`saya-tui`)."
                        );
                    }
                }
                DaemonState::Error => {
                    for hint in hints {
                        println!("  - {hint}");
                    }
                    ctx.exit_code = 1;
                    daemon.shutdown(Duration::from_secs(8));
                    return Action::Break;
                }
                DaemonState::Idle => {
                    if ctx.disconnect_sent || ctx.connected_once {
                        if ctx.connected_once {
                            ctx.exit_code = 0;
                        }
                        return Action::Break;
                    }
                    // Unexpected idle before connecting is an error.
                    ctx.exit_code = 1;
                    return Action::Break;
                }
                _ => {}
            }
        }
        _ => {}
    }
    Action::Continue
}

fn run_connect(paths: &AppPaths, mut settings: Settings, args: &ConnectArgs) -> i32 {
    if let Some(mode) = args.tor_mode {
        settings.tor_mode = mode;
        settings.sanitize();
    }
    if let Some(work_mode) = args.work_mode {
        settings.work_mode = work_mode;
        settings.sanitize();
    }
    // Remote mode talks to an already running sayad (which owns the lock);
    // local mode takes the single-instance lock itself.
    let _instance = if args.remote {
        None
    } else {
        match saya_platform::SingleInstanceGuard::acquire() {
            Ok(guard) => Some(guard),
            Err(err) => {
                println!("[ошибка] {err}");
                return 1;
            }
        }
    };
    let mode = settings.tor_mode;
    if mode == TorMode::Custom {
        if let Err(message) = check_custom_mode(&settings.custom_bridges) {
            println!("{message}");
            return 2;
        }
    }

    if is_supported()
        && has_backup(&paths.proxy_backup_file())
        && restore_stale_proxy(&paths.proxy_backup_file())
    {
        println!("[инфо] Восстановлены настройки системного прокси после прошлого запуска.");
    }

    // The daemon owns the system proxy (only in `proxy` mode) and the TUN
    // guard; `--no-system-proxy` disables the system proxy part for this run.
    let use_system_proxy = settings.system_proxy && is_supported() && !args.no_system_proxy;
    settings.system_proxy = use_system_proxy;
    let daemon = if args.remote {
        let client = match DaemonClient::remote() {
            Ok(client) => client,
            Err(err) => {
                println!("[ошибка] {err}");
                return 1;
            }
        };
        let mut remote_settings = client.settings();
        if let Some(tor_mode) = args.tor_mode {
            remote_settings.tor_mode = tor_mode;
        }
        if let Some(work_mode) = args.work_mode {
            remote_settings.work_mode = work_mode;
        }
        remote_settings.system_proxy = use_system_proxy;
        remote_settings.sanitize();
        if let Err(err) = client.update_settings(remote_settings) {
            println!("[ошибка] Не удалось применить настройки на sayad: {err}");
            return 1;
        }
        client
    } else {
        // CLI scripts keep the reference behaviour: no automatic Tor reconnect.
        DaemonClient::local(paths.clone(), settings.clone(), false)
    };
    let rx = daemon.subscribe();
    let connect_mode = if args.remote {
        daemon.settings().tor_mode
    } else {
        mode
    };

    let interrupted = Arc::new(AtomicBool::new(false));
    {
        let flag = Arc::clone(&interrupted);
        let _ = ctrlc::set_handler(move || flag.store(true, Ordering::SeqCst));
    }

    println!(
        "{APP_NAME} {APP_VERSION}: подключаюсь (режим Tor {}, работа {}{})…",
        connect_mode.as_str(),
        daemon.settings().work_mode.as_str(),
        if args.remote {
            ", через sayad"
        } else {
            ""
        }
    );

    let mut ctx = ConnectCtx {
        connected_once: false,
        connected_at: Instant::now(),
        disconnect_sent: false,
        exit_code: 1,
        last_pct: -100,
        verbose: args.verbose,
    };

    let start = Instant::now();
    let timeout = effective_timeout(args.timeout);
    daemon.connect(Some(connect_mode));

    let mut interrupted_flag = false;
    loop {
        if interrupted.load(Ordering::SeqCst) {
            interrupted_flag = true;
            break;
        }
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(event) => {
                if handle_event(&event, &mut ctx, &daemon) == Action::Break {
                    break;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        if ctx.connected_once && !ctx.disconnect_sent {
            if let Some(duration) = args.duration {
                if Instant::now().duration_since(ctx.connected_at) >= Duration::from_secs(duration)
                {
                    ctx.disconnect_sent = true;
                    println!("Отключение…");
                    daemon.disconnect();
                }
            }
        }
        if !ctx.connected_once
            && !ctx.disconnect_sent
            && Instant::now().duration_since(start) > Duration::from_secs(timeout)
        {
            println!("[ошибка] Превышено время ожидания подключения.");
            ctx.disconnect_sent = true;
            daemon.disconnect();
        }
    }

    if interrupted_flag {
        println!();
        println!("Остановка по Ctrl+C…");
        ctx.disconnect_sent = true;
        daemon.disconnect();
        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(300)) {
                Ok(event) => {
                    if handle_event(&event, &mut ctx, &daemon) == Action::Break {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    }

    daemon.shutdown(Duration::from_secs(8));
    if let Ok(current) = Settings::load(&paths.settings_file()) {
        let _ = current.save(&paths.settings_file());
    }

    if interrupted_flag && ctx.connected_once {
        ctx.exit_code = 0;
    }
    ctx.exit_code
}

// -------------------------------------------------------------------- status

struct StatusInfo {
    home: String,
    work_mode: String,
    tor_mode: String,
    upstream: String,
    system_proxy_setting: bool,
    tor_pid: Option<u32>,
    tor_alive: bool,
    socks_port: u16,
    http_port: u16,
    control_port: u16,
    socks_open: bool,
    http_open: bool,
    control_open: bool,
    fresh_age_secs: Option<f64>,
    proxy_backup: bool,
    tun_backup: bool,
    proxy_current: Option<bool>,
    proxy_supported: bool,
}

fn format_status_report(info: &StatusInfo) -> String {
    let mut out = String::new();
    out.push_str(&format!("{APP_NAME} {APP_VERSION} — состояние\n"));
    out.push_str(&format!("Каталог данных: {}\n", info.home));
    out.push_str(&format!("Режим работы: {}\n", info.work_mode));
    out.push_str(&format!("Способ подключения Tor: {}\n", info.tor_mode));
    out.push_str(&format!(
        "Вышестоящий прокси: {}\n",
        if info.upstream.is_empty() {
            "не задан"
        } else {
            &info.upstream
        }
    ));
    out.push_str(&format!(
        "Системный прокси (настройка): {}\n",
        if info.system_proxy_setting {
            "включён"
        } else {
            "выключен"
        }
    ));
    match (info.tor_pid, info.tor_alive) {
        (Some(pid), true) => out.push_str(&format!("Tor: запущен (PID {pid})\n")),
        (Some(pid), false) => {
            out.push_str(&format!("Tor: не запущен (осталась запись PID {pid})\n"))
        }
        (None, _) => out.push_str("Tor: не запущен\n"),
    }
    out.push_str(&format!(
        "  SOCKS5 127.0.0.1:{}: {}\n",
        info.socks_port,
        open_txt(info.socks_open)
    ));
    out.push_str(&format!(
        "  HTTP 127.0.0.1:{}: {}\n",
        info.http_port,
        open_txt(info.http_open)
    ));
    out.push_str(&format!(
        "  ControlPort 127.0.0.1:{}: {}\n",
        info.control_port,
        open_txt(info.control_open)
    ));
    match info.fresh_age_secs {
        Some(age) => out.push_str(&format!(
            "Свежие мосты: кэш возрастом {} мин\n",
            (age / 60.0) as u64
        )),
        None => out.push_str("Свежие мосты: кэша нет\n"),
    }
    out.push_str(&format!(
        "Резервная копия системного прокси: {}\n",
        if info.proxy_backup {
            "есть"
        } else {
            "нет"
        }
    ));
    out.push_str(&format!(
        "Резервная копия маршрутов/DNS TUN: {}\n",
        if info.tun_backup {
            "есть"
        } else {
            "нет"
        }
    ));
    let proxy_now = if !info.proxy_supported {
        "недоступно"
    } else {
        match info.proxy_current {
            Some(true) => "включён",
            Some(false) => "выключен",
            None => "неизвестно",
        }
    };
    out.push_str(&format!("Системный прокси сейчас: {proxy_now}\n"));
    out
}

fn load_tun_backup_state(paths: &AppPaths) -> bool {
    tun_backup_present(&paths.tun_backup_file())
}

fn run_status(paths: &AppPaths) -> i32 {
    let settings = Settings::load(&paths.settings_file()).unwrap_or_default();
    let pid_info = load_tor_pid(paths);
    let tor_pid = pid_info.as_ref().map(|info| info.pid);
    let tor_alive = tor_pid.map(process_alive).unwrap_or(false);
    let backup = paths.proxy_backup_file();
    let proxy_supported = is_supported();
    let proxy_backup = has_backup(&backup);
    let proxy_current = if proxy_supported {
        get_current().ok().map(|current| current.enabled)
    } else {
        None
    };
    let info = StatusInfo {
        home: paths.root().display().to_string(),
        work_mode: settings.work_mode.as_str().to_owned(),
        tor_mode: settings.tor_mode.as_str().to_owned(),
        upstream: settings.upstream_proxy.clone(),
        system_proxy_setting: settings.system_proxy,
        tor_pid,
        tor_alive,
        socks_port: settings.socks_port,
        http_port: settings.http_port,
        control_port: settings.control_port,
        socks_open: local_port_is_open(settings.socks_port, Duration::from_millis(200)),
        http_open: local_port_is_open(settings.http_port, Duration::from_millis(200)),
        control_open: local_port_is_open(settings.control_port, Duration::from_millis(200)),
        fresh_age_secs: fresh_bridges_age(paths),
        proxy_backup,
        tun_backup: load_tun_backup_state(paths),
        proxy_current,
        proxy_supported,
    };
    print!("{}", format_status_report(&info));
    0
}

// ------------------------------------------------------------------ doctor

struct DoctorRow {
    name: String,
    ok: bool,
    note: String,
}

fn format_doctor(home: &str, rows: &[DoctorRow]) -> String {
    let mut out = String::new();
    out.push_str(&format!("{APP_NAME} {APP_VERSION} — самопроверка\n"));
    out.push_str(&format!("Каталог данных: {home}\n"));
    out.push('\n');
    for row in rows {
        let mark = if row.ok { "OK " } else { "FAIL" };
        out.push_str(&format!("[{mark}] {}: {}\n", row.name, row.note));
    }
    out.push('\n');
    let all_ok = rows.iter().all(|row| row.ok);
    out.push_str("Итог: ");
    out.push_str(if all_ok {
        "всё готово к работе.\n"
    } else {
        "есть проблемы, см. выше.\n"
    });
    out
}

fn run_doctor(paths: &AppPaths) -> i32 {
    let settings = Settings::load(&paths.settings_file()).unwrap_or_default();
    let mut rows: Vec<DoctorRow> = Vec::new();

    let test_file = paths.state_dir().join(".write-test");
    let write_result = std::fs::create_dir_all(paths.state_dir())
        .and_then(|_| std::fs::write(&test_file, b"ok"))
        .and_then(|_| std::fs::remove_file(&test_file));
    match write_result {
        Ok(()) => rows.push(DoctorRow {
            name: "Каталог данных доступен для записи".into(),
            ok: true,
            note: paths.root().display().to_string(),
        }),
        Err(err) => rows.push(DoctorRow {
            name: "Каталог данных доступен для записи".into(),
            ok: false,
            note: err.to_string(),
        }),
    }

    match allocate_ports(TorPorts::new(
        settings.socks_port,
        settings.http_port,
        settings.control_port,
    )) {
        Ok(ports) => {
            let distinct = {
                let mut values = ports.as_array().to_vec();
                values.sort_unstable();
                values.dedup();
                values.len() == 3
            };
            rows.push(DoctorRow {
                name: "Свободные локальные порты".into(),
                ok: distinct,
                note: format!("{}/{}/{}", ports.socks, ports.http, ports.control),
            });
        }
        Err(err) => rows.push(DoctorRow {
            name: "Свободные локальные порты".into(),
            ok: false,
            note: err.to_string(),
        }),
    }

    let backup = paths.proxy_backup_file();
    let proxy_row = if is_supported() && has_backup(&backup) {
        restore_system_proxy(&backup);
        (
            true,
            "восстановлены настройки после прошлого запуска".to_owned(),
        )
    } else if is_supported() {
        match get_current() {
            Ok(current) => (
                true,
                format!(
                    "прокси сейчас {}",
                    if current.enabled {
                        "включён"
                    } else {
                        "выключен"
                    }
                ),
            ),
            Err(err) => (false, err.to_string()),
        }
    } else if cfg!(target_os = "linux") {
        (
            true,
            "gsettings недоступен (нужен GNOME и схема org.gnome.system.proxy)".to_owned(),
        )
    } else {
        (true, "системный прокси недоступен на этой ОС".to_owned())
    };
    let proxy_name = if cfg!(windows) {
        "Системный прокси Windows"
    } else if cfg!(target_os = "linux") {
        "Системный прокси (GSettings)"
    } else {
        "Системный прокси"
    };
    rows.push(DoctorRow {
        name: proxy_name.into(),
        ok: proxy_row.0,
        note: proxy_row.1,
    });

    let tun_backup = paths.tun_backup_file();
    let tun_note = if saya_platform::load_backup(&tun_backup).is_some() {
        let _ =
            saya_platform::recover_stale_tunnel(&saya_platform::CommandRouteBackend, &tun_backup);
        "восстановлены маршруты/DNS TUN после прошлого запуска".to_owned()
    } else if cfg!(windows) {
        match saya_platform::locate_wintun_runtime(Some(&paths.bin_dir())) {
            Some(dll) => format!("wintun.dll найден: {}", dll.display()),
            None => {
                "wintun.dll не найден (нужен для режима tun; scripts/fetch-wintun.ps1)".to_owned()
            }
        }
    } else if cfg!(target_os = "linux") {
        if std::path::Path::new(saya_platform::linux::LINUX_TUN_DEVICE).exists() {
            "устройство /dev/net/tun доступно (для tun/tun-split нужны root или CAP_NET_ADMIN)"
                .to_owned()
        } else {
            "устройство /dev/net/tun не найдено (загрузите модуль tun)".to_owned()
        }
    } else {
        "TUN недоступен на этой ОС".to_owned()
    };
    let tun_name = if cfg!(windows) {
        "TUN (Wintun)"
    } else if cfg!(target_os = "linux") {
        "TUN (/dev/net/tun)"
    } else {
        "TUN"
    };
    rows.push(DoctorRow {
        name: tun_name.into(),
        ok: true,
        note: tun_note,
    });

    match resolve_install(paths, &settings.tor_dir) {
        Some(install) => rows.push(DoctorRow {
            name: "Tor Expert Bundle".into(),
            ok: true,
            note: format!("{}: {}", install.version, install.root.display()),
        }),
        None => rows.push(DoctorRow {
            name: "Tor Expert Bundle".into(),
            ok: true,
            note: "не установлен — будет скачан при первом подключении (~24 МБ)".into(),
        }),
    }

    let home = paths.root().display().to_string();
    print!("{}", format_doctor(&home, &rows));
    if rows.iter().all(|row| row.ok) {
        0
    } else {
        1
    }
}

// -------------------------------------------------------- other subcommands

fn run_disconnect(paths: &AppPaths) -> i32 {
    let stopped = cleanup_stale_processes(paths, None, None, None, None, None);
    if stopped.is_empty() {
        println!("Зависшие процессы Tor не найдены.");
    } else {
        println!("Остановлены зависшие процессы Tor ({} шт.).", stopped.len());
    }
    let backup = paths.proxy_backup_file();
    if is_supported() && has_backup(&backup) && restore_stale_proxy(&backup) {
        println!("Настройки системного прокси восстановлены.");
    }
    let tun_backup = paths.tun_backup_file();
    if tun_backup_present(&tun_backup) {
        let _ =
            saya_platform::recover_stale_tunnel(&saya_platform::CommandRouteBackend, &tun_backup);
        println!("Маршруты и DNS TUN восстановлены.");
    }
    0
}

fn tun_backup_present(path: &std::path::Path) -> bool {
    saya_platform::load_backup(path).is_some()
}

fn run_restore_proxy(paths: &AppPaths) -> i32 {
    if !is_supported() {
        if cfg!(target_os = "linux") {
            println!(
                "Системный прокси GNOME (GSettings) недоступен: не найден gsettings или схема \
                 org.gnome.system.proxy."
            );
        } else {
            println!("Системный прокси недоступен на этой ОС.");
        }
        return 0;
    }
    if restore_system_proxy(&paths.proxy_backup_file()) {
        println!("Настройки системного прокси восстановлены.");
    } else {
        println!("Резервная копия настроек прокси не найдена — восстанавливать нечего.");
    }
    0
}

// ------------------------------------------------------------ apps / split

fn normalize_app_key(app: &str) -> String {
    app.trim().replace('/', "\\").to_ascii_lowercase()
}

/// Add or replace a rule for `app`; returns `true` when an existing rule with
/// the same application and match kind was replaced.
fn apps_add_rule(
    settings: &mut Settings,
    app: &str,
    action: RuleAction,
    match_by: MatchKind,
) -> Result<bool, String> {
    let app = app.trim();
    if app.is_empty() {
        return Err("путь или имя приложения не может быть пустым".into());
    }
    if match_by == MatchKind::Name && app.contains(['/', '\\']) {
        return Err(
            "правило по имени файла не должно содержать путь; укажите только имя (например, app.exe)"
                .into(),
        );
    }
    let key = normalize_app_key(app);
    let before = settings.split_tunneling.rules.len();
    settings
        .split_tunneling
        .rules
        .retain(|rule| !(rule.match_by == match_by && normalize_app_key(&rule.app) == key));
    let replaced = settings.split_tunneling.rules.len() < before;
    settings.split_tunneling.rules.push(AppRule {
        app: app.to_owned(),
        action,
        match_by,
    });
    Ok(replaced)
}

/// Remove all rules whose application matches `app` (case-insensitive).
fn apps_remove_rule(settings: &mut Settings, app: &str) -> usize {
    let key = normalize_app_key(app);
    if key.is_empty() {
        return 0;
    }
    let before = settings.split_tunneling.rules.len();
    settings
        .split_tunneling
        .rules
        .retain(|rule| normalize_app_key(&rule.app) != key);
    before - settings.split_tunneling.rules.len()
}

fn format_apps(settings: &Settings) -> String {
    let split = &settings.split_tunneling;
    let mut out = String::new();
    let policy_desc = match split.policy {
        SplitPolicy::AllExceptListed => {
            "весь трафик через Tor, кроме перечисленных приложений (Direct)"
        }
        SplitPolicy::OnlyListed => {
            "только перечисленные приложения через Tor, остальные — напрямую (Direct)"
        }
    };
    out.push_str(&format!(
        "Политика: {} — {}\n",
        split.policy.as_str(),
        policy_desc
    ));
    out.push_str(&format!("Правила ({}):\n", split.rules.len()));
    if split.rules.is_empty() {
        out.push_str("  (нет правил)\n");
    }
    for (index, rule) in split.rules.iter().enumerate() {
        let match_label = match rule.match_by {
            MatchKind::Path => "путь",
            MatchKind::Name => "имя файла",
        };
        out.push_str(&format!(
            "  {}. [{}] {} ({match_label})\n",
            index + 1,
            rule.action.as_str(),
            rule.app
        ));
    }
    if split
        .rules
        .iter()
        .any(|rule| rule.action == RuleAction::Direct)
    {
        out.push_str(
            "\nВнимание: приложения с действием direct выходят в интернет напрямую, без Tor \
             (трафик и DNS видны провайдеру и сайту).\n",
        );
    }
    if split
        .rules
        .iter()
        .any(|rule| rule.match_by == MatchKind::Name)
    {
        out.push_str(
            "\nВнимание: правила по имени файла менее безопасны — одноимённая программа из другого \
             каталога тоже попадёт под правило. Указывайте полный путь к exe.\n",
        );
    }
    out
}

fn format_apps_mode_note(settings: &Settings) -> Option<String> {
    (settings.work_mode != WorkMode::TunSplit).then(|| {
        format!(
            "Примечание: правила применяются в режиме работы tun-split (сейчас: {}).",
            settings.work_mode.as_str()
        )
    })
}

fn run_apps(paths: &AppPaths, args: AppsArgs) -> i32 {
    let mut settings = Settings::load(&paths.settings_file()).unwrap_or_default();
    match args.command {
        AppsCommand::List => {
            print!("{}", format_apps(&settings));
            if let Some(note) = format_apps_mode_note(&settings) {
                println!("\n{note}");
            }
            0
        }
        AppsCommand::Add { app, via, by_name } => {
            let match_by = if by_name {
                MatchKind::Name
            } else {
                MatchKind::Path
            };
            match apps_add_rule(&mut settings, &app, via, match_by) {
                Ok(replaced) => {
                    settings.sanitize();
                    if let Err(err) = settings.save(&paths.settings_file()) {
                        println!("[ошибка] Не удалось сохранить настройки: {err}");
                        return 1;
                    }
                    println!(
                        "[ок] Правило {}: {} → {} ({})",
                        if replaced {
                            "обновлено"
                        } else {
                            "добавлено"
                        },
                        app.trim(),
                        via.as_str(),
                        if by_name {
                            "имя файла"
                        } else {
                            "путь"
                        }
                    );
                    if by_name {
                        println!(
                            "[вним] Сопоставление по имени файла менее безопасно: одноимённая \
                             программа из другого каталога тоже попадёт под правило."
                        );
                    }
                    if via == RuleAction::Direct {
                        println!("[вним] Приложение будет выходить в интернет напрямую, без Tor.");
                    }
                    if let Some(note) = format_apps_mode_note(&settings) {
                        println!("{note}");
                    }
                    0
                }
                Err(message) => {
                    println!("[ошибка] {message}");
                    2
                }
            }
        }
        AppsCommand::Remove { app } => {
            let removed = apps_remove_rule(&mut settings, &app);
            if removed == 0 {
                println!("Правило не найдено: {}", app.trim());
                return 1;
            }
            if let Err(err) = settings.save(&paths.settings_file()) {
                println!("[ошибка] Не удалось сохранить настройки: {err}");
                return 1;
            }
            println!("[ок] Удалено правил: {removed}.");
            0
        }
        AppsCommand::Policy { policy } => {
            settings.split_tunneling.policy = policy;
            if let Err(err) = settings.save(&paths.settings_file()) {
                println!("[ошибка] Не удалось сохранить настройки: {err}");
                return 1;
            }
            println!("[ок] Политика: {}", policy.as_str());
            if let Some(note) = format_apps_mode_note(&settings) {
                println!("{note}");
            }
            0
        }
    }
}

fn run_shadowsocks(paths: &AppPaths, args: ShadowsocksArgs) -> i32 {
    let settings = Settings::load(&paths.settings_file()).unwrap_or_default();
    let listen: std::net::SocketAddr = match settings.inbound.shadowsocks.listen.parse() {
        Ok(addr) => addr,
        Err(_) => {
            println!(
                "[ошибка] Некорректный inbound.shadowsocks.listen: {}",
                settings.inbound.shadowsocks.listen
            );
            return 1;
        }
    };
    let secrets = match load_or_create_secrets(&paths.inbounds_file()) {
        Ok(secrets) => secrets,
        Err(err) => {
            println!("[ошибка] Не удалось получить секреты inbound: {err}");
            return 1;
        }
    };
    let method = settings.inbound.shadowsocks.method;
    let text = if args.json {
        shadowsocks_profile_json(listen, method, &secrets.shadowsocks_password)
    } else {
        shadowsocks_uri(listen, method, &secrets.shadowsocks_password)
    };
    if let Some(out) = args.out {
        if let Err(err) = std::fs::write(&out, format!("{text}\n")) {
            println!("[ошибка] Не удалось записать {}: {err}", out.display());
            return 1;
        }
        println!("[ок] Конфиг Shadowsocks записан: {}", out.display());
    } else {
        println!("{text}");
    }
    println!("[вним] Конфиг содержит пароль Shadowsocks — не публикуйте его и не пишите в логи.");
    println!(
        "[инфо] Включите режим: saya connect --work-mode shadowsocks (UDP-ассоциация не поддерживается)."
    );
    0
}

fn run_wireguard(paths: &AppPaths, args: WireguardArgs) -> i32 {
    let settings = Settings::load(&paths.settings_file()).unwrap_or_default();
    let listen: std::net::SocketAddr = match settings.inbound.wireguard.listen.parse() {
        Ok(addr) => addr,
        Err(_) => {
            println!(
                "[ошибка] Некорректный inbound.wireguard.listen: {}",
                settings.inbound.wireguard.listen
            );
            return 1;
        }
    };
    let secrets = match load_or_create_secrets(&paths.inbounds_file()) {
        Ok(secrets) => secrets,
        Err(err) => {
            println!("[ошибка] Не удалось получить секреты inbound: {err}");
            return 1;
        }
    };
    let text = wireguard_client_config(
        listen,
        settings.inbound.wireguard.mtu,
        &secrets.wireguard_client_private_key,
        &secrets.wireguard_public_key,
        Some(&secrets.wireguard_preshared_key),
    );
    if let Some(out) = args.out {
        if let Err(err) = std::fs::write(&out, &text) {
            println!("[ошибка] Не удалось записать {}: {err}", out.display());
            return 1;
        }
        println!("[ок] Конфиг WireGuard записан: {}", out.display());
    } else {
        print!("{text}");
    }
    println!(
        "[вним] Конфиг содержит приватный ключ клиента WireGuard — не публикуйте его и не пишите в логи."
    );
    println!("[инфо] Включите режим: saya connect --work-mode wireguard (через Tor работают TCP и DNS, UDP кроме DNS отбрасывается).");
    0
}

fn run_daemon_status() -> i32 {
    match DaemonClient::remote() {
        Ok(client) => {
            let settings = client.settings();
            println!(
                "sayad: состояние {}, режим работы {}, Tor {}, системный прокси: {}",
                client.state().as_str(),
                settings.work_mode.as_str(),
                settings.tor_mode.as_str(),
                if settings.system_proxy {
                    "включён в настройках"
                } else {
                    "выключен"
                }
            );
            if let Some(ports) = client.ports() {
                println!(
                    "  SOCKS5 127.0.0.1:{}   HTTP 127.0.0.1:{}   Control 127.0.0.1:{}",
                    ports.socks, ports.http, ports.control
                );
            }
            0
        }
        Err(err) => {
            println!("[ошибка] {err}");
            1
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let paths = AppPaths::from_env();
    let code = match cli.command {
        Commands::Connect(args) => {
            let settings = Settings::load(&paths.settings_file()).unwrap_or_default();
            run_connect(&paths, settings, &args)
        }
        Commands::Status => run_status(&paths),
        Commands::Disconnect => run_disconnect(&paths),
        Commands::Doctor => run_doctor(&paths),
        Commands::RestoreProxy => run_restore_proxy(&paths),
        Commands::Apps(args) => run_apps(&paths, args),
        Commands::Shadowsocks(args) => run_shadowsocks(&paths, args),
        Commands::Wireguard(args) => run_wireguard(&paths, args),
        Commands::DaemonStatus => run_daemon_status(),
    };
    ExitCode::from(code as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_connect_defaults() {
        let cli = Cli::try_parse_from(["saya", "connect"]).unwrap();
        match cli.command {
            Commands::Connect(args) => {
                assert!(args.tor_mode.is_none());
                assert_eq!(args.timeout, 300);
                assert!(args.duration.is_none());
                assert!(!args.no_system_proxy);
                assert!(!args.verbose);
            }
            _ => panic!("expected connect"),
        }
    }

    #[test]
    fn parses_connect_flags_and_mode() {
        let cli = Cli::try_parse_from([
            "saya",
            "connect",
            "--tor-mode",
            "obfs4",
            "--timeout",
            "45",
            "--duration",
            "10",
            "--no-system-proxy",
            "-v",
        ])
        .unwrap();
        match cli.command {
            Commands::Connect(args) => {
                assert_eq!(args.tor_mode, Some(TorMode::Obfs4));
                assert_eq!(args.timeout, 45);
                assert_eq!(args.duration, Some(10));
                assert!(args.no_system_proxy);
                assert!(args.verbose);
            }
            _ => panic!("expected connect"),
        }
    }

    #[test]
    fn rejects_unknown_and_service_modes() {
        assert!(Cli::try_parse_from(["saya", "connect", "--tor-mode", "nope"]).is_err());
        // `fresh` is an internal mode and must not be selectable.
        assert!(Cli::try_parse_from(["saya", "connect", "--tor-mode", "fresh"]).is_err());
    }

    #[test]
    fn parses_simple_subcommands() {
        assert!(matches!(
            Cli::try_parse_from(["saya", "status"]).unwrap().command,
            Commands::Status
        ));
        assert!(matches!(
            Cli::try_parse_from(["saya", "disconnect"]).unwrap().command,
            Commands::Disconnect
        ));
        assert!(matches!(
            Cli::try_parse_from(["saya", "doctor"]).unwrap().command,
            Commands::Doctor
        ));
        assert!(matches!(
            Cli::try_parse_from(["saya", "restore-proxy"])
                .unwrap()
                .command,
            Commands::RestoreProxy
        ));
    }

    #[test]
    fn mode_parser_accepts_supported_values() {
        assert_eq!(parse_tor_mode_cli("auto").unwrap(), TorMode::Auto);
        assert_eq!(parse_tor_mode_cli("custom").unwrap(), TorMode::Custom);
        assert!(parse_tor_mode_cli("fresh").is_err());
        assert!(parse_tor_mode_cli("").is_err());
    }

    #[test]
    fn work_mode_parser_accepts_proxy_and_tun() {
        assert_eq!(parse_work_mode_cli("proxy").unwrap(), WorkMode::Proxy);
        assert_eq!(parse_work_mode_cli("tun").unwrap(), WorkMode::Tun);
        assert_eq!(
            parse_work_mode_cli("tun-split").unwrap(),
            WorkMode::TunSplit
        );
        assert_eq!(
            parse_work_mode_cli("shadowsocks").unwrap(),
            WorkMode::Shadowsocks
        );
        assert_eq!(
            parse_work_mode_cli("wireguard").unwrap(),
            WorkMode::Wireguard
        );
        let cli = Cli::try_parse_from(["saya", "connect", "--work-mode", "tun"]).unwrap();
        match cli.command {
            Commands::Connect(args) => assert_eq!(args.work_mode, Some(WorkMode::Tun)),
            _ => panic!("expected connect"),
        }
    }

    #[test]
    fn russian_state_and_level_mappings() {
        assert_eq!(state_ru(DaemonState::Preparing), "Подготовка");
        assert_eq!(state_ru(DaemonState::Connected), "Подключено");
        assert_eq!(state_ru(DaemonState::Error), "Ошибка");
        assert_eq!(level_ru(LogLevel::Info), "инфо");
        assert_eq!(level_ru(LogLevel::Ok), "ок");
        assert_eq!(level_ru(LogLevel::Warn), "вним");
        assert_eq!(level_ru(LogLevel::Error), "ошибка");
        assert_eq!(level_ru(LogLevel::Debug), "отладка");
    }

    #[test]
    fn ip_line_formats_country_and_tor_state() {
        assert_eq!(
            format_ip_line(
                "1.2.3.4",
                Some(true),
                Some("DE"),
                Some("Германия"),
                Some("Berlin")
            ),
            "[ip] Выходной IP: 1.2.3.4 | Германия Berlin | Tor: да"
        );
        // Falls back to the built-in Russian country table.
        assert_eq!(
            format_ip_line("1.2.3.4", Some(false), Some("nl"), None, None),
            "[ip] Выходной IP: 1.2.3.4 | Нидерланды  | Tor: нет"
        );
        // Unknown code falls back to the code itself; unknown Tor state.
        assert_eq!(
            format_ip_line("1.2.3.4", None, Some("ZZ"), None, None),
            "[ip] Выходной IP: 1.2.3.4 | ZZ  | Tor: нет данных"
        );
    }

    #[test]
    fn progress_emission_threshold() {
        assert!(should_emit_progress(0, -100));
        assert!(should_emit_progress(100, 90));
        assert!(should_emit_progress(20, 5));
        assert!(!should_emit_progress(12, 5));
        assert!(!should_emit_progress(11, 5));
        assert_eq!(
            format_progress_line(5, "Запуск Tor"),
            "  …   5%  Запуск Tor"
        );
        assert_eq!(format_progress_line(100, "Готово"), "  … 100%  Готово");
    }

    #[test]
    fn custom_mode_validation_messages() {
        assert!(check_custom_mode("obfs4 1.2.3.4:443 FP cert=abc iat-mode=0").is_ok());
        assert!(check_custom_mode("   ").unwrap_err().contains("нет мостов"));
        assert!(check_custom_mode("bogus-type 1.2.3.4:443")
            .unwrap_err()
            .contains("Ошибка в списке мостов"));
    }

    #[test]
    fn effective_timeout_is_at_least_30() {
        assert_eq!(effective_timeout(0), 30);
        assert_eq!(effective_timeout(5), 30);
        assert_eq!(effective_timeout(300), 300);
    }

    #[test]
    fn status_report_lists_expected_fields() {
        let info = StatusInfo {
            home: r"C:\Saya".into(),
            work_mode: "proxy".into(),
            tor_mode: "auto".into(),
            upstream: String::new(),
            system_proxy_setting: true,
            tor_pid: Some(4242),
            tor_alive: true,
            socks_port: 9150,
            http_port: 9080,
            control_port: 9151,
            socks_open: true,
            http_open: false,
            control_open: false,
            fresh_age_secs: Some(120.0),
            proxy_backup: true,
            tun_backup: false,
            proxy_current: Some(true),
            proxy_supported: true,
        };
        let report = format_status_report(&info);
        assert!(report.contains("Каталог данных: C:\\Saya"));
        assert!(report.contains("Режим работы: proxy"));
        assert!(report.contains("Способ подключения Tor: auto"));
        assert!(report.contains("Вышестоящий прокси: не задан"));
        assert!(report.contains("Tor: запущен (PID 4242)"));
        assert!(report.contains("SOCKS5 127.0.0.1:9150: открыт"));
        assert!(report.contains("HTTP 127.0.0.1:9080: закрыт"));
        assert!(report.contains("Свежие мосты: кэш возрастом 2 мин"));
        assert!(report.contains("Системный прокси сейчас: включён"));
    }

    #[test]
    fn status_report_handles_missing_values() {
        let info = StatusInfo {
            home: "/home/saya".into(),
            work_mode: "tun".into(),
            tor_mode: "direct".into(),
            upstream: "socks5://127.0.0.1:7890".into(),
            system_proxy_setting: false,
            tor_pid: None,
            tor_alive: false,
            socks_port: 9150,
            http_port: 9080,
            control_port: 9151,
            socks_open: false,
            http_open: false,
            control_open: false,
            fresh_age_secs: None,
            proxy_backup: false,
            tun_backup: true,
            proxy_current: None,
            proxy_supported: false,
        };
        let report = format_status_report(&info);
        assert!(report.contains("Вышестоящий прокси: socks5://127.0.0.1:7890"));
        assert!(report.contains("Tor: не запущен\n"));
        assert!(report.contains("Свежие мосты: кэша нет"));
        assert!(report.contains("Системный прокси сейчас: недоступно"));
    }

    #[test]
    fn doctor_report_format_matches_reference() {
        let rows = vec![
            DoctorRow {
                name: "Каталог данных доступен для записи".into(),
                ok: true,
                note: r"C:\Saya".into(),
            },
            DoctorRow {
                name: "Tor Expert Bundle".into(),
                ok: false,
                note: "нет".into(),
            },
        ];
        let text = format_doctor(r"C:\Saya", &rows);
        let expected = format!(
            "{APP_NAME} {APP_VERSION} — самопроверка\n\
             Каталог данных: C:\\Saya\n\n\
             [OK ] Каталог данных доступен для записи: C:\\Saya\n\
             [FAIL] Tor Expert Bundle: нет\n\n\
             Итог: есть проблемы, см. выше.\n"
        );
        assert_eq!(text, expected);

        let ok_rows = vec![DoctorRow {
            name: "Тест".into(),
            ok: true,
            note: "ок".into(),
        }];
        assert!(format_doctor("/home", &ok_rows).ends_with("Итог: всё готово к работе.\n"));
    }

    #[test]
    fn apps_parsers_accept_documented_values() {
        assert_eq!(parse_action_cli("tor").unwrap(), RuleAction::Tor);
        assert_eq!(parse_action_cli("DIRECT").unwrap(), RuleAction::Direct);
        assert!(parse_action_cli("other").is_err());
        assert_eq!(
            parse_policy_cli("all-except-listed").unwrap(),
            SplitPolicy::AllExceptListed
        );
        assert_eq!(
            parse_policy_cli("only-listed").unwrap(),
            SplitPolicy::OnlyListed
        );
        assert!(parse_policy_cli("all").is_err());
    }

    #[test]
    fn parses_apps_subcommands() {
        let cli = Cli::try_parse_from([
            "saya",
            "apps",
            "add",
            r"C:\Apps\direct.exe",
            "--via",
            "direct",
        ])
        .unwrap();
        match cli.command {
            Commands::Apps(AppsArgs {
                command: AppsCommand::Add { app, via, by_name },
            }) => {
                assert_eq!(app, r"C:\Apps\direct.exe");
                assert_eq!(via, RuleAction::Direct);
                assert!(!by_name);
            }
            other => panic!("unexpected {other:?}"),
        }
        let cli = Cli::try_parse_from([
            "saya",
            "apps",
            "add",
            "app.exe",
            "--by-name",
            "--via",
            "tor",
        ])
        .unwrap();
        match cli.command {
            Commands::Apps(AppsArgs {
                command: AppsCommand::Add { via, by_name, .. },
            }) => {
                assert_eq!(via, RuleAction::Tor);
                assert!(by_name);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            Cli::try_parse_from(["saya", "apps", "list"])
                .unwrap()
                .command,
            Commands::Apps(AppsArgs {
                command: AppsCommand::List
            })
        ));
        assert!(matches!(
            Cli::try_parse_from(["saya", "apps", "remove", "app.exe"])
                .unwrap()
                .command,
            Commands::Apps(AppsArgs {
                command: AppsCommand::Remove { .. }
            })
        ));
        assert!(matches!(
            Cli::try_parse_from(["saya", "apps", "policy", "only-listed"])
                .unwrap()
                .command,
            Commands::Apps(AppsArgs {
                command: AppsCommand::Policy { .. }
            })
        ));
    }

    #[test]
    fn apps_add_update_and_remove_rules() {
        let mut settings = Settings::default();
        assert!(!apps_add_rule(
            &mut settings,
            r"C:\Apps\browser.exe",
            RuleAction::Direct,
            MatchKind::Path
        )
        .unwrap());
        assert_eq!(settings.split_tunneling.rules.len(), 1);

        // Same path with different case updates the action instead of duplicating.
        assert!(apps_add_rule(
            &mut settings,
            r"c:\apps\BROWSER.exe",
            RuleAction::Tor,
            MatchKind::Path
        )
        .unwrap());
        assert_eq!(settings.split_tunneling.rules.len(), 1);
        assert_eq!(settings.split_tunneling.rules[0].action, RuleAction::Tor);

        // A name rule is separate from a path rule and must not contain a path.
        assert!(apps_add_rule(
            &mut settings,
            r"C:\Apps\browser.exe",
            RuleAction::Direct,
            MatchKind::Name
        )
        .is_err());
        assert!(!apps_add_rule(
            &mut settings,
            "browser.exe",
            RuleAction::Direct,
            MatchKind::Name
        )
        .unwrap());
        assert_eq!(settings.split_tunneling.rules.len(), 2);

        let removed = apps_remove_rule(&mut settings, r"C:\APPS\browser.exe");
        assert_eq!(removed, 1);
        assert_eq!(settings.split_tunneling.rules.len(), 1);
        assert_eq!(settings.split_tunneling.rules[0].match_by, MatchKind::Name);
        assert_eq!(apps_remove_rule(&mut settings, "missing.exe"), 0);
        assert!(apps_add_rule(&mut settings, "   ", RuleAction::Direct, MatchKind::Path).is_err());
    }

    #[test]
    fn apps_report_lists_rules_and_warnings() {
        let mut settings = Settings::default();
        apps_add_rule(
            &mut settings,
            r"C:\Apps\direct.exe",
            RuleAction::Direct,
            MatchKind::Path,
        )
        .unwrap();
        apps_add_rule(&mut settings, "tool.exe", RuleAction::Tor, MatchKind::Name).unwrap();
        let report = format_apps(&settings);
        assert!(report.contains("Политика: all-except-listed"));
        assert!(report.contains("[direct] C:\\Apps\\direct.exe (путь)"));
        assert!(report.contains("[tor] tool.exe (имя файла)"));
        assert!(report.contains("напрямую, без Tor"));
        assert!(report.contains("по имени файла менее безопасны"));
        settings.work_mode = WorkMode::TunSplit;
        assert!(format_apps_mode_note(&settings).is_none());
        settings.work_mode = WorkMode::Proxy;
        assert!(format_apps_mode_note(&settings)
            .unwrap()
            .contains("tun-split"));
    }
}
