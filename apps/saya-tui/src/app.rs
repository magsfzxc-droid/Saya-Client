//! TUI application state: pure event/key handling that is easy to unit-test.

use std::collections::VecDeque;

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use saya_core::{DaemonEvent, DaemonState, LogLevel, Settings, TorMode, WorkMode};
use saya_daemon::{work_mode_supported, work_mode_unavailable};
use saya_net::TorPorts;

/// Maximum number of log lines kept in memory.
pub const MAX_LOG_LINES: usize = 200;

/// Work modes shown in the mode-selection screen, in display order.
pub const WORK_MODES: [WorkMode; 5] = [
    WorkMode::Proxy,
    WorkMode::Tun,
    WorkMode::TunSplit,
    WorkMode::Wireguard,
    WorkMode::Shadowsocks,
];

/// Active screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Main,
    ModeSelect,
    Settings,
}

/// What the main loop should do after a key press.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiAction {
    None,
    Quit,
    Connect,
    Disconnect,
    RefreshIp,
    ScoreSystemProxy,
    SaveSettings,
}

/// A single Tor transport attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    pub mode: TorMode,
    pub index: u8,
    pub total: u8,
    pub via_local: bool,
}

/// Latest exit-IP result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitIp {
    pub ip: Option<String>,
    pub is_tor: Option<bool>,
    pub country: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub error: Option<String>,
}

/// Editable settings fields on the settings screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingField {
    TorMode,
    SystemProxy,
    SocksPort,
    HttpPort,
    ControlPort,
    UpstreamProxy,
    CustomBridges,
}

impl SettingField {
    /// All fields in display order.
    pub const ALL: [SettingField; 7] = [
        SettingField::TorMode,
        SettingField::SystemProxy,
        SettingField::SocksPort,
        SettingField::HttpPort,
        SettingField::ControlPort,
        SettingField::UpstreamProxy,
        SettingField::CustomBridges,
    ];

    /// Localized label.
    pub const fn label(self) -> &'static str {
        match self {
            SettingField::TorMode => "Режим мостов",
            SettingField::SystemProxy => "Системный прокси",
            SettingField::SocksPort => "SOCKS-порт",
            SettingField::HttpPort => "HTTP-порт",
            SettingField::ControlPort => "ControlPort",
            SettingField::UpstreamProxy => "Вышестоящий прокси",
            SettingField::CustomBridges => "Свои мосты (одной строкой)",
        }
    }

    const fn is_text(self) -> bool {
        matches!(
            self,
            SettingField::UpstreamProxy | SettingField::CustomBridges
        )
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

/// Mutable UI state.
pub struct App {
    pub screen: Screen,
    pub state: DaemonState,
    pub state_message: String,
    pub hints: Vec<String>,
    pub progress: u8,
    pub progress_detail: String,
    pub tor_mode: TorMode,
    pub work_mode: WorkMode,
    pub attempt: Option<Attempt>,
    pub ports: Option<TorPorts>,
    pub exit_ip: Option<ExitIp>,
    pub log: VecDeque<String>,
    pub should_quit: bool,
    pub mode_index: usize,
    pub settings: Settings,
    pub settings_index: usize,
    /// Field currently being edited and its working buffer.
    pub editing: Option<(SettingField, String)>,
    /// Transient status note (errors, confirmations).
    pub note: String,
}

impl App {
    /// Build an app from the current settings and daemon state.
    pub fn new(settings: Settings, state: DaemonState) -> Self {
        let work_mode = settings.work_mode;
        let tor_mode = settings.tor_mode;
        let mode_index = WORK_MODES.iter().position(|m| *m == work_mode).unwrap_or(0);
        Self {
            screen: Screen::Main,
            state,
            state_message: String::new(),
            hints: Vec::new(),
            progress: 0,
            progress_detail: String::new(),
            tor_mode,
            work_mode,
            attempt: None,
            ports: None,
            exit_ip: None,
            log: VecDeque::new(),
            should_quit: false,
            mode_index,
            settings,
            settings_index: 0,
            editing: None,
            note: String::new(),
        }
    }

    /// Whether the daemon is busy connecting (buttons should not re-trigger).
    pub fn busy(&self) -> bool {
        matches!(
            self.state,
            DaemonState::Preparing | DaemonState::Connecting | DaemonState::Disconnecting
        )
    }

    /// Russian state label for the header.
    pub fn state_label(&self) -> &'static str {
        state_ru(self.state)
    }

    /// Append a formatted log line.
    pub fn push_log(&mut self, line: String) {
        if self.log.len() >= MAX_LOG_LINES {
            self.log.pop_front();
        }
        self.log.push_back(line);
    }

    /// Apply a daemon event to the UI state.
    pub fn on_event(&mut self, event: DaemonEvent) {
        match event {
            DaemonEvent::StateChanged {
                state,
                message,
                hints,
            } => {
                self.state = state;
                self.state_message = message;
                if !hints.is_empty() {
                    self.hints = hints;
                } else if state != DaemonState::Error {
                    self.hints.clear();
                }
                if state == DaemonState::Connected {
                    self.progress = 100;
                }
            }
            DaemonEvent::Progress { percent, detail } => {
                self.progress = percent;
                self.progress_detail = detail;
            }
            DaemonEvent::Attempt {
                tor_mode,
                index,
                total,
                via_local_proxy,
            } => {
                self.attempt = Some(Attempt {
                    mode: tor_mode,
                    index,
                    total,
                    via_local: via_local_proxy,
                });
            }
            DaemonEvent::Ports {
                socks,
                http,
                control,
                ..
            } => {
                self.ports = Some(TorPorts::new(socks, http, control));
            }
            DaemonEvent::ExitIp {
                ip,
                is_tor,
                country,
                country_name,
                city,
                org: _,
                error,
            } => {
                self.exit_ip = Some(ExitIp {
                    ip: ip.clone(),
                    is_tor,
                    country: country.clone(),
                    country_name: country_name.clone(),
                    city: city.clone(),
                    error: error.clone(),
                });
                if ip.is_none() {
                    self.push_log(format!(
                        "[вним] Не удалось проверить IP: {}",
                        error.unwrap_or_default()
                    ));
                }
            }
            DaemonEvent::Log { level, text, .. } => {
                self.push_log(format!("[{}] {text}", level_ru(level)));
            }
            _ => {}
        }
    }

    /// Handle a key press, returning the action for the main loop.
    pub fn on_key(&mut self, key: KeyEvent) -> UiAction {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C')) {
            self.should_quit = true;
            return UiAction::Quit;
        }

        match self.screen {
            Screen::Main => self.on_key_main(key),
            Screen::ModeSelect => self.on_key_mode_select(key),
            Screen::Settings => self.on_key_settings(key),
        }
    }

    fn on_key_main(&mut self, key: KeyEvent) -> UiAction {
        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                UiAction::Quit
            }
            KeyCode::Char('c') => self.request_connect(),
            KeyCode::Char('d') => {
                if self.state != DaemonState::Idle {
                    UiAction::Disconnect
                } else {
                    UiAction::None
                }
            }
            KeyCode::Char('r') => {
                if self.state == DaemonState::Connected {
                    UiAction::RefreshIp
                } else {
                    self.note = "Проверка IP доступна только при подключении.".into();
                    UiAction::None
                }
            }
            KeyCode::Char('m') => {
                self.screen = Screen::ModeSelect;
                UiAction::None
            }
            KeyCode::Char('s') => {
                self.screen = Screen::Settings;
                self.settings_index = 0;
                UiAction::None
            }
            KeyCode::Char('p') => {
                self.settings.system_proxy = !self.settings.system_proxy;
                UiAction::ScoreSystemProxy
            }
            _ => UiAction::None,
        }
    }

    fn request_connect(&mut self) -> UiAction {
        if self.busy() {
            self.note = "Уже выполняется подключение или отключение.".into();
            return UiAction::None;
        }
        if self.state == DaemonState::Connected {
            self.note = "Уже подключено.".into();
            return UiAction::None;
        }
        UiAction::Connect
    }

    fn on_key_mode_select(&mut self, key: KeyEvent) -> UiAction {
        match key.code {
            KeyCode::Esc | KeyCode::Char('m') => {
                self.screen = Screen::Main;
                UiAction::None
            }
            KeyCode::Up => {
                self.mode_index = self.mode_index.saturating_sub(1);
                UiAction::None
            }
            KeyCode::Down => {
                if self.mode_index + 1 < WORK_MODES.len() {
                    self.mode_index += 1;
                }
                UiAction::None
            }
            KeyCode::Enter => {
                let mode = WORK_MODES[self.mode_index];
                if !work_mode_supported(mode) {
                    self.note = work_mode_unavailable(mode);
                    return UiAction::None;
                }
                self.work_mode = mode;
                self.settings.work_mode = mode;
                self.screen = Screen::Main;
                UiAction::SaveSettings
            }
            _ => UiAction::None,
        }
    }

    fn on_key_settings(&mut self, key: KeyEvent) -> UiAction {
        if let Some((field, buffer)) = self.editing.take() {
            return self.on_key_editing(field, buffer, key);
        }
        match key.code {
            KeyCode::Esc => {
                self.screen = Screen::Main;
                UiAction::None
            }
            KeyCode::Up => {
                self.settings_index = self.settings_index.saturating_sub(1);
                UiAction::None
            }
            KeyCode::Down => {
                if self.settings_index + 1 < SettingField::ALL.len() {
                    self.settings_index += 1;
                }
                UiAction::None
            }
            KeyCode::Enter => {
                let field = SettingField::ALL[self.settings_index];
                if field.is_text() {
                    self.editing = Some((field, self.field_text(field)));
                } else {
                    self.adjust_field(field, 1);
                }
                UiAction::None
            }
            KeyCode::Right | KeyCode::Char('+') => {
                let field = SettingField::ALL[self.settings_index];
                if field.is_text() {
                    return UiAction::None;
                }
                self.adjust_field(field, 1);
                UiAction::None
            }
            KeyCode::Left | KeyCode::Char('-') => {
                let field = SettingField::ALL[self.settings_index];
                if field.is_text() {
                    return UiAction::None;
                }
                self.adjust_field(field, -1);
                UiAction::None
            }
            KeyCode::Char(' ') => {
                let field = SettingField::ALL[self.settings_index];
                if field == SettingField::SystemProxy {
                    self.settings.system_proxy = !self.settings.system_proxy;
                }
                UiAction::None
            }
            KeyCode::Char('w') => UiAction::SaveSettings,
            _ => UiAction::None,
        }
    }

    fn on_key_editing(
        &mut self,
        field: SettingField,
        mut buffer: String,
        key: KeyEvent,
    ) -> UiAction {
        match key.code {
            KeyCode::Esc => UiAction::None,
            KeyCode::Enter => {
                self.commit_text(field, &buffer);
                UiAction::None
            }
            KeyCode::Backspace => {
                buffer.pop();
                self.editing = Some((field, buffer));
                UiAction::None
            }
            KeyCode::Char(ch) => {
                buffer.push(ch);
                self.editing = Some((field, buffer));
                UiAction::None
            }
            _ => {
                self.editing = Some((field, buffer));
                UiAction::None
            }
        }
    }

    fn field_text(&self, field: SettingField) -> String {
        match field {
            SettingField::UpstreamProxy => self.settings.upstream_proxy.clone(),
            SettingField::CustomBridges => self.settings.custom_bridges.replace('\n', " "),
            _ => String::new(),
        }
    }

    fn commit_text(&mut self, field: SettingField, buffer: &str) {
        match field {
            SettingField::UpstreamProxy => self.settings.upstream_proxy = buffer.trim().to_owned(),
            SettingField::CustomBridges => self.settings.custom_bridges = buffer.trim().to_owned(),
            _ => {}
        }
    }

    fn adjust_field(&mut self, field: SettingField, delta: i32) {
        match field {
            SettingField::TorMode => {
                const MODES: [TorMode; 6] = [
                    TorMode::Auto,
                    TorMode::Fresh,
                    TorMode::Snowflake,
                    TorMode::Obfs4,
                    TorMode::Direct,
                    TorMode::Custom,
                ];
                // `fresh` is internal: cycle only over user-selectable modes.
                const USER_MODES: [TorMode; 5] = [
                    TorMode::Auto,
                    TorMode::Snowflake,
                    TorMode::Obfs4,
                    TorMode::Direct,
                    TorMode::Custom,
                ];
                let _ = MODES;
                let current = USER_MODES
                    .iter()
                    .position(|m| *m == self.settings.tor_mode)
                    .unwrap_or(0);
                let next = if delta >= 0 {
                    (current + 1) % USER_MODES.len()
                } else {
                    (current + USER_MODES.len() - 1) % USER_MODES.len()
                };
                self.settings.tor_mode = USER_MODES[next];
                self.tor_mode = self.settings.tor_mode;
            }
            SettingField::SystemProxy => {
                self.settings.system_proxy = !self.settings.system_proxy;
            }
            SettingField::SocksPort => {
                self.settings.socks_port = step_port(self.settings.socks_port, delta);
            }
            SettingField::HttpPort => {
                self.settings.http_port = step_port(self.settings.http_port, delta);
            }
            SettingField::ControlPort => {
                self.settings.control_port = step_port(self.settings.control_port, delta);
            }
            SettingField::UpstreamProxy | SettingField::CustomBridges => {}
        }
    }
}

fn step_port(port: u16, delta: i32) -> u16 {
    let value = i32::from(port) + delta;
    value.clamp(1024, 65_535) as u16
}

#[cfg(test)]
mod tests {
    use super::*;
    use saya_core::InboundPorts;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn make_app() -> App {
        App::new(Settings::default(), DaemonState::Idle)
    }

    #[test]
    fn connect_requested_from_idle() {
        let mut app = make_app();
        assert_eq!(app.on_key(key(KeyCode::Char('c'))), UiAction::Connect);
    }

    #[test]
    fn connect_ignored_while_busy() {
        let mut app = make_app();
        app.state = DaemonState::Connecting;
        assert_eq!(app.on_key(key(KeyCode::Char('c'))), UiAction::None);
        assert!(!app.note.is_empty());
    }

    #[test]
    fn disconnect_only_when_not_idle() {
        let mut app = make_app();
        assert_eq!(app.on_key(key(KeyCode::Char('d'))), UiAction::None);
        app.state = DaemonState::Connected;
        assert_eq!(app.on_key(key(KeyCode::Char('d'))), UiAction::Disconnect);
    }

    #[test]
    fn quit_keys_set_flag() {
        let mut app = make_app();
        assert_eq!(app.on_key(key(KeyCode::Char('q'))), UiAction::Quit);
        assert!(app.should_quit);

        let mut app2 = make_app();
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(app2.on_key(ctrl_c), UiAction::Quit);
    }

    #[test]
    fn refresh_ip_only_when_connected() {
        let mut app = make_app();
        assert_eq!(app.on_key(key(KeyCode::Char('r'))), UiAction::None);
        app.state = DaemonState::Connected;
        assert_eq!(app.on_key(key(KeyCode::Char('r'))), UiAction::RefreshIp);
    }

    #[test]
    fn mode_select_chooses_available_mode() {
        let mut app = make_app();
        app.on_key(key(KeyCode::Char('m')));
        assert_eq!(app.screen, Screen::ModeSelect);
        // Index 0 is proxy (available).
        assert_eq!(app.on_key(key(KeyCode::Enter)), UiAction::SaveSettings);
        assert_eq!(app.work_mode, WorkMode::Proxy);
        assert_eq!(app.screen, Screen::Main);
    }

    #[test]
    fn mode_select_allows_tun() {
        let mut app = make_app();
        app.screen = Screen::ModeSelect;
        app.mode_index = 1; // Tun
        assert_eq!(app.on_key(key(KeyCode::Enter)), UiAction::SaveSettings);
        assert_eq!(app.work_mode, WorkMode::Tun);
        assert_eq!(app.settings.work_mode, WorkMode::Tun);
        assert_eq!(app.screen, Screen::Main);
    }

    #[test]
    fn mode_select_rejects_unavailable_mode() {
        let mut app = make_app();
        app.screen = Screen::ModeSelect;
        app.mode_index = 2; // TunSplit
        assert_eq!(app.on_key(key(KeyCode::Enter)), UiAction::None);
        assert!(app.note.contains("TUN"));
        assert_eq!(app.work_mode, WorkMode::Proxy);
        assert_eq!(app.screen, Screen::ModeSelect);
    }

    #[test]
    fn settings_cycle_tor_mode_and_save() {
        let mut app = make_app();
        app.on_key(key(KeyCode::Char('s')));
        assert_eq!(app.screen, Screen::Settings);
        assert_eq!(app.settings_index, 0);
        app.on_key(key(KeyCode::Right));
        assert_eq!(app.settings.tor_mode, TorMode::Snowflake);
        assert_eq!(app.on_key(key(KeyCode::Char('w'))), UiAction::SaveSettings);
    }

    #[test]
    fn settings_edit_upstream_proxy_text() {
        let mut app = make_app();
        app.screen = Screen::Settings;
        app.settings_index = 5; // UpstreamProxy
        app.on_key(key(KeyCode::Enter));
        assert!(app.editing.is_some());
        for ch in "socks5://127.0.0.1:7890".chars() {
            app.on_key(key(KeyCode::Char(ch)));
        }
        app.on_key(key(KeyCode::Backspace));
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.settings.upstream_proxy, "socks5://127.0.0.1:789");
        assert!(app.editing.is_none());
    }

    #[test]
    fn settings_port_stepping_clamps() {
        let mut app = make_app();
        app.settings.socks_port = 1024;
        app.adjust_field(SettingField::SocksPort, -1);
        assert_eq!(app.settings.socks_port, 1024);
        app.adjust_field(SettingField::SocksPort, 1);
        assert_eq!(app.settings.socks_port, 1025);
    }

    #[test]
    fn events_update_progress_and_ports() {
        let mut app = make_app();
        app.on_event(DaemonEvent::Progress {
            percent: 55,
            detail: "Соединение".into(),
        });
        assert_eq!(app.progress, 55);
        app.on_event(DaemonEvent::Ports {
            socks: 9150,
            http: 9080,
            control: 9151,
            inbound: InboundPorts::default(),
        });
        assert_eq!(app.ports.unwrap().as_array(), [9150, 9080, 9151]);
        app.on_event(DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: "Подключено".into(),
            hints: vec![],
        });
        assert_eq!(app.progress, 100);
        assert_eq!(app.state_label(), "Подключено");
    }

    #[test]
    fn exit_ip_event_is_recorded() {
        let mut app = make_app();
        app.on_event(DaemonEvent::ExitIp {
            ip: Some("1.2.3.4".into()),
            is_tor: Some(true),
            country: Some("DE".into()),
            country_name: Some("Германия".into()),
            city: Some("Berlin".into()),
            org: None,
            error: None,
        });
        let ip = app.exit_ip.unwrap();
        assert_eq!(ip.ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(ip.is_tor, Some(true));
    }

    #[test]
    fn log_lines_are_bounded() {
        let mut app = make_app();
        for i in 0..(MAX_LOG_LINES + 10) {
            app.push_log(format!("line {i}"));
        }
        assert_eq!(app.log.len(), MAX_LOG_LINES);
        assert_eq!(app.log.front().unwrap(), "line 10");
    }

    #[test]
    fn attempt_event_sets_attempt() {
        let mut app = make_app();
        app.on_event(DaemonEvent::Attempt {
            tor_mode: TorMode::Obfs4,
            index: 2,
            total: 3,
            via_local_proxy: true,
        });
        let attempt = app.attempt.unwrap();
        assert_eq!(attempt.index, 2);
        assert_eq!(attempt.total, 3);
        assert!(attempt.via_local);
    }
}
