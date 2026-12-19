//! Terminal rendering for the Saya TUI.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;
use saya_core::{country_name, MatchKind, RuleAction, SplitPolicy, APP_NAME, APP_VERSION};
use saya_daemon::{work_mode_supported, work_mode_unavailable};

use crate::app::{App, Screen, SettingField, WORK_MODES};

// Red-black Saya theme.
const BG: Color = Color::Rgb(4, 4, 6);
const PANEL_BG: Color = Color::Rgb(14, 8, 10);
const RED: Color = Color::Rgb(226, 26, 38);
const RED_BRIGHT: Color = Color::Rgb(255, 70, 78);
const RED_DARK: Color = Color::Rgb(120, 16, 24);
const TEXT: Color = Color::Rgb(238, 230, 232);
const MUTED: Color = Color::Rgb(158, 112, 118);

fn panel(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .title(title.to_owned())
        .border_style(Style::default().fg(RED))
        .title_style(Style::default().fg(RED_BRIGHT).add_modifier(Modifier::BOLD))
        .style(Style::default().bg(PANEL_BG).fg(TEXT))
}

fn state_color(app: &App) -> Color {
    match app.state {
        saya_core::DaemonState::Connected => RED_BRIGHT,
        saya_core::DaemonState::Error => Color::Rgb(255, 0, 24),
        saya_core::DaemonState::Connecting | saya_core::DaemonState::Preparing => {
            Color::Rgb(235, 90, 96)
        }
        _ => MUTED,
    }
}

/// Render the whole UI for the current screen.
pub fn draw(frame: &mut Frame, app: &App) {
    let full = frame.area();
    frame
        .buffer_mut()
        .set_style(full, Style::default().bg(BG).fg(TEXT));
    match app.screen {
        Screen::Main => draw_main(frame, app),
        Screen::ModeSelect => draw_mode_select(frame, app),
        Screen::Settings => draw_settings(frame, app),
        Screen::Apps => draw_apps(frame, app),
    }
}

fn draw_main(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let hints_height = if app.hints.is_empty() { 0 } else { 3 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(8),
            Constraint::Length(3),
            Constraint::Length(hints_height),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(area);

    draw_header(frame, chunks[0], app);
    draw_info(frame, chunks[1], app);
    draw_progress(frame, chunks[2], app);
    if hints_height > 0 {
        draw_hints(frame, chunks[3], app);
    }
    draw_log(frame, chunks[4], app);
    draw_footer(frame, chunks[5], app);
}

fn draw_header(frame: &mut Frame, area: Rect, app: &App) {
    let title = format!(" {APP_NAME} {APP_VERSION} ");
    let block = panel(title.as_str());
    let text = Line::from(vec![
        Span::styled(
            format!("{} ", app.state_label()),
            Style::default()
                .add_modifier(Modifier::BOLD)
                .fg(state_color(app)),
        ),
        Span::raw(app.state_message.clone()),
    ]);
    frame.render_widget(Paragraph::new(text).block(block), area);
}

fn attempt_text(app: &App) -> String {
    match &app.attempt {
        Some(attempt) => {
            let suffix = if attempt.via_local {
                " (через локальный прокси)"
            } else {
                ""
            };
            format!(
                "{}/{} {} — {}{}",
                attempt.index,
                attempt.total,
                attempt.mode.as_str(),
                saya_tor_label(attempt.mode),
                suffix
            )
        }
        None => "—".to_owned(),
    }
}

fn saya_tor_label(mode: saya_core::TorMode) -> &'static str {
    match mode {
        saya_core::TorMode::Auto => "Авто",
        saya_core::TorMode::Fresh => "Свежие мосты",
        saya_core::TorMode::Snowflake => "Snowflake",
        saya_core::TorMode::Obfs4 => "obfs4",
        saya_core::TorMode::Direct => "Напрямую",
        saya_core::TorMode::Custom => "Свои мосты",
    }
}

fn draw_info(frame: &mut Frame, area: Rect, app: &App) {
    let ports = match app.ports {
        Some(ports) => format!(
            "SOCKS5 127.0.0.1:{}  HTTP 127.0.0.1:{}  Control 127.0.0.1:{}",
            ports.socks, ports.http, ports.control
        ),
        None => "—".to_owned(),
    };
    let ip_text = match &app.exit_ip {
        Some(exit) => match &exit.ip {
            Some(ip) => {
                let cc = exit.country.clone().unwrap_or_default().to_uppercase();
                let name = exit
                    .country_name
                    .clone()
                    .filter(|value| !value.is_empty())
                    .or_else(|| country_name(&cc).map(str::to_owned))
                    .unwrap_or(cc);
                let city = exit.city.clone().unwrap_or_default();
                let tor = match exit.is_tor {
                    Some(true) => "да",
                    Some(false) => "нет",
                    None => "нет данных",
                };
                format!("{ip} — {name} {city} (Tor: {tor})")
            }
            None => format!("ошибка: {}", exit.error.clone().unwrap_or_default()),
        },
        None => "ещё не проверялся".to_owned(),
    };
    let system_proxy = if app.settings.system_proxy {
        "включён (в настройках)"
    } else {
        "выключен (в настройках)"
    };
    let mut lines = vec![
        Line::from(format!("Режим работы: {}", app.work_mode.as_str())),
        Line::from(format!(
            "Способ Tor: {} ({})",
            saya_tor_label(app.tor_mode),
            app.tor_mode.as_str()
        )),
        Line::from(format!("Попытка: {}", attempt_text(app))),
        Line::from(format!("Порты: {ports}")),
        Line::from(format!("Выходной IP: {ip_text}")),
        Line::from(format!("Системный прокси: {system_proxy}")),
    ];
    if app.work_mode.requires_tun() {
        let tun_hint = if cfg!(windows) {
            "TUN: нужны права администратора и wintun.dll (scripts/fetch-wintun.ps1); \
             весь IPv4-трафик идёт через Tor, IPv6 блокируется."
        } else if cfg!(target_os = "linux") {
            "TUN: нужны root или CAP_NET_ADMIN (/dev/net/tun, iproute2); \
             весь IPv4-трафик идёт через Tor, IPv6 блокируется."
        } else {
            "TUN: недоступен на этой ОС."
        };
        lines.push(Line::from(tun_hint));
    }
    frame.render_widget(Paragraph::new(lines).block(panel(" Состояние ")), area);
}

fn draw_progress(frame: &mut Frame, area: Rect, app: &App) {
    let label = if app.progress_detail.is_empty() {
        format!("{}%", app.progress)
    } else {
        format!("{}% {}", app.progress, app.progress_detail)
    };
    let gauge = Gauge::default()
        .block(panel(" Загрузка "))
        .gauge_style(Style::default().fg(RED).bg(RED_DARK))
        .ratio(f64::from(app.progress.min(100)) / 100.0)
        .label(label);
    frame.render_widget(gauge, area);
}

fn draw_hints(frame: &mut Frame, area: Rect, app: &App) {
    let lines: Vec<Line> = app
        .hints
        .iter()
        .map(|hint| Line::from(format!("  - {hint}")))
        .collect();
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel(" Что можно сделать "))
            .style(Style::default().fg(RED_BRIGHT).bg(PANEL_BG)),
        area,
    );
}

fn draw_log(frame: &mut Frame, area: Rect, app: &App) {
    let inner_height = area.height.saturating_sub(2) as usize;
    let skip = app.log.len().saturating_sub(inner_height);
    let lines: Vec<Line> = app
        .log
        .iter()
        .skip(skip)
        .map(|line| Line::from(line.clone()))
        .collect();
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel(" Журнал "))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &App) {
    let note = if app.note.is_empty() {
        String::new()
    } else {
        format!("   {}", app.note)
    };
    let text = Line::from(format!(
        "c-подкл d-откл r-IP m-режим a-приложения s-настройки p-прокси q-выход{note}"
    ));
    frame.render_widget(
        Paragraph::new(text).style(Style::default().fg(MUTED).bg(BG)),
        area,
    );
}

fn draw_mode_select(frame: &mut Frame, app: &App) {
    let area = centered(frame.area(), 60, 40);
    let items: Vec<ListItem> = WORK_MODES
        .iter()
        .map(|mode| {
            let available = work_mode_supported(*mode);
            let label = if available {
                mode.as_str().to_owned()
            } else {
                format!("{} — {}", mode.as_str(), work_mode_unavailable(*mode))
            };
            let style = if available {
                Style::default().fg(RED_BRIGHT).bg(PANEL_BG)
            } else {
                Style::default().fg(RED_DARK).bg(PANEL_BG)
            };
            ListItem::new(label).style(style)
        })
        .collect();
    let list = List::new(items)
        .block(panel(" Режим работы (↑/↓, Enter, Esc) "))
        .highlight_style(
            Style::default()
                .fg(TEXT)
                .bg(RED_DARK)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    let mut state = ratatui::widgets::ListState::default();
    state.select(Some(app.mode_index));
    frame.render_stateful_widget(list, area, &mut state);
}

fn draw_apps(frame: &mut Frame, app: &App) {
    let area = centered(frame.area(), 86, 70);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(6),
            Constraint::Length(3),
            Constraint::Length(2),
        ])
        .split(area);

    let split = &app.settings.split_tunneling;
    let policy_desc = match split.policy {
        SplitPolicy::AllExceptListed => {
            "all-except-listed — весь трафик через Tor, кроме перечисленных (Direct)"
        }
        SplitPolicy::OnlyListed => {
            "only-listed — только перечисленные через Tor, остальные напрямую (Direct)"
        }
    };
    let policy_text = format!(
        "Политика: {policy_desc}\nПрименяется в режиме работы tun-split (сейчас: {}).",
        app.work_mode.as_str()
    );
    frame.render_widget(
        Paragraph::new(policy_text)
            .wrap(Wrap { trim: false })
            .block(panel(" Приложения / split tunneling ")),
        chunks[0],
    );

    let items: Vec<ListItem> = if split.rules.is_empty() {
        vec![ListItem::new(
            "  (правил нет — всё идёт по политике по умолчанию)",
        )]
    } else {
        split
            .rules
            .iter()
            .map(|rule| {
                let action = rule.action.as_str();
                let kind = match rule.match_by {
                    MatchKind::Path => "путь",
                    MatchKind::Name => "имя файла",
                };
                let style = match rule.action {
                    RuleAction::Direct => Style::default().fg(RED_BRIGHT),
                    RuleAction::Tor => Style::default().fg(TEXT),
                };
                ListItem::new(format!("{}: [{}] ({kind})", rule.app, action)).style(style)
            })
            .collect()
    };
    let list = List::new(items)
        .block(panel(" Правила "))
        .highlight_style(
            Style::default()
                .fg(TEXT)
                .bg(RED_DARK)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    let mut state = ratatui::widgets::ListState::default();
    if !split.rules.is_empty() {
        state.select(Some(app.apps_index.min(split.rules.len() - 1)));
    }
    frame.render_stateful_widget(list, chunks[1], &mut state);

    let warning = if let Some(buffer) = &app.apps_input {
        format!("Путь к exe: {buffer}_")
    } else if split
        .rules
        .iter()
        .any(|rule| rule.action == RuleAction::Direct)
    {
        "Внимание: приложения с действием direct выходят в интернет напрямую, без Tor \
         (трафик и DNS видны провайдеру и сайту)."
            .to_owned()
    } else {
        "Добавляйте полные пути к exe; правила по имени файла менее безопасны.".to_owned()
    };
    let warning_style = if app.apps_input.is_some() {
        Style::default().fg(RED_BRIGHT).bg(PANEL_BG)
    } else {
        Style::default().fg(RED).bg(PANEL_BG)
    };
    frame.render_widget(
        Paragraph::new(warning)
            .wrap(Wrap { trim: false })
            .style(warning_style)
            .block(panel(" Ввод / предупреждение ")),
        chunks[2],
    );

    let hint = if app.apps_input.is_some() {
        Line::from("Enter-сохранить  Esc-отмена")
    } else {
        Line::from(
            "a-добавить путь  Space/t-переключить Tor/Direct  d-удалить  p-политика  Esc-назад",
        )
    };
    frame.render_widget(
        Paragraph::new(hint).style(Style::default().fg(MUTED).bg(BG)),
        chunks[3],
    );
}

fn draw_settings(frame: &mut Frame, app: &App) {
    let area = centered(frame.area(), 70, 60);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(2)])
        .split(area);

    let items: Vec<ListItem> = SettingField::ALL
        .iter()
        .map(|field| {
            let value = setting_value(app, *field);
            let marker = if app.editing.as_ref().is_some_and(|(f, _)| f == field) {
                " [ввод]"
            } else {
                ""
            };
            ListItem::new(format!("{}: {value}{marker}", field.label()))
        })
        .collect();
    let list = List::new(items)
        .block(panel(
            " Настройки (↑/↓, ←/→, Enter, w-сохранить, Esc-назад) ",
        ))
        .highlight_style(
            Style::default()
                .fg(TEXT)
                .bg(RED_DARK)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    let mut state = ratatui::widgets::ListState::default();
    state.select(Some(app.settings_index));
    frame.render_stateful_widget(list, chunks[0], &mut state);

    let help = if let Some((field, buffer)) = &app.editing {
        format!(
            "Ввод «{}»: {buffer}_  (Enter — применить, Esc — отмена)",
            field.label()
        )
    } else {
        "←/→ — изменить, Enter — редактировать текст, w — сохранить и применить".to_owned()
    };
    frame.render_widget(Paragraph::new(help).block(panel(" Подсказка ")), chunks[1]);
}

fn setting_value(app: &App, field: SettingField) -> String {
    if let Some((editing_field, buffer)) = &app.editing {
        if *editing_field == field {
            return format!("{buffer}_");
        }
    }
    match field {
        SettingField::TorMode => app.settings.tor_mode.as_str().to_owned(),
        SettingField::SystemProxy => {
            if app.settings.system_proxy {
                "включён".to_owned()
            } else {
                "выключен".to_owned()
            }
        }
        SettingField::SocksPort => app.settings.socks_port.to_string(),
        SettingField::HttpPort => app.settings.http_port.to_string(),
        SettingField::ControlPort => app.settings.control_port.to_string(),
        SettingField::UpstreamProxy => {
            if app.settings.upstream_proxy.is_empty() {
                "не задан".to_owned()
            } else {
                app.settings.upstream_proxy.clone()
            }
        }
        SettingField::CustomBridges => {
            let count = app
                .settings
                .custom_bridges
                .lines()
                .filter(|line| !line.trim().is_empty())
                .count();
            format!("{count} строк(и)")
        }
    }
}

fn centered(area: Rect, percent_x: u16, percent_y: u16) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::App;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::Terminal;
    use saya_core::{DaemonEvent, DaemonState, InboundPorts, Settings, TorMode};

    fn buffer_text(buffer: &Buffer) -> String {
        let area = buffer.area();
        let mut text = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                if let Some(cell) = buffer.cell((x, y)) {
                    text.push_str(cell.symbol());
                }
            }
            text.push('\n');
        }
        text
    }

    fn render(app: &App) -> String {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        buffer_text(terminal.backend().buffer())
    }

    #[test]
    fn main_screen_shows_state_and_ports() {
        let mut app = App::new(Settings::default(), DaemonState::Idle);
        app.on_event(DaemonEvent::Ports {
            socks: 9150,
            http: 9080,
            control: 9151,
            inbound: InboundPorts::default(),
        });
        app.on_event(DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: "Подключено".into(),
            hints: vec![],
        });
        app.on_event(DaemonEvent::ExitIp {
            ip: Some("185.220.101.1".into()),
            is_tor: Some(true),
            country: Some("DE".into()),
            country_name: Some("Германия".into()),
            city: Some("Berlin".into()),
            org: None,
            error: None,
        });
        let text = render(&app);
        assert!(text.contains("Saya Client"));
        assert!(text.contains("Подключено"));
        assert!(text.contains("SOCKS5 127.0.0.1:9150"));
        assert!(text.contains("185.220.101.1"));
        assert!(text.contains("Германия"));
    }

    #[test]
    fn main_screen_shows_progress_and_hotkeys() {
        let mut app = App::new(Settings::default(), DaemonState::Connecting);
        app.on_event(DaemonEvent::Progress {
            percent: 42,
            detail: "Загрузка описаний узлов".into(),
        });
        let text = render(&app);
        assert!(text.contains("42%"));
        assert!(text.contains("Загрузка описаний узлов"));
        assert!(text.contains("q-выход"));
    }

    #[test]
    fn mode_select_marks_unavailable_modes() {
        let mut app = App::new(Settings::default(), DaemonState::Idle);
        app.screen = Screen::ModeSelect;
        let text = render(&app);
        assert!(text.contains("proxy"));
        assert!(text.contains("tun"));
        assert!(text.contains("shadowsocks"));
        assert!(text.contains("Режим работы"));
    }

    #[test]
    fn settings_screen_lists_fields() {
        let mut app = App::new(Settings::default(), DaemonState::Idle);
        app.screen = Screen::Settings;
        let text = render(&app);
        assert!(text.contains("Режим мостов"));
        assert!(text.contains("SOCKS-порт"));
        assert!(text.contains("9150"));
        assert!(text.contains("Вышестоящий прокси"));
    }

    #[test]
    fn settings_screen_shows_edit_buffer() {
        let mut app = App::new(Settings::default(), DaemonState::Idle);
        app.screen = Screen::Settings;
        app.settings_index = 5;
        app.on_key(ratatui::crossterm::event::KeyEvent::new(
            ratatui::crossterm::event::KeyCode::Enter,
            ratatui::crossterm::event::KeyModifiers::NONE,
        ));
        for ch in "socks5://".chars() {
            app.on_key(ratatui::crossterm::event::KeyEvent::new(
                ratatui::crossterm::event::KeyCode::Char(ch),
                ratatui::crossterm::event::KeyModifiers::NONE,
            ));
        }
        let text = render(&app);
        assert!(text.contains("socks5://"));
        let _ = TorMode::Auto;
    }

    #[test]
    fn apps_screen_shows_policy_rules_warnings_and_input() {
        use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        use saya_core::{AppRule, MatchKind};

        let mut app = App::new(Settings::default(), DaemonState::Idle);
        app.settings.split_tunneling.rules.push(AppRule {
            app: r"C:\Apps\direct.exe".into(),
            action: saya_core::RuleAction::Direct,
            match_by: MatchKind::Path,
        });
        app.screen = Screen::Apps;
        let text = render(&app);
        assert!(text.contains("Политика: all-except-listed"));
        assert!(text.contains(r"C:\Apps\direct.exe"));
        assert!(text.contains("напрямую, без Tor"));
        assert!(text.contains("a-добавить путь"));

        // Name rules render with the weaker-match kind.
        app.settings.split_tunneling.rules.push(AppRule {
            app: "tool.exe".into(),
            action: saya_core::RuleAction::Tor,
            match_by: MatchKind::Name,
        });
        assert!(render(&app).contains("имя файла"));

        // Input dialog line.
        app.on_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
        app.on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE));
        let text = render(&app);
        assert!(text.contains("Путь к exe: c_"));
        assert!(text.contains("Enter-сохранить"));
    }

    #[test]
    fn mode_select_lists_all_five_available_modes() {
        let mut app = App::new(Settings::default(), DaemonState::Idle);
        app.screen = Screen::ModeSelect;
        let text = render(&app);
        for mode in ["proxy", "tun", "tun-split", "wireguard", "shadowsocks"] {
            assert!(text.contains(mode), "missing {mode}");
        }
        assert!(!text.contains("будет добавлен"));
    }
}
