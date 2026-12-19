//! Saya Client terminal user interface.
//!
//! Wires the in-process [`saya_daemon::SayaDaemon`] to a ratatui/crossterm
//! interface: daemon events are drained into [`app::App`] and key presses are
//! translated into daemon commands.

mod app;
mod ui;

use std::io;
use std::time::Duration;

use app::{App, UiAction};
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::Terminal;
use saya_core::{AppPaths, Settings};
use saya_daemon::DaemonClient;

/// Restores the terminal even if the run loop panics.
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

fn main() -> io::Result<()> {
    let remote = std::env::args().any(|arg| arg == "--remote")
        || std::env::var("SAYA_REMOTE").is_ok_and(|v| v == "1");
    let _instance = if remote {
        None
    } else {
        match saya_platform::SingleInstanceGuard::acquire() {
            Ok(guard) => Some(guard),
            Err(err) => {
                eprintln!("Saya Client: {err}");
                return Ok(());
            }
        }
    };
    let paths = AppPaths::from_env();
    paths.ensure().ok();
    let settings = Settings::load(&paths.settings_file()).unwrap_or_default();
    let daemon = if remote {
        match DaemonClient::remote() {
            Ok(client) => client,
            Err(err) => {
                eprintln!("Saya Client: {err}");
                return Ok(());
            }
        }
    } else {
        DaemonClient::local(paths, settings, true)
    };
    let rx = daemon.subscribe();
    let mut app = App::new(daemon.settings(), daemon.state());

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let _guard = TerminalGuard;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = run(&mut terminal, &mut app, &daemon, &rx);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    daemon.shutdown(Duration::from_secs(5));
    result
}

fn run(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    daemon: &DaemonClient,
    rx: &std::sync::mpsc::Receiver<saya_core::DaemonEvent>,
) -> io::Result<()> {
    loop {
        while let Ok(event) = rx.try_recv() {
            app.on_event(event);
        }

        terminal.draw(|frame| ui::draw(frame, app))?;

        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Release {
                    match app.on_key(key) {
                        UiAction::None => {}
                        UiAction::Quit => break,
                        UiAction::Connect => {
                            if !daemon.connect(Some(app.tor_mode)) {
                                app.note = "Подключение или отключение уже выполняется.".into();
                            }
                        }
                        UiAction::Disconnect => daemon.disconnect(),
                        UiAction::RefreshIp => {
                            if !daemon.refresh_ip() {
                                app.note = "Проверка IP доступна только при подключении.".into();
                            }
                        }
                        UiAction::ScoreSystemProxy | UiAction::SaveSettings => {
                            save_settings(daemon, app);
                        }
                    }
                }
            }
        }

        if app.should_quit {
            break;
        }
    }
    Ok(())
}

fn save_settings(daemon: &DaemonClient, app: &mut App) {
    match daemon.update_settings(app.settings.clone()) {
        Ok(()) => {
            app.settings = daemon.settings();
            app.tor_mode = app.settings.tor_mode;
            app.work_mode = app.settings.work_mode;
            app.note = "Настройки сохранены.".into();
        }
        Err(err) => {
            app.note = format!("Не удалось сохранить: {err}");
        }
    }
}
