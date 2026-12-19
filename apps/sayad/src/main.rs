//! `sayad` — background daemon exposing [`SayaDaemon`] over local Windows named
//! pipes with private DACLs: `\\.\pipe\saya-daemon` (requests/responses) and
//! `\\.\pipe\saya-daemon-events` (pushed daemon events).

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use saya_core::{AppPaths, Settings};
use saya_daemon::SayaDaemon;
use saya_ipc::{
    read_frame, write_frame, Request, Response, IPC_PROTOCOL_VERSION, PIPE_EVENTS_NAME, PIPE_NAME,
};
use saya_platform::{pipe, pipe::IpcConnection, SingleInstanceGuard};

fn main() -> io::Result<()> {
    let _instance = match SingleInstanceGuard::acquire() {
        Ok(guard) => guard,
        Err(err) => {
            eprintln!("sayad: {err}");
            return Ok(());
        }
    };
    let paths = AppPaths::from_env();
    paths.ensure()?;
    let settings = Settings::load(&paths.settings_file()).unwrap_or_default();
    let daemon = Arc::new(SayaDaemon::with_platform_proxy(paths, settings));

    // Event fan-out: subscribe to daemon events and broadcast to event-pipe clients.
    let event_clients: Arc<Mutex<Vec<Sender<Response>>>> = Arc::new(Mutex::new(Vec::new()));
    spawn_event_pipe(event_clients.clone());

    let rx = daemon.subscribe();
    let broadcast_clients = Arc::clone(&event_clients);
    let _ = std::thread::Builder::new()
        .name("sayad-events".to_owned())
        .spawn(move || {
            while let Ok(event) = rx.recv() {
                let response = Response::Event {
                    event: Box::new(event),
                };
                let mut clients = broadcast_clients.lock().unwrap_or_else(|p| p.into_inner());
                clients.retain(|tx| tx.send(response.clone()).is_ok());
            }
        });

    let shutdown = Arc::new(AtomicBool::new(false));
    eprintln!("sayad: listening on {}", pipe::describe(PIPE_NAME));
    while !shutdown.load(Ordering::SeqCst) {
        let connection = match pipe::accept(PIPE_NAME) {
            Ok(conn) => conn,
            Err(err) => {
                eprintln!("sayad: pipe accept failed: {err}");
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
        };
        match pipe::verify_client_same_session(&connection) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("sayad: rejected client (session/pid check)");
                continue;
            }
            Err(err) => {
                eprintln!("sayad: client check failed: {err}");
                continue;
            }
        }
        let daemon = Arc::clone(&daemon);
        let _ = std::thread::Builder::new()
            .name("sayad-client".to_owned())
            .spawn(move || handle_client(connection, daemon));
    }
    daemon.shutdown(Duration::from_secs(5));
    Ok(())
}

/// Accept loop for the read-only event stream pipe.
fn spawn_event_pipe(clients: Arc<Mutex<Vec<Sender<Response>>>>) {
    let _ = std::thread::Builder::new()
        .name("sayad-event-accept".to_owned())
        .spawn(move || loop {
            let Ok(conn) = pipe::accept(PIPE_EVENTS_NAME) else {
                std::thread::sleep(Duration::from_millis(300));
                continue;
            };
            if !matches!(pipe::verify_client_same_session(&conn), Ok(true)) {
                continue;
            }
            let (tx, rx) = mpsc::channel::<Response>();
            clients.lock().unwrap_or_else(|p| p.into_inner()).push(tx);
            let _ = std::thread::Builder::new()
                .name("sayad-event-writer".to_owned())
                .spawn(move || {
                    let mut conn = conn;
                    while let Ok(response) = rx.recv() {
                        if write_frame(&mut conn, &response).is_err() {
                            break;
                        }
                    }
                });
        });
}

fn handle_client(mut connection: IpcConnection, daemon: Arc<SayaDaemon>) {
    while let Ok(Some(request)) = read_frame::<_, Request>(&mut connection) {
        let exit = matches!(request, Request::Shutdown);
        let response = handle_request(&daemon, request);
        if write_frame(&mut connection, &response).is_err() {
            return;
        }
        if exit {
            daemon.shutdown(Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(150));
            std::process::exit(0);
        }
    }
}

fn handle_request(daemon: &SayaDaemon, request: Request) -> Response {
    match request {
        Request::Hello { version } => Response::Hello {
            version: version.min(IPC_PROTOCOL_VERSION),
        },
        Request::Ping => Response::Pong,
        Request::Status => {
            let ports = daemon.ports().map(|p| saya_ipc::IpcPorts {
                socks: p.socks,
                http: p.http,
                control: p.control,
            });
            Response::Status {
                status: Box::new(saya_ipc::StatusPayload {
                    state: daemon.state(),
                    settings: Box::new(daemon.settings()),
                    ports,
                    tunnel_active: daemon.tunnel_active(),
                    inbound_active: daemon.inbound_active(),
                    system_proxy_active: daemon.system_proxy_active(),
                }),
            }
        }
        Request::RefreshIp => {
            if daemon.refresh_ip() {
                Response::Ok
            } else {
                Response::Error {
                    message: "проверка IP доступна только при подключении".into(),
                }
            }
        }
        Request::Connect { tor_mode } => {
            if daemon.connect(tor_mode) {
                Response::Ok
            } else {
                Response::Error {
                    message: "подключение уже выполняется".into(),
                }
            }
        }
        Request::Disconnect => {
            daemon.disconnect();
            Response::Ok
        }
        Request::UpdateSettings { settings } => match daemon.update_settings(*settings) {
            Ok(()) => Response::Ok,
            Err(err) => Response::Error {
                message: err.to_string(),
            },
        },
        Request::Shutdown => {
            eprintln!("sayad: shutdown requested");
            Response::Ok
        }
    }
}
