//! `sayad` — background daemon exposing [`SayaDaemon`] over the local Windows
//! named pipe `\\.\pipe\saya-daemon` (private DACL: SYSTEM/Administrators/owner).
//!
//! Run elevated if TUN / system-proxy management is required. Frontends send
//! `saya_ipc::Request` frames and receive `Response` frames (including pushed
//! daemon events).

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use saya_core::{AppPaths, Settings};
use saya_daemon::SayaDaemon;
use saya_ipc::{read_frame, write_frame, Request, Response, IPC_PROTOCOL_VERSION, PIPE_NAME};
use saya_platform::{pipe, SingleInstanceGuard};

struct Client {
    id: u64,
    tx: Sender<Response>,
}

static NEXT_CLIENT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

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

    let clients: Arc<Mutex<Vec<Client>>> = Arc::new(Mutex::new(Vec::new()));

    // Forward daemon events to every connected frontend.
    let rx = daemon.subscribe();
    let event_clients = Arc::clone(&clients);
    std::thread::Builder::new()
        .name("sayad-events".to_owned())
        .spawn(move || {
            while let Ok(event) = rx.recv() {
                let response = Response::Event {
                    event: Box::new(event),
                };
                let mut clients = event_clients.lock().unwrap_or_else(|p| p.into_inner());
                clients.retain(|client| client.tx.send(response.clone()).is_ok());
            }
        })
        .ok();
    let shutdown = Arc::new(AtomicBool::new(false));
    eprintln!("sayad: listening on {PIPE_NAME}");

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
                eprintln!("sayad: rejected client from another Windows session");
                continue;
            }
            Err(err) => {
                eprintln!("sayad: client session check failed: {err}");
                continue;
            }
        }
        let daemon = Arc::clone(&daemon);
        let clients = Arc::clone(&clients);
        let shutdown = Arc::clone(&shutdown);
        std::thread::Builder::new()
            .name("sayad-client".to_owned())
            .spawn(move || handle_client(connection, daemon, clients, shutdown))
            .ok();
    }
    daemon.shutdown(Duration::from_secs(5));
    Ok(())
}

fn handle_client(
    mut connection: pipe::NamedPipeConnection,
    daemon: Arc<SayaDaemon>,
    clients: Arc<Mutex<Vec<Client>>>,
    shutdown: Arc<AtomicBool>,
) {
    let Ok(writer_conn) = connection.try_clone() else {
        return;
    };
    let (tx, rx) = mpsc::channel::<Response>();
    let client_id = NEXT_CLIENT_ID.fetch_add(1, Ordering::SeqCst);
    clients
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(Client {
            id: client_id,
            tx: tx.clone(),
        });
    let writer = std::thread::Builder::new()
        .name("sayad-writer".to_owned())
        .spawn(move || {
            let mut writer_conn = writer_conn;
            while let Ok(response) = rx.recv() {
                if write_frame(&mut writer_conn, &response).is_err() {
                    break;
                }
            }
        });

    while let Ok(Some(request)) = read_frame::<_, Request>(&mut connection) {
        let exit = matches!(request, Request::Shutdown);
        let response = handle_request(&daemon, request);
        if tx.send(response).is_err() {
            break;
        }
        if exit {
            daemon.shutdown(Duration::from_secs(5));
            shutdown.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(150));
            std::process::exit(0);
        }
    }
    clients
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|c| c.id != client_id);
    if let Ok(handle) = writer {
        let _ = handle.join();
    }
}

fn handle_request(daemon: &SayaDaemon, request: Request) -> Response {
    match request {
        Request::Hello { version } => Response::Hello {
            version: version.min(IPC_PROTOCOL_VERSION),
        },
        Request::Ping => Response::Pong,
        Request::Status => {
            if let Some(ports) = daemon.ports() {
                let _ = ports;
            }
            Response::Ok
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
