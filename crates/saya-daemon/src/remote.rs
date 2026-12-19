//! IPC client for the `sayad` daemon and a local/remote frontend wrapper.
//!
//! Requests/responses travel over `\\.\pipe\saya-daemon` synchronously (one
//! in-flight call at a time), while daemon events are pushed over the
//! separate read-only `\\.\pipe\saya-daemon-events` pipe.

use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use saya_core::{AppPaths, DaemonEvent, DaemonState, LogLevel, Settings, TorMode};
use saya_ipc::{
    read_frame, write_frame, Request, Response, IPC_PROTOCOL_VERSION, PIPE_EVENTS_NAME, PIPE_NAME,
};
use saya_net::TorPorts;
use saya_platform::{pipe, pipe::IpcConnection, PlatformError};

use crate::{DaemonError, SayaDaemon};

struct RemoteInner {
    conn: Mutex<IpcConnection>,
    call_lock: Mutex<()>,
    state: Mutex<DaemonState>,
    settings: Mutex<Settings>,
    ports: Mutex<Option<TorPorts>>,
    subscribers: Mutex<Vec<Sender<DaemonEvent>>>,
}

/// Blocking IPC client connected to `sayad`.
#[derive(Clone)]
pub struct RemoteClient {
    inner: Arc<RemoteInner>,
}

impl RemoteClient {
    /// Connect, handshake, fetch status and start the event stream reader.
    pub fn open() -> Result<Self, PlatformError> {
        let endpoint = pipe::describe(PIPE_NAME);
        let mut conn = pipe::connect(PIPE_NAME).map_err(|err| {
            PlatformError::Other(format!(
                "не удалось подключиться к sayad ({endpoint}): {err}. Запустите sayad (systemctl --user start sayad или scripts/start-sayad.ps1)."
            ))
        })?;
        let hello = call_on(
            &mut conn,
            Request::Hello {
                version: IPC_PROTOCOL_VERSION,
            },
        )?;
        match hello {
            Response::Hello { .. } => {}
            Response::Error { message } => return Err(PlatformError::Other(message)),
            other => {
                return Err(PlatformError::Other(format!(
                    "unexpected sayad hello reply: {other:?}"
                )))
            }
        }
        let status = match call_on(&mut conn, Request::Status)? {
            Response::Status { status } => *status,
            Response::Error { message } => return Err(PlatformError::Other(message)),
            other => {
                return Err(PlatformError::Other(format!(
                    "unexpected sayad status reply: {other:?}"
                )))
            }
        };
        let inner = Arc::new(RemoteInner {
            conn: Mutex::new(conn),
            call_lock: Mutex::new(()),
            state: Mutex::new(status.state),
            settings: Mutex::new(*status.settings),
            ports: Mutex::new(
                status
                    .ports
                    .map(|p| TorPorts::new(p.socks, p.http, p.control)),
            ),
            subscribers: Mutex::new(Vec::new()),
        });
        let event_inner = Arc::clone(&inner);
        let _ = std::thread::Builder::new()
            .name("saya-ipc-events".to_owned())
            .spawn(move || {
                let mut events = None;
                for _ in 0..100 {
                    match pipe::connect(PIPE_EVENTS_NAME) {
                        Ok(conn) => {
                            events = Some(conn);
                            break;
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(20)),
                    }
                }
                let Some(mut reader) = events else {
                    return;
                };
                while let Ok(Some(response)) = read_frame::<_, Response>(&mut reader) {
                    let Response::Event { event } = response else {
                        continue;
                    };
                    match &*event {
                        DaemonEvent::StateChanged { state, .. } => {
                            *event_inner.state.lock().unwrap_or_else(|p| p.into_inner()) = *state;
                        }
                        DaemonEvent::Ports {
                            socks,
                            http,
                            control,
                            ..
                        } => {
                            *event_inner.ports.lock().unwrap_or_else(|p| p.into_inner()) =
                                Some(TorPorts::new(*socks, *http, *control));
                        }
                        _ => {}
                    }
                    let mut subscribers = event_inner
                        .subscribers
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    subscribers.retain(|tx| tx.send((*event).clone()).is_ok());
                }
            });
        Ok(Self { inner })
    }

    fn call(&self, request: Request) -> Result<Response, PlatformError> {
        let _guard = self
            .inner
            .call_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mut conn = self.inner.conn.lock().unwrap_or_else(|p| p.into_inner());
        call_on(&mut conn, request)
    }

    fn emit_error(&self, text: String) {
        let event = DaemonEvent::Log {
            level: LogLevel::Error,
            target: "saya_ipc".to_owned(),
            text,
        };
        let mut subscribers = self
            .inner
            .subscribers
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        subscribers.retain(|tx| tx.send(event.clone()).is_ok());
    }

    pub fn subscribe(&self) -> Receiver<DaemonEvent> {
        let (tx, rx) = mpsc::channel();
        let _ = tx.send(DaemonEvent::StateChanged {
            state: self.state(),
            message: String::new(),
            hints: Vec::new(),
        });
        self.inner
            .subscribers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(tx);
        rx
    }

    pub fn settings(&self) -> Settings {
        self.inner
            .settings
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn state(&self) -> DaemonState {
        *self.inner.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn ports(&self) -> Option<TorPorts> {
        *self.inner.ports.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn connect(&self, mode: Option<TorMode>) -> bool {
        match self.call(Request::Connect { tor_mode: mode }) {
            Ok(Response::Ok) => true,
            Ok(Response::Error { message }) => {
                self.emit_error(message);
                false
            }
            Ok(_) => false,
            Err(err) => {
                self.emit_error(err.to_string());
                false
            }
        }
    }

    pub fn disconnect(&self) {
        let _ = self.call(Request::Disconnect);
    }

    pub fn update_settings(&self, settings: Settings) -> Result<(), DaemonError> {
        match self.call(Request::UpdateSettings {
            settings: Box::new(settings.clone()),
        }) {
            Ok(Response::Ok) => {
                *self
                    .inner
                    .settings
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = settings;
                Ok(())
            }
            Ok(Response::Error { message }) => Err(DaemonError::Unsupported(message)),
            Ok(_) => Ok(()),
            Err(err) => Err(DaemonError::Unsupported(err.to_string())),
        }
    }

    pub fn refresh_ip(&self) -> bool {
        matches!(self.call(Request::RefreshIp), Ok(Response::Ok))
    }

    pub fn shutdown(&self, _timeout: Duration) {
        let _ = self.call(Request::Shutdown);
    }
}

fn call_on(conn: &mut IpcConnection, request: Request) -> Result<Response, PlatformError> {
    write_frame(conn, &request)
        .map_err(|err| PlatformError::Other(format!("IPC write failed: {err}")))?;
    match read_frame::<_, Response>(conn)
        .map_err(|err| PlatformError::Other(format!("IPC read failed: {err}")))?
    {
        Some(response) => Ok(response),
        None => Err(PlatformError::Other("sayad закрыл соединение".into())),
    }
}

/// Frontend handle that is either an in-process daemon or a `sayad` IPC client.
#[derive(Clone)]
pub enum DaemonClient {
    Local(Arc<SayaDaemon>),
    Remote(RemoteClient),
}

impl DaemonClient {
    pub fn local(paths: AppPaths, settings: Settings, auto_recover: bool) -> Self {
        Self::Local(Arc::new(SayaDaemon::with_platform_proxy_opts(
            paths,
            settings,
            auto_recover,
        )))
    }

    pub fn remote() -> Result<Self, PlatformError> {
        RemoteClient::open().map(Self::Remote)
    }

    pub fn subscribe(&self) -> Receiver<DaemonEvent> {
        match self {
            Self::Local(d) => d.subscribe(),
            Self::Remote(r) => r.subscribe(),
        }
    }

    pub fn settings(&self) -> Settings {
        match self {
            Self::Local(d) => d.settings(),
            Self::Remote(r) => r.settings(),
        }
    }

    pub fn state(&self) -> DaemonState {
        match self {
            Self::Local(d) => d.state(),
            Self::Remote(r) => r.state(),
        }
    }

    pub fn ports(&self) -> Option<TorPorts> {
        match self {
            Self::Local(d) => d.ports(),
            Self::Remote(r) => r.ports(),
        }
    }

    pub fn connect(&self, mode: Option<TorMode>) -> bool {
        match self {
            Self::Local(d) => d.connect(mode),
            Self::Remote(r) => r.connect(mode),
        }
    }

    pub fn disconnect(&self) {
        match self {
            Self::Local(d) => d.disconnect(),
            Self::Remote(r) => r.disconnect(),
        }
    }

    pub fn shutdown(&self, timeout: Duration) {
        match self {
            Self::Local(d) => d.shutdown(timeout),
            Self::Remote(r) => r.shutdown(timeout),
        }
    }

    pub fn refresh_ip(&self) -> bool {
        match self {
            Self::Local(d) => d.refresh_ip(),
            Self::Remote(r) => r.refresh_ip(),
        }
    }

    pub fn update_settings(&self, settings: Settings) -> Result<(), DaemonError> {
        match self {
            Self::Local(d) => d.update_settings(settings),
            Self::Remote(r) => r.update_settings(settings),
        }
    }
}
