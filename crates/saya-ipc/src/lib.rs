//! IPC protocol between the privileged `sayad` daemon and frontends (TUI/CLI/GUI).
//!
//! Frames are length-prefixed (u32 big-endian) UTF-8 JSON messages. The
//! transport (named pipe `\\.\pipe\saya-daemon` with current-user ACL) lives in
//! `saya-platform`; this crate is pure and platform-independent.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};

use saya_core::{DaemonEvent, DaemonState, Settings, TorMode, WorkMode};
use serde::{Deserialize, Serialize};

/// Protocol version.
pub const IPC_PROTOCOL_VERSION: u32 = 1;
/// Maximum accepted frame size (1 MiB).
pub const MAX_FRAME_SIZE: usize = 1024 * 1024;
/// Default Windows named pipe name (requests/responses).
pub const PIPE_NAME: &str = r"\\.\pipe\saya-daemon";
/// Event stream pipe name (server pushes `Response::Event` frames).
pub const PIPE_EVENTS_NAME: &str = r"\\.\pipe\saya-daemon-events";

/// Requests from a frontend to the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Handshake/version check.
    Hello { version: u32 },
    /// Health check.
    Ping,
    /// Current daemon status.
    Status,
    /// Start connecting with an optional Tor mode.
    Connect { tor_mode: Option<TorMode> },
    /// Re-run the exit-IP check.
    RefreshIp,
    /// Stop connecting and restore system state.
    Disconnect,
    /// Persist and apply settings.
    UpdateSettings { settings: Box<Settings> },
    /// Stop everything and exit the daemon.
    Shutdown,
}

/// Responses from the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    /// Version handshake reply.
    Hello { version: u32 },
    /// Pong reply.
    Pong,
    /// Status snapshot.
    Status { status: Box<StatusPayload> },
    /// Generic success reply.
    Ok,
    /// Error text (never contains secrets).
    Error { message: String },
    /// Daemon event pushed to subscribers.
    Event { event: Box<DaemonEvent> },
}

/// Allocated Tor ports in an IPC status snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcPorts {
    pub socks: u16,
    pub http: u16,
    pub control: u16,
}

/// Daemon status returned by [`Request::Status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusPayload {
    pub state: DaemonState,
    pub settings: Box<Settings>,
    pub ports: Option<IpcPorts>,
    pub tunnel_active: bool,
    pub inbound_active: bool,
    pub system_proxy_active: bool,
}

/// Convenience constructor for a status request.
pub fn status_request() -> Request {
    Request::Status
}

/// Convenience constructor for a work-mode change request.
pub fn set_work_mode_request(mut settings: Settings, mode: WorkMode) -> Request {
    settings.work_mode = mode;
    Request::UpdateSettings {
        settings: Box::new(settings),
    }
}

/// Write a length-prefixed JSON frame.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    let payload = serde_json::to_vec(value).map_err(|err| io::Error::other(err.to_string()))?;
    if payload.len() > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPC frame too large",
        ));
    }
    writer.write_all(&(payload.len() as u32).to_be_bytes())?;
    writer.write_all(&payload)?;
    // Do not call FlushFileBuffers on Windows pipes: it can block until the
    // peer consumes all bytes; pipe writes are already delivered immediately.
    Ok(())
}

/// Read one length-prefixed JSON frame; returns `None` on clean EOF.
pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> io::Result<Option<T>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid IPC frame length",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload)
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use saya_core::DaemonState;

    #[test]
    fn request_and_response_frames_roundtrip() {
        let mut buf = Vec::new();
        let request = Request::Connect {
            tor_mode: Some(TorMode::Obfs4),
        };
        write_frame(&mut buf, &request).unwrap();
        let decoded: Request = read_frame(&mut buf.as_slice()).unwrap().unwrap();
        assert_eq!(decoded, request);
        assert!(read_frame::<_, Request>(&mut [].as_slice())
            .unwrap()
            .is_none());

        let mut buf = Vec::new();
        let response = Response::Event {
            event: Box::new(DaemonEvent::StateChanged {
                state: DaemonState::Connected,
                message: "ok".into(),
                hints: vec![],
            }),
        };
        write_frame(&mut buf, &response).unwrap();
        let decoded: Response = read_frame(&mut buf.as_slice()).unwrap().unwrap();
        assert_eq!(decoded, response);
    }

    #[test]
    fn invalid_lengths_and_truncated_frames_are_rejected() {
        // Zero length.
        assert!(read_frame::<_, Request>(&mut [0u8; 4].as_slice()).is_err());
        // Too large.
        let mut huge = ((MAX_FRAME_SIZE + 1) as u32).to_be_bytes().to_vec();
        huge.extend_from_slice(b"{}");
        assert!(read_frame::<_, Request>(&mut huge.as_slice()).is_err());
        // Truncated payload.
        let mut short = 10u32.to_be_bytes().to_vec();
        short.extend_from_slice(b"{}");
        assert!(read_frame::<_, Request>(&mut short.as_slice()).is_err());
    }

    #[test]
    fn helpers_build_expected_messages() {
        assert_eq!(status_request(), Request::Status);
        let request = set_work_mode_request(Settings::default(), WorkMode::Tun);
        match request {
            Request::UpdateSettings { settings } => {
                assert_eq!(settings.work_mode, WorkMode::Tun)
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
