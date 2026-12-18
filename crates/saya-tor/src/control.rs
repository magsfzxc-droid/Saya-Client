//! Minimal Tor ControlPort client: reply framing, cookie authentication and
//! query/shutdown helpers.
//!
//! Only the small subset needed by the supervisor is implemented: reading a
//! single (possibly multi-line) reply, `AUTHENTICATE <hex>`, arbitrary
//! `GETINFO` queries and `SIGNAL SHUTDOWN`.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

/// Maximum accumulated reply size before giving up (256 KiB).
pub const MAX_REPLY_BYTES: usize = 256 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

/// Whether `line` is a final ControlPort reply line: three ASCII digits
/// followed by a space (`250 OK`) or a `+` data block marker.
fn is_final_line(line: &[u8]) -> bool {
    line.len() >= 4 && line[..3].iter().all(u8::is_ascii_digit) && matches!(line[3], b' ' | b'+')
}

fn contains_final_line(data: &[u8]) -> bool {
    let mut start = 0;
    while start < data.len() {
        let Some(offset) = data[start..]
            .windows(2)
            .position(|window| window == b"\r\n")
        else {
            break;
        };
        let line = &data[start..start + offset];
        if is_final_line(line) {
            return true;
        }
        start += offset + 2;
    }
    false
}

/// Read one complete (possibly multi-line) ControlPort reply.
///
/// Mirrors the Python `_recv_reply`: chunks are appended until a complete line
/// ending with `\r\n` starts with three digits and a space or `+`, EOF is
/// reached, or the accumulated data exceeds [`MAX_REPLY_BYTES`]. The result is
/// decoded as UTF-8 with lossy replacement.
pub fn recv_reply<R: Read + ?Sized>(reader: &mut R) -> io::Result<String> {
    let mut data: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            return Ok(String::from_utf8_lossy(&data).into_owned());
        }
        data.extend_from_slice(&buf[..read]);
        if contains_final_line(&data) {
            return Ok(String::from_utf8_lossy(&data).into_owned());
        }
        if data.len() > MAX_REPLY_BYTES {
            return Ok(String::from_utf8_lossy(&data).into_owned());
        }
    }
}

/// Connect to `127.0.0.1:<control_port>` and authenticate with the cookie in
/// `cookie_path`.
///
/// Returns the authenticated stream only when the cookie file exists and Tor
/// answers `250...`. Any failure closes the socket and yields `None`.
pub fn authenticate_control(control_port: u16, cookie_path: &Path) -> Option<TcpStream> {
    if control_port == 0 || !cookie_path.is_file() {
        return None;
    }
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, control_port));
    let mut stream = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT).ok()?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).ok()?;
    let cookie = fs::read(cookie_path).ok()?;
    // The hex string must be sent without quotes: quoted, Tor treats it as a
    // plain string instead of a hex cookie.
    let request = format!("AUTHENTICATE {}\r\n", hex::encode(cookie));
    stream.write_all(request.as_bytes()).ok()?;
    let reply = recv_reply(&mut stream).ok()?;
    if reply.starts_with("250") {
        Some(stream)
    } else {
        None
    }
}

/// Send `command` and return the ControlPort reply.
pub fn control_query(stream: &mut TcpStream, command: &str) -> io::Result<String> {
    stream.write_all(format!("{command}\r\n").as_bytes())?;
    recv_reply(stream)
}

/// Best-effort `SIGNAL SHUTDOWN` followed by reading the reply with a 1-second
/// timeout. Errors are intentionally ignored.
pub fn signal_shutdown(stream: &mut TcpStream) {
    let _ = stream.write_all(b"SIGNAL SHUTDOWN\r\n");
    let _ = stream.set_read_timeout(Some(SHUTDOWN_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SHUTDOWN_TIMEOUT));
    let _ = recv_reply(stream);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    struct ChunkReader {
        chunks: VecDeque<Vec<u8>>,
    }

    impl ChunkReader {
        fn new(chunks: &[&[u8]]) -> Self {
            Self {
                chunks: chunks.iter().map(|chunk| chunk.to_vec()).collect(),
            }
        }
    }

    impl Read for ChunkReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let Some(chunk) = self.chunks.pop_front() else {
                return Ok(0);
            };
            let count = chunk.len().min(buf.len());
            buf[..count].copy_from_slice(&chunk[..count]);
            Ok(count)
        }
    }

    #[test]
    fn recv_reply_returns_single_line() {
        let mut reader = ChunkReader::new(&[b"250 OK\r\n"]);
        assert_eq!(recv_reply(&mut reader).unwrap(), "250 OK\r\n");
    }

    #[test]
    fn recv_reply_waits_for_final_line_across_chunks() {
        let mut reader = ChunkReader::new(&[
            b"250-status/bootstrap-phase=",
            b"NOTICE BOOTSTRAP PROGRESS=45\r\n250 OK\r\n",
        ]);
        let reply = recv_reply(&mut reader).unwrap();
        assert!(reply.starts_with("250-"));
        assert!(reply.ends_with("250 OK\r\n"));
    }

    #[test]
    fn recv_reply_handles_data_block_plus_lines() {
        let mut reader = ChunkReader::new(&[b"250+foo=\r\nline one\r\n.\r\n250 OK\r\n"]);
        let reply = recv_reply(&mut reader).unwrap();
        assert!(reply.contains("+foo="));
        // The first `250+` line is already final, matching the Python reader.
        let mut reader = ChunkReader::new(&[b"250+foo=\r\n"]);
        assert_eq!(recv_reply(&mut reader).unwrap(), "250+foo=\r\n");
    }

    #[test]
    fn recv_reply_returns_partial_data_on_eof() {
        let mut reader = ChunkReader::new(&[b"250-partial"]);
        assert_eq!(recv_reply(&mut reader).unwrap(), "250-partial");
    }

    #[test]
    fn recv_reply_decodes_invalid_utf8_lossily() {
        let mut reader = ChunkReader::new(&[b"250 \xff\xfe\r\n"]);
        let reply = recv_reply(&mut reader).unwrap();
        assert!(reply.starts_with("250 "));
        assert!(reply.contains('\u{fffd}'));
    }

    #[test]
    fn recv_reply_stops_after_size_limit() {
        let big = vec![b'x'; 4096];
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        for _ in 0..70 {
            chunks.push(big.clone());
        }
        let mut reader = ChunkReader {
            chunks: chunks.into(),
        };
        let reply = recv_reply(&mut reader).unwrap();
        assert!(reply.len() > MAX_REPLY_BYTES);
    }

    fn spawn_control_server(
        reply: &'static str,
    ) -> (u16, mpsc::Receiver<String>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut line = Vec::new();
                let mut byte = [0u8; 1];
                while stream.read(&mut byte).unwrap_or(0) == 1 {
                    line.push(byte[0]);
                    if line.ends_with(b"\r\n") {
                        break;
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&line).into_owned());
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        (port, rx, handle)
    }

    #[test]
    fn authenticate_sends_hex_cookie_and_accepts_250() {
        let dir = tempfile::tempdir().unwrap();
        let cookie_path = dir.path().join("control_auth_cookie");
        fs::write(&cookie_path, [0x01, 0xab, 0xff]).unwrap();
        let (port, rx, handle) = spawn_control_server("250 OK\r\n");
        let stream = authenticate_control(port, &cookie_path);
        assert!(stream.is_some());
        assert_eq!(rx.recv().unwrap(), "AUTHENTICATE 01abff\r\n");
        handle.join().unwrap();
    }

    #[test]
    fn authenticate_rejects_missing_cookie() {
        let dir = tempfile::tempdir().unwrap();
        let cookie_path = dir.path().join("control_auth_cookie");
        // No server is needed: a missing cookie short-circuits before connect.
        assert!(authenticate_control(1, &cookie_path).is_none());
    }

    #[test]
    fn authenticate_rejects_non_250_reply() {
        let dir = tempfile::tempdir().unwrap();
        let cookie_path = dir.path().join("control_auth_cookie");
        fs::write(&cookie_path, b"cookie").unwrap();
        let (port, rx, handle) = spawn_control_server("515 Bad authentication\r\n");
        assert!(authenticate_control(port, &cookie_path).is_none());
        assert_eq!(
            rx.recv().unwrap(),
            format!("AUTHENTICATE {}\r\n", hex::encode(b"cookie"))
        );
        handle.join().unwrap();
    }

    #[test]
    fn authenticate_accepts_cookie_with_250() {
        let dir = tempfile::tempdir().unwrap();
        let cookie_path = dir.path().join("control_auth_cookie");
        fs::write(&cookie_path, b"secret").unwrap();
        let (port, rx, handle) = spawn_control_server("250 OK\r\n");
        let stream = authenticate_control(port, &cookie_path);
        assert!(stream.is_some());
        assert_eq!(
            rx.recv().unwrap(),
            format!("AUTHENTICATE {}\r\n", hex::encode(b"secret"))
        );
        handle.join().unwrap();
    }

    #[test]
    fn control_query_and_shutdown_on_live_stream() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 256];
            let n = stream.read(&mut buf).unwrap();
            tx.send(String::from_utf8_lossy(&buf[..n]).into_owned())
                .unwrap();
            stream
                .write_all(b"250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=12 TAG=conn\r\n250 OK\r\n")
                .unwrap();
            let n = stream.read(&mut buf).unwrap();
            tx.send(String::from_utf8_lossy(&buf[..n]).into_owned())
                .unwrap();
            stream.write_all(b"250 OK\r\n").unwrap();
        });
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let reply = control_query(&mut client, "GETINFO status/bootstrap-phase").unwrap();
        assert!(reply.contains("PROGRESS=12"));
        assert_eq!(rx.recv().unwrap(), "GETINFO status/bootstrap-phase\r\n");
        signal_shutdown(&mut client);
        assert_eq!(rx.recv().unwrap(), "SIGNAL SHUTDOWN\r\n");
        server.join().unwrap();
    }
}
