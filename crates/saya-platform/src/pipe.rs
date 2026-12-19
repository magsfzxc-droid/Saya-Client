//! Local IPC transport for the daemon.
//!
//! * Windows: named pipes (`\\.\pipe\saya-daemon`) created with a protected
//!   DACL (SYSTEM, Builtin Administrators and the owner).
//! * Unix: Unix-domain sockets in `$SAYA_SOCKET_DIR`, else
//!   `$XDG_RUNTIME_DIR/saya`, else `<tmp>/saya-<uid>`, with mode `0700` on the
//!   directory and `0600` on the socket; clients are checked via `SO_PEERCRED`.
//!
//! The stream is byte-oriented and can be wrapped with
//! `saya_ipc::{read_frame, write_frame}`.

use std::io::{self, Read, Write};

/// A connected IPC stream: a named pipe on Windows or a Unix-domain socket.
pub struct IpcConnection {
    #[cfg(windows)]
    file: std::fs::File,
    #[cfg(unix)]
    stream: std::os::unix::net::UnixStream,
}

/// Historical alias: on Windows the connection is a named pipe.
pub type NamedPipeConnection = IpcConnection;

/// Pure endpoint-name helper: the last path component without `.sock`.
///
/// `\\.\pipe\saya-daemon` → `saya-daemon`; `/run/user/1000/saya/x.sock` → `x`.
pub fn endpoint_stem(name: &str) -> &str {
    let base = name.rsplit(['\\', '/']).next().unwrap_or(name);
    base.strip_suffix(".sock").unwrap_or(base)
}

#[cfg(windows)]
impl Read for IpcConnection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

#[cfg(unix)]
impl Read for IpcConnection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

#[cfg(windows)]
impl Write for IpcConnection {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(unix)]
impl Write for IpcConnection {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(windows)]
impl IpcConnection {
    /// Duplicate the underlying handle for a second thread (e.g. event writer).
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
        })
    }
}

#[cfg(unix)]
impl IpcConnection {
    /// Duplicate the underlying socket for a second thread (e.g. event writer).
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            stream: self.stream.try_clone()?,
        })
    }
}

// ------------------------------------------------------------------ Windows

#[cfg(windows)]
mod win {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::io::{FromRawHandle, RawHandle};

    use windows_sys::Win32::Foundation::{LocalFree, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe,
    };

    use super::IpcConnection;

    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_UNLIMITED_INSTANCES: u32 = 255;
    const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)";

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Bind one server instance with a private DACL (blocks in `connect`).
    pub fn bind(name: &str) -> io::Result<IpcConnection> {
        let name_w = wide(name);
        let sddl_w = wide(SDDL);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: valid NUL-terminated SDDL; descriptor freed with LocalFree.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        // SAFETY: valid arguments, SDDL-created descriptor lives until LocalFree.
        let handle: HANDLE = unsafe {
            CreateNamedPipeW(
                name_w.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &sa,
            )
        };
        unsafe { LocalFree(sd) };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: synchronous server handle; waits for a client.
        let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
        if connected == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(535) {
                // ERROR_PIPE_CONNECTED means the client connected already.
                unsafe { DisconnectNamedPipe(handle) };
                return Err(err);
            }
        }
        // SAFETY: handle ownership transferred to File, closed on drop.
        let file = unsafe { File::from_raw_handle(handle as RawHandle) };
        Ok(IpcConnection { file })
    }

    /// Connect a client to an existing server pipe.
    pub fn connect(name: &str) -> io::Result<IpcConnection> {
        let file = OpenOptions::new().read(true).write(true).open(name)?;
        Ok(IpcConnection { file })
    }

    /// Basic client validation: resolve the client PID and reject system
    /// processes. Cross-session isolation is enforced by the pipe DACL
    /// (`SY/BA/OW`) so only the owner's logon session can open the pipe.
    pub fn verify_client_same_session(conn: &IpcConnection) -> io::Result<bool> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;

        let mut pid: u32 = 0;
        // SAFETY: valid connected pipe handle and pointer to u32 PID.
        let ok = unsafe {
            GetNamedPipeClientProcessId(
                conn.file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE,
                &mut pid,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pid > 4 && crate::process::process_alive(pid))
    }
}

#[cfg(windows)]
pub use win::{bind, connect, verify_client_same_session};

/// Blocking accept helper for a server loop.
#[cfg(windows)]
pub fn accept(name: &str) -> io::Result<IpcConnection> {
    bind(name)
}

/// Human-readable endpoint for logs/errors (`\\.\pipe\saya-daemon` on Windows).
#[cfg(windows)]
pub fn describe(name: &str) -> String {
    name.to_owned()
}

// --------------------------------------------------------------------- Unix

#[cfg(unix)]
mod unix {
    use std::collections::HashMap;
    use std::fs;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, OnceLock};

    use super::{endpoint_stem, IpcConnection};

    /// Environment variable overriding the directory that holds the sockets.
    pub const SOCKET_DIR_ENV: &str = "SAYA_SOCKET_DIR";
    /// Environment variable allowing one non-root UID to talk to a root daemon.
    pub const ALLOW_UID_ENV: &str = "SAYA_ALLOW_UID";

    /// Directory holding the daemon sockets: `$SAYA_SOCKET_DIR`, else
    /// `$XDG_RUNTIME_DIR/saya`, else `<tmp>/saya-<uid>`.
    pub fn socket_dir() -> PathBuf {
        if let Some(dir) = std::env::var_os(SOCKET_DIR_ENV) {
            if !dir.is_empty() {
                return PathBuf::from(dir);
            }
        }
        if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
            if !runtime.is_empty() {
                return PathBuf::from(runtime).join("saya");
            }
        }
        // SAFETY: `geteuid` cannot fail and touches no memory.
        let uid = unsafe { libc::geteuid() };
        std::env::temp_dir().join(format!("saya-{uid}"))
    }

    /// Socket path for a logical endpoint name.
    pub fn socket_path(name: &str) -> PathBuf {
        socket_dir().join(format!("{}.sock", endpoint_stem(name)))
    }

    /// Pure part of [`allow_uid`]: only a root daemon can share its sockets
    /// with one non-root desktop user.
    pub fn allow_uid_for(euid: u32, raw: Option<&str>) -> Option<u32> {
        if euid != 0 {
            return None;
        }
        raw.and_then(|value| value.trim().parse::<u32>().ok())
    }

    fn allow_uid() -> Option<u32> {
        // SAFETY: `geteuid` cannot fail and touches no memory.
        let euid = unsafe { libc::geteuid() };
        allow_uid_for(euid, std::env::var(ALLOW_UID_ENV).ok().as_deref())
    }

    /// Mode of the directory holding the sockets: `0700` for a per-user
    /// daemon, `0711` for a root daemon sharing sockets with `SAYA_ALLOW_UID`
    /// (others may traverse by exact name, but cannot list or create files).
    pub fn socket_dir_mode(shared_with_uid: bool) -> u32 {
        if shared_with_uid {
            0o711
        } else {
            0o700
        }
    }

    fn ensure_dir(dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let mode = socket_dir_mode(allow_uid().is_some());
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode));
        Ok(())
    }

    /// Place the socket in the allowed user's name (mode stays `0600`) so the
    /// desktop user can connect to a root daemon over `SAYA_ALLOW_UID`.
    fn share_socket_with_allowed_uid(path: &Path) {
        if let Some(uid) = allow_uid() {
            let _ = std::os::unix::fs::chown(path, Some(uid), None);
        }
    }

    static LISTENERS: OnceLock<Mutex<HashMap<PathBuf, Arc<UnixListener>>>> = OnceLock::new();

    /// Return the process-wide listener bound to `path`, binding it on first
    /// use. A stale socket file left by a crashed daemon is replaced.
    fn listener_at(path: &Path) -> io::Result<Arc<UnixListener>> {
        let map = LISTENERS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut map = map.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(listener) = map.get(path) {
            return Ok(Arc::clone(listener));
        }
        if let Some(dir) = path.parent() {
            ensure_dir(dir)?;
        }
        // Remove only a stale socket file (never a regular file) so the
        // daemon can rebind after a crash.
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_socket() {
                let _ = fs::remove_file(path);
            }
        }
        let listener = UnixListener::bind(path)?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        share_socket_with_allowed_uid(path);
        let listener = Arc::new(listener);
        map.insert(path.to_owned(), Arc::clone(&listener));
        Ok(listener)
    }

    /// Accept one connection on the socket at `path` (testing helper).
    pub fn accept_at(path: &Path) -> io::Result<IpcConnection> {
        let listener = listener_at(path)?;
        let (stream, _) = listener.accept()?;
        Ok(IpcConnection { stream })
    }

    /// Connect to the socket at `path` (testing helper).
    pub fn connect_at(path: &Path) -> io::Result<IpcConnection> {
        Ok(IpcConnection {
            stream: UnixStream::connect(path)?,
        })
    }

    /// Bind/wait for one server connection (parity with Windows).
    pub fn bind(name: &str) -> io::Result<IpcConnection> {
        accept(name)
    }

    /// Wait for the next client on the listener for `name`.
    pub fn accept(name: &str) -> io::Result<IpcConnection> {
        accept_at(&socket_path(name))
    }

    /// Connect to the server listening for `name`.
    pub fn connect(name: &str) -> io::Result<IpcConnection> {
        connect_at(&socket_path(name))
    }

    /// Accept only clients running under the same effective UID (or under
    /// `SAYA_ALLOW_UID` when the daemon itself runs as root).
    pub fn verify_client_same_session(conn: &IpcConnection) -> io::Result<bool> {
        let cred = peer_cred(conn)?;
        if cred.pid <= 0 {
            return Ok(false);
        }
        // SAFETY: `geteuid` cannot fail and touches no memory.
        let me = unsafe { libc::geteuid() };
        if cred.uid == me {
            return Ok(true);
        }
        if me == 0 {
            let allowed = std::env::var(ALLOW_UID_ENV)
                .ok()
                .and_then(|value| value.parse::<u32>().ok());
            return Ok(allowed == Some(cred.uid));
        }
        Ok(false)
    }

    fn peer_cred(conn: &IpcConnection) -> io::Result<libc::ucred> {
        // SAFETY: plain-old-data struct, zeroed before the kernel fills it.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: valid socket fd and buffer; kernel writes at most `len` bytes.
        let rc = unsafe {
            libc::getsockopt(
                conn.stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cred)
    }
}

#[cfg(unix)]
pub use unix::{accept, bind, connect, socket_dir, socket_path, verify_client_same_session};

/// Human-readable endpoint for logs/errors (the socket path on Unix).
#[cfg(unix)]
pub fn describe(name: &str) -> String {
    socket_path(name).display().to_string()
}

// ----------------------------------------------------------- Other platforms

/// Non-Windows/non-Unix placeholder.
#[cfg(not(any(windows, unix)))]
pub fn bind(_name: &str) -> io::Result<IpcConnection> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "local IPC is not supported on this platform",
    ))
}

#[cfg(not(any(windows, unix)))]
pub fn connect(name: &str) -> io::Result<IpcConnection> {
    bind(name)
}

#[cfg(not(any(windows, unix)))]
pub fn accept(name: &str) -> io::Result<IpcConnection> {
    bind(name)
}

#[cfg(not(any(windows, unix)))]
pub fn verify_client_same_session(_conn: &IpcConnection) -> io::Result<bool> {
    Ok(false)
}

#[cfg(not(any(windows, unix)))]
pub fn describe(name: &str) -> String {
    name.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_stem_extracts_the_last_component() {
        assert_eq!(endpoint_stem(r"\\.\pipe\saya-daemon"), "saya-daemon");
        assert_eq!(endpoint_stem("/run/user/1000/saya/events.sock"), "events");
        assert_eq!(endpoint_stem("plain"), "plain");
        assert_eq!(endpoint_stem("saya-daemon.sock"), "saya-daemon");
    }

    #[cfg(unix)]
    mod unix_tests {
        use super::super::unix;
        use super::super::IpcConnection;
        use std::io::{Read, Write};
        use std::os::unix::fs::PermissionsExt;
        use std::path::Path;
        use std::time::Duration;

        fn connect_retry(path: &Path) -> IpcConnection {
            for _ in 0..200 {
                if let Ok(client) = unix::connect_at(path) {
                    return client;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("could not connect to {}", path.display());
        }

        #[test]
        fn unix_socket_roundtrip_and_peer_credential() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("saya-daemon.sock");
            let server_path = path.clone();
            let server = std::thread::spawn(move || {
                let mut conn = unix::accept_at(&server_path).unwrap();
                assert!(unix::verify_client_same_session(&conn).unwrap());
                let mut buf = [0u8; 4];
                conn.read_exact(&mut buf).unwrap();
                conn.write_all(&buf).unwrap();
                conn.flush().unwrap();
            });

            let mut client = connect_retry(&path);
            client.write_all(b"ping").unwrap();
            client.flush().unwrap();
            let mut reply = [0u8; 4];
            client.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"ping");
            server.join().unwrap();
        }

        #[test]
        fn socket_directory_and_file_are_private() {
            let dir = tempfile::tempdir().unwrap();
            let nested = dir.path().join("runtime");
            let path = nested.join("saya-daemon.sock");
            let server_path = path.clone();
            let server = std::thread::spawn(move || {
                let _conn = unix::accept_at(&server_path).unwrap();
            });
            let _client = connect_retry(&path);
            let dir_mode = std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            let sock_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(sock_mode, 0o600);
            server.join().unwrap();
        }

        #[test]
        fn stale_socket_is_replaced_and_regular_file_is_not_removed() {
            let dir = tempfile::tempdir().unwrap();
            let stale = dir.path().join("stale.sock");
            {
                let _listener = std::os::unix::net::UnixListener::bind(&stale).unwrap();
            }
            // The listener was dropped, leaving a stale socket inode behind.
            assert!(stale.exists());
            let server_path = stale.clone();
            let server = std::thread::spawn(move || {
                let _conn = unix::accept_at(&server_path).unwrap();
            });
            let _client = connect_retry(&stale);
            server.join().unwrap();

            let regular = dir.path().join("regular.sock");
            std::fs::write(&regular, b"keep me").unwrap();
            assert!(unix::accept_at(&regular).is_err());
            assert_eq!(std::fs::read(&regular).unwrap(), b"keep me");
        }

        #[test]
        fn root_only_socket_sharing_helpers() {
            assert_eq!(unix::allow_uid_for(1000, Some("1000")), None);
            assert_eq!(unix::allow_uid_for(0, Some(" 1000 ")), Some(1000));
            assert_eq!(unix::allow_uid_for(0, Some("bogus")), None);
            assert_eq!(unix::allow_uid_for(0, None), None);
            assert_eq!(unix::socket_dir_mode(false), 0o700);
            assert_eq!(unix::socket_dir_mode(true), 0o711);
        }
    }

    #[cfg(all(test, windows))]
    mod windows_tests {
        use super::super::{accept, bind, connect, verify_client_same_session};
        use std::io::{Read, Write};

        #[test]
        fn pipe_roundtrip_between_server_and_client() {
            let name = format!(r"\\.\pipe\saya-test-{}", std::process::id());
            let server_name = name.clone();
            let server_thread = std::thread::spawn(move || {
                let mut conn = bind(&server_name).unwrap();
                assert!(verify_client_same_session(&conn).unwrap());
                let mut writer = conn.try_clone().unwrap();
                let mut buf = [0u8; 4];
                conn.read_exact(&mut buf).unwrap();
                writer.write_all(&buf).unwrap();
                writer.flush().unwrap();
            });
            // Retry briefly until the server instance is created.
            let mut client = None;
            for _ in 0..100 {
                match connect(&name) {
                    Ok(c) => {
                        client = Some(c);
                        break;
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
                }
            }
            let mut client = client.expect("client connect");
            let mut client_writer = client.try_clone().unwrap();
            client_writer.write_all(b"ping").unwrap();
            client_writer.flush().unwrap();
            let mut reply = [0u8; 4];
            client.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"ping");
            server_thread.join().unwrap();
            // `accept` is equivalent to `bind` on Windows.
            let _ = accept;
        }
    }
}
