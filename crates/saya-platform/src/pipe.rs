//! Windows named-pipe transport for daemon IPC (`\\.\pipe\saya-daemon`).
//!
//! Server pipes are created with a protected DACL: only SYSTEM, Builtin
//! Administrators and the owner (current user) get full access. The stream is
//! byte-oriented and can be wrapped with `saya_ipc::{read_frame, write_frame}`.

use std::io::{self, Read, Write};

/// A connected named-pipe stream.
pub struct NamedPipeConnection {
    #[cfg(windows)]
    file: std::fs::File,
}

#[cfg(windows)]
impl Read for NamedPipeConnection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

#[cfg(windows)]
impl Write for NamedPipeConnection {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(windows)]
impl NamedPipeConnection {
    /// Duplicate the underlying handle for a second thread (e.g. event writer).
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
        })
    }
}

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

    use super::NamedPipeConnection;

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
    pub fn bind(name: &str) -> io::Result<NamedPipeConnection> {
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
        Ok(NamedPipeConnection { file })
    }

    /// Connect a client to an existing server pipe.
    pub fn connect(name: &str) -> io::Result<NamedPipeConnection> {
        let file = OpenOptions::new().read(true).write(true).open(name)?;
        Ok(NamedPipeConnection { file })
    }

    /// Basic client validation: resolve the client PID and reject system
    /// processes. Cross-session isolation is enforced by the pipe DACL
    /// (`SY/BA/OW`) so only the owner's logon session can open the pipe.
    pub fn verify_client_same_session(conn: &NamedPipeConnection) -> io::Result<bool> {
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
pub fn accept(name: &str) -> io::Result<NamedPipeConnection> {
    bind(name)
}

/// Non-Windows placeholder (Unix socket transport arrives with the Linux port).
#[cfg(not(windows))]
pub fn bind(_name: &str) -> io::Result<NamedPipeConnection> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "named pipes are Windows-only",
    ))
}

#[cfg(not(windows))]
pub fn connect(_name: &str) -> io::Result<NamedPipeConnection> {
    bind(_name)
}

/// Non-Windows placeholder.
#[cfg(not(windows))]
pub fn accept(name: &str) -> io::Result<NamedPipeConnection> {
    bind(name)
}

/// Non-Windows placeholder.
#[cfg(not(windows))]
pub fn verify_client_same_session(_conn: &NamedPipeConnection) -> io::Result<bool> {
    Ok(false)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn pipe_roundtrip_between_server_and_client() {
        let name = format!(r"\\.\pipe\saya-test-{}", std::process::id());
        let server_thread = std::thread::spawn({
            let name = name.clone();
            move || {
                let mut conn = bind(&name).unwrap();
                assert!(verify_client_same_session(&conn).unwrap());
                let mut writer = conn.try_clone().unwrap();
                let mut buf = [0u8; 4];
                conn.read_exact(&mut buf).unwrap();
                writer.write_all(&buf).unwrap();
                writer.flush().unwrap();
            }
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
    }
}
