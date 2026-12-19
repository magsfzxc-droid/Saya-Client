//! Single-instance lock: Windows named mutex `Local\SayaClientSingleInstance`
//! or a `flock`-locked file in the per-user runtime directory on Unix.

use crate::error::PlatformError;

#[cfg(windows)]
const MUTEX_NAME: &str = "Local\\SayaClientSingleInstance";

#[cfg(windows)]
pub struct SingleInstanceGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl SingleInstanceGuard {
    /// Acquire the lock; fails when another Saya instance is already running.
    pub fn acquire() -> Result<Self, PlatformError> {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateMutexW;

        let name: Vec<u16> = MUTEX_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: valid NUL-terminated wide string, default security attrs.
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(PlatformError::Other(format!(
                "single-instance mutex failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if already {
            unsafe { CloseHandle(handle) };
            return Err(PlatformError::Other(
                "другой экземпляр Saya уже запущен".into(),
            ));
        }
        Ok(Self { handle })
    }
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

#[cfg(unix)]
pub struct SingleInstanceGuard {
    file: std::fs::File,
}

#[cfg(unix)]
impl SingleInstanceGuard {
    /// Acquire the lock; fails when another Saya instance is already running.
    ///
    /// The lock file lives in the same private per-user directory as the IPC
    /// sockets (`<socket_dir>/single-instance.lock`).
    pub fn acquire() -> Result<Self, PlatformError> {
        use std::fs::{self, OpenOptions};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::pipe::socket_dir();
        fs::create_dir_all(&dir).map_err(|err| {
            PlatformError::Other(format!(
                "не удалось создать каталог {}: {err}",
                dir.display()
            ))
        })?;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        let path = dir.join("single-instance.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|err| {
                PlatformError::Other(format!(
                    "не удалось открыть lock-файл {}: {err}",
                    path.display()
                ))
            })?;
        // SAFETY: valid open file descriptor, LOCK_NB so we never block.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Err(PlatformError::Other(
                    "другой экземпляр Saya уже запущен".into(),
                ));
            }
            return Err(PlatformError::Other(format!(
                "single-instance lock failed: {err}"
            )));
        }
        Ok(Self { file })
    }
}

#[cfg(unix)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: valid descriptor; closing the file on drop also releases the
        // lock, this just releases it a little earlier.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Non-Windows/non-Unix stub.
#[cfg(not(any(windows, unix)))]
pub struct SingleInstanceGuard;

#[cfg(not(any(windows, unix)))]
impl SingleInstanceGuard {
    /// Placeholder on platforms without a lock implementation.
    pub fn acquire() -> Result<Self, PlatformError> {
        Ok(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_acquire_in_same_process_is_rejected() {
        let first = SingleInstanceGuard::acquire().expect("first instance lock");
        let second = SingleInstanceGuard::acquire();
        assert!(second.is_err());
        drop(first);
        assert!(SingleInstanceGuard::acquire().is_ok());
    }
}
