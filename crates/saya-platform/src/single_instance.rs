//! Single-instance lock (Windows named mutex `Local\SayaClientSingleInstance`).

use crate::error::PlatformError;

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

#[cfg(not(windows))]
pub struct SingleInstanceGuard;

#[cfg(not(windows))]
impl SingleInstanceGuard {
    /// Non-Windows stub (flock/Unix socket lock arrives with Linux port).
    pub fn acquire() -> Result<Self, PlatformError> {
        Ok(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_acquire_in_same_process_is_rejected() {
        let first = SingleInstanceGuard::acquire();
        #[cfg(windows)]
        {
            let first = first.expect("first instance lock");
            let second = SingleInstanceGuard::acquire();
            assert!(second.is_err());
            drop(first);
            assert!(SingleInstanceGuard::acquire().is_ok());
        }
        #[cfg(not(windows))]
        {
            assert!(first.is_ok());
        }
    }
}
