//! Process and path helpers used by the Tor supervisor.
//!
//! Windows implementations use Toolhelp32 snapshots, `OpenProcess` and
//! `GetShortPathNameW`; Linux uses `/proc` and POSIX signals; other platforms
//! fall back to stubs.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A running Tor or `lyrebird` process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorProcess {
    pub pid: u32,
    pub ppid: u32,
    pub exe: String,
}

/// Convert an existing path to its Windows 8.3 short form.
///
/// Returns `None` when the path does not exist, 8.3 names are unavailable on
/// the volume or the platform is not Windows.
#[cfg(windows)]
pub fn short_path(path: &Path) -> Option<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut buf = vec![0u16; 32768];
    let len = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 || len as usize >= buf.len() {
        return None;
    }
    buf.truncate(len as usize);
    Some(PathBuf::from(std::ffi::OsString::from_wide(&buf)))
}

/// Non-Windows stub for [`short_path`].
#[cfg(not(windows))]
pub fn short_path(_path: &Path) -> Option<PathBuf> {
    None
}

/// Whether a process with `pid` is currently running.
///
/// The current process and PID 0 handling mirror the Python reference:
/// PID 0 is never alive; the current process is always alive.
#[cfg(windows)]
pub fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut code);
        CloseHandle(handle);
        ok != 0 && code == 259 // STILL_ACTIVE
    }
}

/// Non-Windows stub: checks `/proc/<pid>` when available.
#[cfg(not(windows))]
pub fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    Path::new("/proc").join(pid.to_string()).exists()
}

/// List running `tor.exe` and `lyrebird.exe` processes with their full paths.
#[cfg(windows)]
pub fn list_tor_processes() -> Vec<TorProcess> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut result = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot.is_null() || snapshot as isize == -1 {
            return result;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snapshot, &mut entry);
        while ok != 0 {
            let name = utf16_to_string(&entry.szExeFile);
            let lower = name.to_ascii_lowercase();
            if lower == "tor.exe" || lower == "lyrebird.exe" {
                let pid = entry.th32ProcessID;
                let ppid = entry.th32ParentProcessID;
                let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if !handle.is_null() {
                    let mut buf = vec![0u16; 32768];
                    let mut size = buf.len() as u32;
                    if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) != 0 {
                        buf.truncate(size as usize);
                        result.push(TorProcess {
                            pid,
                            ppid,
                            exe: String::from_utf16_lossy(&buf),
                        });
                    }
                    CloseHandle(handle);
                }
            }
            ok = Process32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
    }
    result
}

/// Linux: scan `/proc` for `tor`/`lyrebird` processes.
#[cfg(target_os = "linux")]
pub fn list_tor_processes() -> Vec<TorProcess> {
    crate::linux::scan_proc_tor_processes(Path::new("/proc"))
}

/// Non-Windows/non-Linux stub: no Tor process discovery yet.
#[cfg(all(not(windows), not(target_os = "linux")))]
pub fn list_tor_processes() -> Vec<TorProcess> {
    Vec::new()
}

#[cfg(windows)]
fn utf16_to_string(units: &[u16]) -> String {
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// Terminate a process by PID (not its children).
#[cfg(windows)]
pub fn terminate_process(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    if pid == 0 {
        return false;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            return false;
        }
        let ok = TerminateProcess(handle, 1);
        CloseHandle(handle);
        ok != 0
    }
}

/// Non-Windows/non-Unix stub for [`terminate_process`].
#[cfg(not(any(windows, unix)))]
pub fn terminate_process(_pid: u32) -> bool {
    false
}

/// Unix: send `SIGTERM` to one process.
#[cfg(unix)]
pub fn terminate_process(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // SAFETY: `kill(2)` with a positive PID targets a single process; no
    // pointers are involved.
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) == 0 }
}

/// Forcefully terminate a process and its whole process tree (`taskkill /F /T`).
#[cfg(windows)]
pub fn kill_process_tree(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let mut cmd = Command::new("taskkill");
    cmd.args(["/F", "/T", "/PID", &pid.to_string()]);
    configure_hidden(&mut cmd);
    cmd.status().map(|status| status.success()).unwrap_or(false)
}

/// Non-Windows/non-Unix stub for [`kill_process_tree`].
#[cfg(not(any(windows, unix)))]
pub fn kill_process_tree(_pid: u32) -> bool {
    false
}

/// Unix: `SIGKILL` the process and (on Linux) all of its descendants.
///
/// Descendants are read from `/proc/<pid>/stat` and signalled before their
/// parent; on other Unix systems only the process itself is killed.
#[cfg(unix)]
pub fn kill_process_tree(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    #[cfg(target_os = "linux")]
    let targets =
        crate::linux::collect_descendants(&crate::linux::scan_proc_table(Path::new("/proc")), pid);
    #[cfg(not(target_os = "linux"))]
    let targets = vec![pid];

    let mut killed_root = false;
    for target in targets.iter().rev() {
        // SAFETY: `kill(2)` with a positive PID; no pointers are involved.
        let rc = unsafe { libc::kill(*target as libc::pid_t, libc::SIGKILL) };
        if *target == pid {
            killed_root = rc == 0;
        }
    }
    killed_root
}

/// Hide the console window for a child process (`CREATE_NO_WINDOW` on Windows).
#[cfg(windows)]
pub fn configure_hidden(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

/// Non-Windows no-op for [`configure_hidden`].
#[cfg(not(windows))]
pub fn configure_hidden(_cmd: &mut Command) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_process_is_alive_and_zero_is_not() {
        assert!(process_alive(std::process::id()));
        assert!(!process_alive(0));
    }

    #[test]
    fn terminate_invalid_pid_fails() {
        assert!(!terminate_process(0));
    }

    #[test]
    fn hidden_command_builder_does_not_panic() {
        let mut cmd = Command::new("cmd");
        cmd.arg("/C").arg("exit 0");
        configure_hidden(&mut cmd);
    }

    #[test]
    fn listed_tor_processes_have_expected_names() {
        for proc in list_tor_processes() {
            let name = Path::new(&proc.exe)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            assert!(
                matches!(
                    name.as_str(),
                    "tor" | "tor.exe" | "lyrebird" | "lyrebird.exe"
                ),
                "unexpected process {}",
                proc.exe
            );
            assert_ne!(proc.pid, 0);
        }
    }

    #[cfg(windows)]
    #[test]
    fn short_path_resolves_existing_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("saya_short_path_test_file.txt");
        std::fs::write(&file, b"x").unwrap();
        let short = short_path(&file).expect("existing file has a short path");
        assert!(!short.as_os_str().is_empty());
    }
}
