//! PID file of the running Tor process and cleanup of stale Tor/lyrebird
//! processes left over from a previous run.
//!
//! The selection rules are deliberately conservative: only the process from
//! our own PID file (when its executable matches) and orphaned
//! `tor`/`lyrebird` (`tor.exe`/`lyrebird.exe` on Windows) processes from the
//! managed `bin` directory are treated as stale. Tor Browser and active
//! instances of another Saya process are never touched.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use saya_core::AppPaths;
use saya_platform::{list_tor_processes, process_alive, terminate_process, TorProcess};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bundle::{absolute_lexical, LYREBIRD_EXE_FILE, TOR_EXE_FILE};

/// Record stored in `state/tor.pid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorPidInfo {
    /// PID of the spawned Tor process.
    pub pid: u32,
    /// PID of the managing Saya process that spawned Tor.
    #[serde(default)]
    pub owner_pid: Option<u32>,
    /// Expected full path of the Tor executable.
    #[serde(default)]
    pub tor_exe: String,
    /// Expected full path of `lyrebird` (empty when unknown).
    #[serde(default)]
    pub lyrebird_exe: String,
}

/// Atomically write `state/tor.pid`. Errors are swallowed, like the Python
/// reference (a missing PID file only weakens stale-process cleanup).
pub fn save_tor_pid(
    paths: &AppPaths,
    pid: u32,
    tor_exe: &Path,
    lyrebird_exe: Option<&Path>,
    owner_pid: Option<u32>,
) {
    let payload = TorPidInfo {
        pid,
        owner_pid: Some(owner_pid.unwrap_or_else(std::process::id)),
        tor_exe: tor_exe.to_string_lossy().into_owned(),
        lyrebird_exe: lyrebird_exe
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default(),
    };
    let result = (|| -> std::io::Result<()> {
        fs::create_dir_all(paths.state_dir())?;
        let text = serde_json::to_string(&payload)?;
        let target = paths.tor_pid_file();
        let tmp = target.with_extension("tmp");
        fs::write(&tmp, text.as_bytes())?;
        fs::rename(&tmp, &target)?;
        Ok(())
    })();
    let _ = result;
}

/// Convert a loose JSON value to a Python-like string (`None`/falsy -> empty).
fn python_string(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(false)) => String::new(),
        Some(Value::Bool(true)) => "True".to_owned(),
        Some(Value::Number(number)) => {
            if number.as_f64() == Some(0.0) {
                String::new()
            } else {
                number.to_string()
            }
        }
        Some(other) => other.to_string(),
    }
}

/// Read `state/tor.pid`. Returns `None` when the file is missing, unreadable,
/// malformed or does not contain a positive integer `pid`.
pub fn load_tor_pid(paths: &AppPaths) -> Option<TorPidInfo> {
    let raw = fs::read_to_string(paths.tor_pid_file()).ok()?;
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let data: Value = serde_json::from_str(raw).ok()?;
    let obj = data.as_object()?;

    let pid_value = obj.get("pid")?;
    let pid_u64 = pid_value.as_u64()?;
    if pid_u64 == 0 || pid_u64 > u32::MAX as u64 {
        return None;
    }
    // `as_u64` rejects floats, booleans, negatives and strings.
    let pid = pid_u64 as u32;

    let owner_pid = match obj.get("owner_pid") {
        Some(Value::Number(number)) => number
            .as_u64()
            .filter(|value| *value <= u32::MAX as u64)
            .map(|value| value as u32),
        _ => None,
    };

    Some(TorPidInfo {
        pid,
        owner_pid,
        tor_exe: python_string(obj.get("tor_exe")),
        lyrebird_exe: python_string(obj.get("lyrebird_exe")),
    })
}

/// Remove `state/tor.pid`. When `pid` is given, the file is only removed if it
/// is missing or records the same PID.
pub fn clear_tor_pid(paths: &AppPaths, pid: Option<u32>) {
    if let Some(pid) = pid {
        if let Some(info) = load_tor_pid(paths) {
            if info.pid != pid {
                return;
            }
        }
    }
    let _ = fs::remove_file(paths.tor_pid_file());
}

/// Normalize a path for process comparisons.
///
/// On Windows this mirrors `os.path.normcase(os.path.normpath(os.path.abspath))`:
/// absolute, lexically normalized, forward slashes converted to backslashes
/// and all characters lowercased. On other platforms only lexical
/// normalization is performed.
pub fn norm_win_path(value: &Path) -> String {
    let text = absolute_lexical(value).to_string_lossy().into_owned();
    #[cfg(windows)]
    let text = text.replace('/', "\\").to_lowercase();
    text
}

fn path_basename(normalized: &str) -> String {
    normalized
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(normalized)
        .to_owned()
}

/// Choose PIDs of stale Tor/`lyrebird` processes without touching active
/// instances.
///
/// `processes` is the snapshot from [`list_tor_processes`]. Selected are:
/// 1. the process from the PID file when its executable matches the expected
///    set and the previous owner process (the Saya app that spawned it) is no
///    longer alive;
/// 2. orphaned Tor/`lyrebird` processes under `managed_bin` whose parent has
///    exited or is itself a selected stale process.
///
/// An active Tor of another running Saya instance is protected by the
/// `owner_alive` check and by the live-parent check.
#[allow(clippy::too_many_arguments)]
pub fn select_stale_pids(
    pid_info: Option<&TorPidInfo>,
    managed_bin: Option<&Path>,
    processes: &[TorProcess],
    expected_tor: Option<&Path>,
    expected_lyre: Option<&Path>,
    current_pid: Option<u32>,
    owner_alive: bool,
    pid_alive: Option<&dyn Fn(u32) -> bool>,
) -> Vec<u32> {
    let default_alive: &dyn Fn(u32) -> bool = &process_alive;
    let alive = pid_alive.unwrap_or(default_alive);
    let me = current_pid.unwrap_or_else(std::process::id);

    let info = pid_info;
    let file_pid = info.map(|value| value.pid);
    let owner_pid = info.and_then(|value| value.owner_pid);

    let mut expected: HashSet<String> = HashSet::new();
    let info_tor = info.map(|value| value.tor_exe.as_str()).unwrap_or("");
    let info_lyre = info.map(|value| value.lyrebird_exe.as_str()).unwrap_or("");
    for value in [info_tor, info_lyre] {
        if !value.is_empty() {
            expected.insert(norm_win_path(Path::new(value)));
        }
    }
    for value in [expected_tor, expected_lyre].into_iter().flatten() {
        if !value.as_os_str().is_empty() {
            expected.insert(norm_win_path(value));
        }
    }

    let mut by_pid: HashMap<u32, &TorProcess> = HashMap::new();
    for process in processes {
        by_pid.insert(process.pid, process);
    }

    let managed_prefix = managed_bin
        .map(norm_win_path)
        .map(|text| {
            let mut prefix = text.trim_end_matches(['/', '\\']).to_owned();
            prefix.push(std::path::MAIN_SEPARATOR);
            prefix
        })
        .unwrap_or_default();

    let owner_active = owner_alive && owner_pid.is_some_and(|owner| owner != me);

    let mut selected: Vec<u32> = Vec::new();

    // 1. The process recorded in the PID file of a previous run.
    if let Some(file_pid) = file_pid {
        if file_pid != me {
            if let Some(process) = by_pid.get(&file_pid) {
                let exe_norm = norm_win_path(Path::new(&process.exe));
                let matches = expected.is_empty() || expected.contains(&exe_norm);
                if matches && !owner_active {
                    selected.push(file_pid);
                }
            }
        }
    }

    // 2. Orphaned processes from our managed `bin` directory.
    if !managed_prefix.is_empty() {
        let is_managed = |exe: &str| -> Option<&'static str> {
            let normalized = norm_win_path(Path::new(exe));
            if !normalized.starts_with(&managed_prefix) {
                return None;
            }
            let base = path_basename(&normalized);
            if base.eq_ignore_ascii_case(TOR_EXE_FILE) {
                Some(TOR_EXE_FILE)
            } else if base.eq_ignore_ascii_case(LYREBIRD_EXE_FILE) {
                Some(LYREBIRD_EXE_FILE)
            } else {
                None
            }
        };

        // Tor first, then lyrebird so that parents are known.
        for want_tor in [true, false] {
            for process in processes {
                let pid = process.pid;
                let ppid = process.ppid;
                if pid == 0 || pid == me || selected.contains(&pid) {
                    continue;
                }
                let Some(base) = is_managed(&process.exe) else {
                    continue;
                };
                if want_tor && base != TOR_EXE_FILE {
                    continue;
                }
                if !want_tor && base != LYREBIRD_EXE_FILE {
                    continue;
                }
                // Active instance recorded in the PID file with a live owner.
                if file_pid == Some(pid)
                    && owner_alive
                    && owner_pid.is_some_and(|owner| owner != me)
                {
                    continue;
                }
                if selected.contains(&ppid) {
                    selected.push(pid);
                } else if ppid != 0 && by_pid.contains_key(&ppid) {
                    // Parent is another tor/lyrebird: live and not selected
                    // means it is an active Tor instance.
                    continue;
                } else if base == LYREBIRD_EXE_FILE {
                    // Parent tor already exited — this is an orphan.
                    selected.push(pid);
                } else if ppid != 0 && alive(ppid) {
                    // Parent (Saya/python) is still alive: likely another
                    // running instance.
                    continue;
                } else {
                    selected.push(pid);
                }
            }
        }
    }

    let mut seen = HashSet::new();
    selected.retain(|pid| seen.insert(*pid));
    selected
}

/// Stop stale Tor/lyrebird processes from previous runs.
///
/// Returns the PIDs that were stopped (or had already exited). When a PID file
/// existed and every selected PID is resolved, the PID file is removed.
pub fn cleanup_stale_processes(
    paths: &AppPaths,
    expected_tor: Option<&Path>,
    expected_lyre: Option<&Path>,
    process_lister: Option<&dyn Fn() -> Vec<TorProcess>>,
    killer: Option<&dyn Fn(u32) -> bool>,
    pid_alive: Option<&dyn Fn(u32) -> bool>,
) -> Vec<u32> {
    let info = load_tor_pid(paths);
    let default_alive: &dyn Fn(u32) -> bool = &process_alive;
    let alive = pid_alive.unwrap_or(default_alive);
    let me = std::process::id();

    let mut owner_alive = false;
    if let Some(owner) = info.as_ref().and_then(|value| value.owner_pid) {
        if owner != 0 && owner != me {
            owner_alive = alive(owner);
        }
    }

    let processes = match process_lister {
        Some(lister) => {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(lister)).unwrap_or_default()
        }
        None => list_tor_processes(),
    };

    let pids = select_stale_pids(
        info.as_ref(),
        Some(&paths.bin_dir()),
        &processes,
        expected_tor,
        expected_lyre,
        Some(me),
        owner_alive,
        Some(alive),
    );

    let default_killer: &dyn Fn(u32) -> bool = &terminate_process;
    let kill = killer.unwrap_or(default_killer);

    let mut resolved: Vec<u32> = Vec::new();
    for pid in &pids {
        let mut ok =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| kill(*pid))).unwrap_or(false);
        if !ok {
            ok = !alive(*pid);
        }
        if ok {
            resolved.push(*pid);
        }
    }

    let unresolved: Vec<u32> = pids
        .iter()
        .copied()
        .filter(|pid| !resolved.contains(pid))
        .collect();
    if info.is_some() && unresolved.is_empty() {
        clear_tor_pid(paths, None);
    }
    resolved
}

/// Convenience helper to build the PID-file path (kept for tests/tools).
pub fn tor_pid_path(paths: &AppPaths) -> PathBuf {
    paths.tor_pid_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_paths() -> (tempfile::TempDir, AppPaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(dir.path().join("home"));
        (dir, paths)
    }

    fn sample_paths(paths: &AppPaths) -> (PathBuf, PathBuf) {
        let tor = paths
            .bin_dir()
            .join("tor-16.0.4")
            .join("tor")
            .join(TOR_EXE_FILE);
        let lyre = paths
            .bin_dir()
            .join("tor-16.0.4")
            .join("tor")
            .join("pluggable_transports")
            .join(LYREBIRD_EXE_FILE);
        (tor, lyre)
    }

    fn proc(pid: u32, ppid: u32, exe: &Path) -> TorProcess {
        TorProcess {
            pid,
            ppid,
            exe: exe.to_string_lossy().into_owned(),
        }
    }

    #[test]
    fn pid_file_roundtrip_and_pid_checked_removal() {
        let (_dir, paths) = temp_paths();
        let (tor_exe, lyre) = sample_paths(&paths);
        save_tor_pid(&paths, 1234, &tor_exe, Some(&lyre), None);
        let info = load_tor_pid(&paths).expect("pid file must load");
        assert_eq!(info.pid, 1234);
        assert_eq!(info.owner_pid, Some(std::process::id()));
        assert_eq!(info.tor_exe, tor_exe.to_string_lossy());
        assert_eq!(info.lyrebird_exe, lyre.to_string_lossy());

        clear_tor_pid(&paths, Some(9999));
        assert!(load_tor_pid(&paths).is_some());
        clear_tor_pid(&paths, Some(1234));
        assert!(load_tor_pid(&paths).is_none());
    }

    #[test]
    fn pid_file_tolerates_bom_and_rejects_bad_pid_values() {
        let (_dir, paths) = temp_paths();
        std::fs::create_dir_all(paths.state_dir()).unwrap();
        std::fs::write(
            paths.tor_pid_file(),
            "\u{feff}{\"pid\": 42, \"owner_pid\": false, \"tor_exe\": null, \"lyrebird_exe\": 7}",
        )
        .unwrap();
        let info = load_tor_pid(&paths).unwrap();
        assert_eq!(info.pid, 42);
        assert_eq!(info.owner_pid, None);
        assert_eq!(info.tor_exe, "");
        assert_eq!(info.lyrebird_exe, "7");

        for bad in [
            "{\"pid\": 0}",
            "{\"pid\": -5}",
            "{\"pid\": 1.5}",
            "{\"pid\": true}",
            "{\"pid\": \"10\"}",
            "[]",
            "not json",
        ] {
            std::fs::write(paths.tor_pid_file(), bad).unwrap();
            assert!(load_tor_pid(&paths).is_none(), "must reject {bad}");
        }
    }

    #[test]
    fn select_legacy_managed_orphans() {
        let (_dir, paths) = temp_paths();
        let (tor_exe, lyre) = sample_paths(&paths);
        let processes = [proc(100, 4132, &tor_exe), proc(101, 100, &lyre)];
        let pids = select_stale_pids(
            None,
            Some(&paths.bin_dir()),
            &processes,
            None,
            None,
            None,
            false,
            Some(&|_pid| false),
        );
        assert_eq!(pids, vec![100, 101]);
    }

    #[test]
    fn select_skips_active_instance() {
        let (_dir, paths) = temp_paths();
        let (tor_exe, lyre) = sample_paths(&paths);
        let processes = [proc(200, 5000, &tor_exe), proc(201, 200, &lyre)];
        let alive = |pid: u32| matches!(pid, 5000 | 200 | 201);
        let pids = select_stale_pids(
            None,
            Some(&paths.bin_dir()),
            &processes,
            None,
            None,
            None,
            false,
            Some(&alive),
        );
        assert!(pids.is_empty());

        let info = TorPidInfo {
            pid: 200,
            owner_pid: Some(5000),
            tor_exe: tor_exe.to_string_lossy().into_owned(),
            lyrebird_exe: lyre.to_string_lossy().into_owned(),
        };
        let pids = select_stale_pids(
            Some(&info),
            Some(&paths.bin_dir()),
            &processes,
            None,
            None,
            None,
            true,
            Some(&alive),
        );
        assert!(pids.is_empty());
    }

    #[test]
    fn select_pid_file_and_pid_reuse_protection() {
        let (_dir, paths) = temp_paths();
        let (tor_exe, lyre) = sample_paths(&paths);
        let info = TorPidInfo {
            pid: 300,
            owner_pid: Some(6000),
            tor_exe: tor_exe.to_string_lossy().into_owned(),
            lyrebird_exe: lyre.to_string_lossy().into_owned(),
        };
        let processes = [proc(300, 6000, &tor_exe), proc(301, 300, &lyre)];
        let pids = select_stale_pids(
            Some(&info),
            Some(&paths.bin_dir()),
            &processes,
            None,
            None,
            None,
            false,
            Some(&|pid| matches!(pid, 300 | 301)),
        );
        assert_eq!(pids, vec![300, 301]);

        // PID reused by a process with a different path — never kill.
        let other_exe = _dir
            .path()
            .join("TorBrowser")
            .join("Tor")
            .join(TOR_EXE_FILE);
        let other = [TorProcess {
            pid: 400,
            ppid: 1,
            exe: other_exe.to_string_lossy().into_owned(),
        }];
        let reused = TorPidInfo {
            pid: 400,
            owner_pid: Some(7000),
            tor_exe: tor_exe.to_string_lossy().into_owned(),
            lyrebird_exe: lyre.to_string_lossy().into_owned(),
        };
        let pids = select_stale_pids(
            Some(&reused),
            Some(&paths.bin_dir()),
            &other,
            None,
            None,
            None,
            false,
            Some(&|_pid| true),
        );
        assert!(pids.is_empty());
    }

    #[test]
    fn select_expected_paths_allow_cleaning_after_same_data_dir_error() {
        let (_dir, paths) = temp_paths();
        let (tor_exe, lyre) = sample_paths(&paths);
        // PID file absent, expected exe paths point at our managed bundle.
        let processes = [proc(500, 777, &tor_exe), proc(501, 500, &lyre)];
        let pids = select_stale_pids(
            None,
            Some(&paths.bin_dir()),
            &processes,
            Some(&tor_exe),
            Some(&lyre),
            None,
            false,
            Some(&|_pid| false),
        );
        assert_eq!(pids, vec![500, 501]);
    }

    #[test]
    fn cleanup_calls_killer_and_removes_pid() {
        let (_dir, paths) = temp_paths();
        let (tor_exe, lyre) = sample_paths(&paths);
        save_tor_pid(&paths, 100, &tor_exe, Some(&lyre), Some(999_999));
        let processes = vec![proc(100, 999_999, &tor_exe), proc(101, 100, &lyre)];
        let killed = std::cell::RefCell::new(Vec::new());
        let killer = |pid: u32| {
            killed.borrow_mut().push(pid);
            true
        };
        let lister = || processes.clone();
        let resolved = cleanup_stale_processes(
            &paths,
            None,
            None,
            Some(&lister),
            Some(&killer),
            Some(&|_pid| false),
        );
        assert_eq!(*killed.borrow(), vec![100, 101]);
        assert_eq!(resolved, vec![100, 101]);
        assert!(load_tor_pid(&paths).is_none());
    }

    #[test]
    fn cleanup_keeps_pid_file_when_kill_fails_and_process_stays_alive() {
        let (_dir, paths) = temp_paths();
        let (tor_exe, lyre) = sample_paths(&paths);
        save_tor_pid(&paths, 100, &tor_exe, Some(&lyre), Some(999_999));
        let processes = vec![proc(100, 999_999, &tor_exe)];
        let lister = || processes.clone();
        let resolved = cleanup_stale_processes(
            &paths,
            None,
            None,
            Some(&lister),
            Some(&|_pid| false),
            Some(&|pid| pid == 100),
        );
        assert!(resolved.is_empty());
        assert!(load_tor_pid(&paths).is_some());
    }

    #[test]
    fn norm_win_path_normalizes_separators_and_dots() {
        let _ = norm_win_path(Path::new("foo/./bar/../baz"));
        #[cfg(windows)]
        {
            let value = norm_win_path(Path::new(r"C:\Volya\Bin\.\tor-16.0.4\tor\TOR.EXE"));
            assert_eq!(value, r"c:\volya\bin\tor-16.0.4\tor\tor.exe");
        }
    }
}
