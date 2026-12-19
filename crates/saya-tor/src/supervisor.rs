//! Tor process supervision: `torrc` writing, Tor spawn (`tor.exe` on
//! Windows, `tor` on Unix), output capture
//! with log rotation, and graceful shutdown.
//!
//! Output is read by one thread per pipe (stdout and stderr) because safe Rust
//! cannot merge two pipes into one; both append to a single shared log sink.
//! A separate watcher thread owns the `Child` and reports the exit.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use saya_core::AppPaths;
use saya_platform::{configure_hidden, kill_process_tree, local_timestamp, terminate_process};

use crate::bundle::TorInstall;
use crate::control::signal_shutdown;
use crate::error::TorError;
use crate::pid::{clear_tor_pid, save_tor_pid};

/// Callback receiving each non-empty Tor output line.
pub type LineCallback = Arc<dyn Fn(u64, &str) + Send + Sync>;
/// Callback invoked when the Tor process exits.
pub type ExitCallback = Arc<dyn Fn(u64) + Send + Sync>;

/// Rotate `logs/tor.log` once it grows past this size (2 MiB).
pub const TOR_LOG_ROTATE_BYTES: u64 = 2 * 1024 * 1024;

/// How long to wait for a graceful Tor shutdown before escalating.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(6);
const TERMINATE_GRACE: Duration = Duration::from_secs(3);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// A spawned `tor.exe` process together with its exit state.
#[derive(Clone)]
pub struct SpawnedTor {
    /// Identifier of this run (unique per spawn).
    pub run_id: u64,
    /// PID of the spawned `tor.exe`.
    pub pid: u32,
    exited: Arc<AtomicBool>,
    exit_code: Arc<Mutex<Option<i32>>>,
}

impl SpawnedTor {
    /// Whether the process has been observed to exit.
    pub fn has_exited(&self) -> bool {
        self.exited.load(Ordering::SeqCst)
    }

    /// The exit code, once the watcher has observed termination.
    pub fn exit_code(&self) -> Option<i32> {
        *self
            .exit_code
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Build a detached handle for unit tests.
    pub fn for_test(run_id: u64, pid: u32) -> Self {
        Self {
            run_id,
            pid,
            exited: Arc::new(AtomicBool::new(false)),
            exit_code: Arc::new(Mutex::new(None)),
        }
    }

    /// Build a detached handle already marked as exited (for tests that must
    /// not wait for a real process).
    pub fn for_test_exited(run_id: u64, pid: u32, code: Option<i32>) -> Self {
        Self {
            run_id,
            pid,
            exited: Arc::new(AtomicBool::new(true)),
            exit_code: Arc::new(Mutex::new(code)),
        }
    }
}

/// Rotate `logs/tor.log` to `logs/tor.log.1` when it exceeds the size limit.
pub fn rotate_tor_log_if_needed(paths: &AppPaths) {
    let log = paths.tor_log_file();
    if let Ok(meta) = fs::metadata(&log) {
        if meta.len() > TOR_LOG_ROTATE_BYTES {
            let rotated = rotated_log_path(&log);
            let _ = fs::rename(&log, rotated);
        }
    }
}

fn rotated_log_path(log: &Path) -> PathBuf {
    let name = log
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tor.log".to_owned());
    log.with_file_name(format!("{name}.1"))
}

/// Rotate if needed, ensure the logs directory exists and open the log for
/// appending. Returns `None` when the file cannot be opened.
pub fn prepare_tor_log(paths: &AppPaths) -> Option<File> {
    rotate_tor_log_if_needed(paths);
    let _ = fs::create_dir_all(paths.logs_dir());
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(paths.tor_log_file())
        .ok()
}

/// Atomically write the generated `torrc` (`torrc.tmp` then rename).
pub fn write_torrc(paths: &AppPaths, text: &str) -> std::io::Result<()> {
    fs::create_dir_all(paths.state_dir())?;
    let target = paths.torrc_file();
    let tmp = target.with_extension("tmp");
    fs::write(&tmp, text.as_bytes())?;
    fs::rename(&tmp, &target)
}

/// Process one Tor output line: append it to the log with a local timestamp and
/// forward it to the caller (which handles the in-memory tail and debug logs).
fn handle_tor_line(
    run_id: u64,
    text: &str,
    sink: &Mutex<Option<File>>,
    on_line: &(dyn Fn(u64, &str) + Send + Sync),
) {
    if let Ok(mut guard) = sink.lock() {
        if let Some(file) = guard.as_mut() {
            let _ = writeln!(file, "{} {}", local_timestamp(), text);
            let _ = file.flush();
        }
    }
    on_line(run_id, text);
}

fn pump_reader<R: BufRead>(
    mut reader: R,
    run_id: u64,
    sink: Arc<Mutex<Option<File>>>,
    on_line: LineCallback,
) {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let text = String::from_utf8_lossy(&buf);
        let text = text.trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            continue;
        }
        handle_tor_line(run_id, text, &sink, &*on_line);
    }
}

/// Spawn `tor.exe -f torrc` for a prepared bundle.
///
/// Writes `torrc`, saves the PID file, then starts reader threads for stdout
/// and stderr plus a watcher thread that reports the exit through `on_exit`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_tor_process(
    paths: &AppPaths,
    bundle: &TorInstall,
    torrc_text: &str,
    run_id: u64,
    on_line: LineCallback,
    on_exit: ExitCallback,
) -> Result<SpawnedTor, TorError> {
    write_torrc(paths, torrc_text)?;

    let mut command = Command::new(&bundle.tor_exe);
    command
        .arg("-f")
        .arg(paths.torrc_file())
        .current_dir(&bundle.root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_hidden(&mut command);

    let mut child = command.spawn().map_err(|err| {
        TorError::Other(format!(
            "не удалось запустить {}: {err}",
            bundle.tor_exe.display()
        ))
    })?;

    let pid = child.id();
    save_tor_pid(
        paths,
        pid,
        &bundle.tor_exe,
        Some(&bundle.lyrebird_exe),
        Some(std::process::id()),
    );

    let exited = Arc::new(AtomicBool::new(false));
    let exit_code = Arc::new(Mutex::new(None));
    let sink = Arc::new(Mutex::new(prepare_tor_log(paths)));

    if let Some(stdout) = child.stdout.take() {
        let sink = Arc::clone(&sink);
        let on_line = Arc::clone(&on_line);
        thread::Builder::new()
            .name(format!("saya-tor-out-{run_id}"))
            .spawn(move || pump_reader(BufReader::new(stdout), run_id, sink, on_line))
            .ok();
    }
    if let Some(stderr) = child.stderr.take() {
        let sink = Arc::clone(&sink);
        let on_line = Arc::clone(&on_line);
        thread::Builder::new()
            .name(format!("saya-tor-err-{run_id}"))
            .spawn(move || pump_reader(BufReader::new(stderr), run_id, sink, on_line))
            .ok();
    }

    let exited_flag = Arc::clone(&exited);
    let exit_code_slot = Arc::clone(&exit_code);
    thread::Builder::new()
        .name(format!("saya-tor-watch-{run_id}"))
        .spawn(move || {
            watch_child(child, exited_flag, exit_code_slot);
            on_exit(run_id);
        })
        .ok();

    Ok(SpawnedTor {
        run_id,
        pid,
        exited,
        exit_code,
    })
}

fn watch_child(child: Child, exited: Arc<AtomicBool>, exit_code: Arc<Mutex<Option<i32>>>) {
    let mut child = child;
    if let Ok(status) = child.wait() {
        if let Ok(mut guard) = exit_code.lock() {
            *guard = status.code();
        }
    }
    exited.store(true, Ordering::SeqCst);
}

/// Stop a Tor run: signal shutdown through the ControlPort, wait for a graceful
/// exit, then escalate to terminate and `taskkill /F /T`. Always clears the PID
/// file for `proc`.
pub fn stop_tor_run(
    control: Option<std::net::TcpStream>,
    proc: Option<&SpawnedTor>,
    paths: &AppPaths,
) {
    if let Some(mut socket) = control {
        signal_shutdown(&mut socket);
        drop(socket);
    }
    if let Some(proc) = proc {
        let pid = proc.pid;
        wait_for_exit(proc, SHUTDOWN_GRACE);
        if !proc.has_exited() {
            terminate_process(pid);
            wait_for_exit(proc, TERMINATE_GRACE);
        }
        if !proc.has_exited() {
            kill_process_tree(pid);
            terminate_process(pid);
        }
        clear_tor_pid(paths, Some(pid));
    }
}

fn wait_for_exit(proc: &SpawnedTor, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !proc.has_exited() && Instant::now() < deadline {
        thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn temp_paths() -> (tempfile::TempDir, AppPaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(dir.path().join("home"));
        (dir, paths)
    }

    #[test]
    fn write_torrc_replaces_file_without_leftover_tmp() {
        let (_dir, paths) = temp_paths();
        write_torrc(&paths, "first\n").unwrap();
        assert_eq!(fs::read_to_string(paths.torrc_file()).unwrap(), "first\n");
        write_torrc(&paths, "second\n").unwrap();
        assert_eq!(fs::read_to_string(paths.torrc_file()).unwrap(), "second\n");
        assert!(!paths.torrc_file().with_extension("tmp").exists());
    }

    #[test]
    fn rotates_log_larger_than_limit_only() {
        let (_dir, paths) = temp_paths();
        fs::create_dir_all(paths.logs_dir()).unwrap();
        fs::write(
            paths.tor_log_file(),
            vec![b'x'; TOR_LOG_ROTATE_BYTES as usize],
        )
        .unwrap();
        rotate_tor_log_if_needed(&paths);
        assert!(
            paths.tor_log_file().exists(),
            "exactly at limit must not rotate"
        );

        fs::write(
            paths.tor_log_file(),
            vec![b'x'; TOR_LOG_ROTATE_BYTES as usize + 1],
        )
        .unwrap();
        rotate_tor_log_if_needed(&paths);
        assert!(!paths.tor_log_file().exists());
        assert!(rotated_log_path(&paths.tor_log_file()).exists());
    }

    #[test]
    fn handle_tor_line_writes_timestamped_log_and_forwards() {
        let (_dir, paths) = temp_paths();
        let file = prepare_tor_log(&paths).expect("log opens");
        let sink = Mutex::new(Some(file));
        let (tx, rx) = mpsc::channel();
        let on_line = move |run_id: u64, text: &str| {
            tx.send((run_id, text.to_owned())).unwrap();
        };
        handle_tor_line(7, "[warn] hello", &sink, &on_line);
        assert_eq!(rx.recv().unwrap(), (7, "[warn] hello".to_owned()));
        drop(sink);
        let content = fs::read_to_string(paths.tor_log_file()).unwrap();
        assert!(content.ends_with("[warn] hello\n"));
    }

    #[test]
    fn pump_reader_trims_line_endings_and_skips_blank_lines() {
        let data = b"one\r\n\r\ntwo\nthree";
        let reader = BufReader::new(&data[..]);
        let (tx, rx) = mpsc::channel();
        let sink = Arc::new(Mutex::new(None));
        let on_line = Arc::new(move |run_id: u64, text: &str| {
            let _ = tx.send((run_id, text.to_owned()));
        });
        pump_reader(reader, 3, sink, on_line);
        let mut lines = Vec::new();
        while let Ok(item) = rx.try_recv() {
            lines.push(item);
        }
        assert_eq!(
            lines,
            vec![
                (3, "one".to_owned()),
                (3, "two".to_owned()),
                (3, "three".to_owned()),
            ]
        );
    }

    #[test]
    fn spawned_tor_exposes_exit_state() {
        let proc = SpawnedTor::for_test(1, 4321);
        assert!(!proc.has_exited());
        assert_eq!(proc.exit_code(), None);
        let done = SpawnedTor::for_test_exited(2, 4322, Some(0));
        assert!(done.has_exited());
        assert_eq!(done.exit_code(), Some(0));
    }

    #[test]
    fn stop_tor_run_clears_pid_for_exited_process() {
        let (_dir, paths) = temp_paths();
        crate::pid::save_tor_pid(&paths, 999, Path::new("/nonexistent/tor.exe"), None, None);
        let proc = SpawnedTor::for_test_exited(1, 999, Some(0));
        stop_tor_run(None, Some(&proc), &paths);
        assert!(crate::pid::load_tor_pid(&paths).is_none());
    }
}
