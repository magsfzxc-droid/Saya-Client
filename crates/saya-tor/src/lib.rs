//! Tor Expert Bundle lifecycle, `torrc` generation, bridges and ControlPort monitoring.

#![forbid(unsafe_code)]

pub mod bootstrap;
pub mod bridges;
pub mod bundle;
pub mod control;
pub mod downloader;
pub mod error;
pub mod fresh;
pub mod manager;
pub mod pid;
pub mod supervisor;
pub mod torrc;

pub use bootstrap::{
    bootstrap_timeout_secs, friendly_tag, parse_bootstrap_phase, stall_timeout_secs,
    BootstrapPhase, BootstrapTracker, Tracking, TAG_RU,
};
pub use bridges::{fetch_fresh_bridges_via_local, filter_fresh_bridges, normalize_bridge_lines};
pub use bundle::{
    compare_versions, find_installed, make_install_from_root, resolve_install, resolve_install_dir,
    version_key, TorInstall, LYREBIRD_EXE_FILE, TOR_EXE_FILE,
};
pub use control::{authenticate_control, control_query, recv_reply, signal_shutdown};
pub use downloader::{
    discover_latest_version, download_and_install, ensure_bundle, extract_listing_versions,
    human_size, parse_checksum_line, safe_extract,
};
pub use error::TorError;
pub use fresh::{
    clear_fresh_bridges, fresh_bridges_age, load_fresh_bridges, load_fresh_bridges_ttl,
    save_fresh_bridges, FRESH_BRIDGES_REFRESH_AFTER_SECS, FRESH_BRIDGES_TTL_SECS,
};
pub use manager::{
    candidate_modes, is_port_bind_error, is_same_data_dir_error, mode_label, EventSink,
    ModeCallback, TorManager,
};
pub use pid::{
    cleanup_stale_processes, clear_tor_pid, load_tor_pid, norm_win_path, save_tor_pid,
    select_stale_pids, tor_pid_path, TorPidInfo,
};
pub use supervisor::{
    prepare_tor_log, rotate_tor_log_if_needed, spawn_tor_process, stop_tor_run, write_torrc,
    ExitCallback, LineCallback, SpawnedTor, TOR_LOG_ROTATE_BYTES,
};
pub use torrc::{build_torrc, exec_path, parse_upstream_proxy, q};
