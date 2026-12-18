//! Tor Expert Bundle lifecycle, `torrc` generation, bridges and ControlPort monitoring.

#![forbid(unsafe_code)]

pub mod bridges;
pub mod bundle;
pub mod downloader;
pub mod error;
pub mod fresh;
pub mod torrc;

pub use bridges::{fetch_fresh_bridges_via_local, filter_fresh_bridges, normalize_bridge_lines};
pub use bundle::{
    compare_versions, find_installed, make_install_from_root, resolve_install, resolve_install_dir,
    version_key, TorInstall,
};
pub use downloader::{
    discover_latest_version, download_and_install, ensure_bundle, extract_listing_versions,
    human_size, parse_checksum_line, safe_extract,
};
pub use error::TorError;
pub use fresh::{
    clear_fresh_bridges, fresh_bridges_age, load_fresh_bridges, load_fresh_bridges_ttl,
    save_fresh_bridges, FRESH_BRIDGES_REFRESH_AFTER_SECS, FRESH_BRIDGES_TTL_SECS,
};
pub use torrc::{build_torrc, exec_path, parse_upstream_proxy, q};
