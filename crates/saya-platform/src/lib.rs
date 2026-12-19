//! Platform-specific integrations.
//!
//! All OS APIs live here behind `cfg(windows)` / `cfg(unix)` so the rest of the
//! workspace stays portable. Implemented from milestone M1 onwards.

#![allow(unsafe_code)]

pub mod error;
pub mod process;
pub mod time;
pub mod tun;
pub mod wininet;

pub use error::PlatformError;
pub use process::{
    configure_hidden, kill_process_tree, list_tor_processes, process_alive, short_path,
    terminate_process, TorProcess,
};
pub use time::local_timestamp;
pub use tun::{
    apply_tun, clear_backup, default_tun_routes, ipv6_block_routes, load_backup,
    recover_stale_tunnel, restore_tun, save_backup, CommandRouteBackend, RouteBackend, RouteEntry,
    TunBackup, TUN_ADAPTER_NAME, TUN_DNS_ADDRESS, TUN_IPV4_ADDRESS, TUN_IPV4_PREFIX,
};
pub use wininet::{
    backup_info, enable_system_proxy, enable_with, get_current, get_current_with, has_backup,
    is_supported, restore_stale_proxy, restore_stale_with, restore_system_proxy, restore_with,
    ProxySettings, RegistryBackend, RegistryValue, RegistryValueSnapshot, WindowsRegistry,
};
