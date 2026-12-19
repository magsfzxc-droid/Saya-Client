//! Platform-specific integrations.
//!
//! All OS APIs live here behind `cfg(windows)` / `cfg(unix)` so the rest of the
//! workspace stays portable. Implemented from milestone M1 onwards.

#![allow(unsafe_code)]

pub mod dpapi;
pub mod error;
pub mod flow_pid;
pub mod linux;
pub mod pipe;
pub mod process;
pub mod single_instance;
pub mod time;
pub mod tun;
pub mod wininet;
pub mod wintun;

pub use dpapi::{protect, unprotect};
pub use error::PlatformError;
pub use flow_pid::{
    decode_addr, decode_port, find_tcp_owner_pid, find_udp_owner_pid, lookup_tcp_owner,
    lookup_udp_owner, parse_tcp_table, parse_udp_table, process_image_path, select_tcp_pid,
    select_udp_pid, FlowOwner, TcpOwnerRow, UdpOwnerRow,
};
pub use process::{
    configure_hidden, kill_process_tree, list_tor_processes, process_alive, short_path,
    terminate_process, TorProcess,
};
pub use single_instance::SingleInstanceGuard;
pub use time::local_timestamp;
pub use tun::{
    all_tun_routes, apply_tun, clear_backup, default_tun_routes, ipv6_block_routes,
    linux_tun_routes, load_backup, recover_stale_tunnel, restore_tun, save_backup,
    CommandRouteBackend, RouteBackend, RouteEntry, TunBackup, TunGuard, TUN_ADAPTER_NAME,
    TUN_DNS_ADDRESS, TUN_IPV4_ADDRESS, TUN_IPV4_PREFIX,
};
pub use wintun::{
    adapter_guid, configure_adapter, find_wintun_dll, locate_wintun_dll, locate_wintun_runtime,
    prefix_to_mask, wintun_dll_candidates, TunDevice, ENV_WINTUN_DLL, SESSION_CAPACITY,
};

#[cfg(target_os = "linux")]
pub use linux::{LinuxRouteBackend, LinuxTun};
pub use wininet::{
    backup_info, enable_system_proxy, enable_with, get_current, get_current_with, has_backup,
    is_supported, restore_stale_proxy, restore_stale_with, restore_system_proxy, restore_with,
    ProxySettings, RegistryBackend, RegistryValue, RegistryValueSnapshot, WindowsRegistry,
};
#[cfg(windows)]
pub use wintun::{open_wintun_adapter, WintunAdapter, WintunApi};
