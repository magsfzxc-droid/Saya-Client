//! TUN route/DNS snapshot, guard and crash recovery.
//!
//! The heavy lifting (Wintun adapter, smoltcp netstack) lives elsewhere; this
//! module owns the *state guard*: the set of routes and DNS servers the tunnel
//! installs, the original values needed to restore the network, and the
//! atomic `state\tun_backup.json` file used to recover after a crash.
//!
//! Route/DNS mutations go through [`RouteBackend`] so the guard logic is fully
//! unit-testable with a mock; [`CommandRouteBackend`] is the real Windows
//! implementation.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::PlatformError;

/// Name of the Wintun adapter created by Saya.
pub const TUN_ADAPTER_NAME: &str = "Saya";
/// IPv4 address assigned to the Saya adapter.
pub const TUN_IPV4_ADDRESS: &str = "10.66.0.1";
/// Prefix length of the Saya adapter subnet.
pub const TUN_IPV4_PREFIX: u8 = 24;
/// Virtual DNS address answered by the in-process interceptor.
pub const TUN_DNS_ADDRESS: &str = "10.66.0.53";

/// A single route table entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    /// Destination network (for example `0.0.0.0` or `::`).
    pub destination: String,
    /// Netmask / prefix (for example `128.0.0.0` or `1`).
    pub mask: String,
    /// Gateway (the TUN interface address for on-link routes).
    pub gateway: String,
}

impl RouteEntry {
    /// Convenience constructor.
    pub fn new(destination: &str, mask: &str, gateway: &str) -> Self {
        Self {
            destination: destination.to_owned(),
            mask: mask.to_owned(),
            gateway: gateway.to_owned(),
        }
    }
}

/// Snapshot needed to restore the network after the tunnel stops.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TunBackup {
    /// Adapter whose DNS servers were changed.
    pub adapter: String,
    /// DNS servers in use before the tunnel started.
    #[serde(default)]
    pub original_dns: Vec<String>,
    /// Routes added by the tunnel (to be deleted on restore).
    #[serde(default)]
    pub added_routes: Vec<RouteEntry>,
    /// Unix timestamp when the tunnel was applied.
    #[serde(default)]
    pub applied_at_unix: Option<f64>,
}

/// Default IPv4 routes that send all traffic through the TUN adapter.
///
/// Two `/1` routes are used instead of a `0.0.0.0/0` override so that the
/// existing default route (and the tunnel's own upstream) still work.
pub fn default_tun_routes(gateway: &str) -> Vec<RouteEntry> {
    vec![
        RouteEntry::new("0.0.0.0", "128.0.0.0", gateway),
        RouteEntry::new("128.0.0.0", "128.0.0.0", gateway),
    ]
}

/// Routes that blackhole IPv6 into the TUN adapter.
pub fn ipv6_block_routes(gateway: &str) -> Vec<RouteEntry> {
    vec![
        RouteEntry::new("::", "1", gateway),
        RouteEntry::new("8000::", "1", gateway),
    ]
}

/// Operations on the OS route table and adapter DNS configuration.
pub trait RouteBackend {
    /// Add a route.
    fn add_route(&self, route: &RouteEntry) -> Result<(), PlatformError>;
    /// Delete a route.
    fn delete_route(&self, route: &RouteEntry) -> Result<(), PlatformError>;
    /// Read the current DNS servers of an adapter.
    fn snapshot_dns(&self, adapter: &str) -> Result<Vec<String>, PlatformError>;
    /// Replace the DNS servers of an adapter (empty resets to automatic).
    fn set_dns(&self, adapter: &str, servers: &[String]) -> Result<(), PlatformError>;
}

fn now_unix() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

/// Install the tunnel routes and DNS, returning a backup for later restore.
///
/// On any failure the already-applied changes are rolled back before the error
/// is returned, so the network is left untouched.
pub fn apply_tun<B: RouteBackend>(
    backend: &B,
    adapter: &str,
    routes: &[RouteEntry],
    dns: &[String],
) -> Result<TunBackup, PlatformError> {
    let original_dns = backend.snapshot_dns(adapter)?;

    let mut added: Vec<RouteEntry> = Vec::new();
    for route in routes {
        if let Err(err) = backend.add_route(route) {
            for applied in &added {
                let _ = backend.delete_route(applied);
            }
            return Err(err);
        }
        added.push(route.clone());
    }
    if let Err(err) = backend.set_dns(adapter, dns) {
        for applied in &added {
            let _ = backend.delete_route(applied);
        }
        return Err(err);
    }

    Ok(TunBackup {
        adapter: adapter.to_owned(),
        original_dns,
        added_routes: added,
        applied_at_unix: Some(now_unix()),
    })
}

/// Restore the network from a backup: remove added routes and reset DNS.
pub fn restore_tun<B: RouteBackend>(backend: &B, backup: &TunBackup) -> Result<(), PlatformError> {
    for route in &backup.added_routes {
        let _ = backend.delete_route(route);
    }
    backend.set_dns(&backup.adapter, &backup.original_dns)
}

/// Atomically write a backup to `path`.
pub fn save_backup(path: &Path, backup: &TunBackup) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string(backup)?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text.as_bytes())?;
    fs::rename(&tmp, path)
}

/// Read a backup, returning `None` when it is missing or corrupt.
pub fn load_backup(path: &Path) -> Option<TunBackup> {
    let raw = fs::read_to_string(path).ok()?;
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    serde_json::from_str(raw).ok()
}

/// Remove a backup file, ignoring errors.
pub fn clear_backup(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Recover a leftover backup from a previous crashed run (delete routes and
/// reset DNS), then remove the file.
///
/// Returns `true` when a backup was present and processed.
pub fn recover_stale_tunnel<B: RouteBackend>(backend: &B, path: &Path) -> bool {
    let Some(backup) = load_backup(path) else {
        return false;
    };
    let _ = restore_tun(backend, &backup);
    clear_backup(path);
    true
}

/// Real Windows backend implemented with the `route` and `netsh` commands.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct CommandRouteBackend;

#[cfg(windows)]
impl RouteBackend for CommandRouteBackend {
    fn add_route(&self, route: &RouteEntry) -> Result<(), PlatformError> {
        let ipv6 = route.destination.contains(':');
        let mut cmd = std::process::Command::new("route");
        cmd.args(["ADD", &route.destination]);
        if !ipv6 {
            cmd.args(["MASK", &route.mask]);
            cmd.arg(&route.gateway);
            cmd.args(["METRIC", "1"]);
        } else {
            cmd.args(["MASK", &route.mask]);
            cmd.arg(&route.gateway);
        }
        run(cmd)
    }

    fn delete_route(&self, route: &RouteEntry) -> Result<(), PlatformError> {
        let mut cmd = std::process::Command::new("route");
        cmd.args(["DELETE", &route.destination]);
        run(cmd)
    }

    fn snapshot_dns(&self, adapter: &str) -> Result<Vec<String>, PlatformError> {
        let mut cmd = std::process::Command::new("netsh");
        cmd.args([
            "interface",
            "ipv4",
            "show",
            "dnsservers",
            &format!("name={adapter}"),
        ]);
        let output = capture(cmd)?;
        Ok(parse_netsh_dns(&output))
    }

    fn set_dns(&self, adapter: &str, servers: &[String]) -> Result<(), PlatformError> {
        if servers.is_empty() {
            let mut cmd = std::process::Command::new("netsh");
            cmd.args([
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                &format!("name={adapter}"),
                "source=dhcp",
            ]);
            return run(cmd);
        }
        for (index, server) in servers.iter().enumerate() {
            let mut cmd = std::process::Command::new("netsh");
            cmd.args([
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                &format!("name={adapter}"),
                "static",
                server,
            ]);
            if index == 0 {
                cmd.arg("primary");
            } else {
                cmd.arg("index=".to_owned() + &(index + 1).to_string());
            }
            run(cmd)?;
        }
        Ok(())
    }
}

/// Non-Windows stub: route/DNS manipulation is not implemented yet.
#[cfg(not(windows))]
#[derive(Debug, Default, Clone, Copy)]
pub struct CommandRouteBackend;

#[cfg(not(windows))]
impl RouteBackend for CommandRouteBackend {
    fn add_route(&self, _route: &RouteEntry) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "TUN routes require Windows".into(),
        ))
    }
    fn delete_route(&self, _route: &RouteEntry) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "TUN routes require Windows".into(),
        ))
    }
    fn snapshot_dns(&self, _adapter: &str) -> Result<Vec<String>, PlatformError> {
        Ok(Vec::new())
    }
    fn set_dns(&self, _adapter: &str, _servers: &[String]) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "TUN routes require Windows".into(),
        ))
    }
}

#[cfg(windows)]
fn run(mut cmd: std::process::Command) -> Result<(), PlatformError> {
    crate::process::configure_hidden(&mut cmd);
    let status = cmd.status().map_err(PlatformError::Io)?;
    if status.success() {
        Ok(())
    } else {
        Err(PlatformError::Other(format!(
            "command failed with {status}"
        )))
    }
}

#[cfg(windows)]
fn capture(mut cmd: std::process::Command) -> Result<String, PlatformError> {
    crate::process::configure_hidden(&mut cmd);
    let output = cmd.output().map_err(PlatformError::Io)?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Extract DNS server addresses from `netsh ... show dnsservers` output.
#[cfg(windows)]
fn parse_netsh_dns(output: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Statically Configured DNS Servers:") {
            for part in rest.split(',') {
                let value = part.trim();
                if looks_like_ip(value) {
                    servers.push(value.to_owned());
                }
            }
        }
    }
    servers
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn looks_like_ip(value: &str) -> bool {
    value.parse::<std::net::IpAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockBackend {
        routes: Mutex<Vec<RouteEntry>>,
        dns: Mutex<Vec<String>>,
        fail_add: Option<String>,
    }

    impl RouteBackend for MockBackend {
        fn add_route(&self, route: &RouteEntry) -> Result<(), PlatformError> {
            if self.fail_add.as_deref() == Some(route.destination.as_str()) {
                return Err(PlatformError::Other("add failed".into()));
            }
            self.routes.lock().unwrap().push(route.clone());
            Ok(())
        }
        fn delete_route(&self, route: &RouteEntry) -> Result<(), PlatformError> {
            self.routes.lock().unwrap().retain(|r| r != route);
            Ok(())
        }
        fn snapshot_dns(&self, _adapter: &str) -> Result<Vec<String>, PlatformError> {
            Ok(self.dns.lock().unwrap().clone())
        }
        fn set_dns(&self, _adapter: &str, servers: &[String]) -> Result<(), PlatformError> {
            *self.dns.lock().unwrap() = servers.to_vec();
            Ok(())
        }
    }

    fn routes() -> Vec<RouteEntry> {
        default_tun_routes(TUN_IPV4_ADDRESS)
    }

    #[test]
    fn default_routes_cover_the_address_space_with_two_slash_one_routes() {
        let routes = default_tun_routes("10.66.0.1");
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].destination, "0.0.0.0");
        assert_eq!(routes[0].mask, "128.0.0.0");
        assert_eq!(routes[1].destination, "128.0.0.0");
        assert_eq!(default_tun_routes("x")[0].gateway, "x");
        let v6 = ipv6_block_routes("::1");
        assert_eq!(v6.len(), 2);
        assert_eq!(v6[0].destination, "::");
    }

    #[test]
    fn apply_then_restore_round_trips() {
        let backend = MockBackend {
            dns: Mutex::new(vec!["8.8.8.8".to_owned()]),
            ..MockBackend::default()
        };
        let backup = apply_tun(
            &backend,
            TUN_ADAPTER_NAME,
            &routes(),
            &[TUN_DNS_ADDRESS.into()],
        )
        .unwrap();
        assert_eq!(backup.original_dns, vec!["8.8.8.8".to_owned()]);
        assert_eq!(backend.routes.lock().unwrap().len(), 2);
        assert_eq!(backend.dns.lock().unwrap().as_slice(), [TUN_DNS_ADDRESS]);

        restore_tun(&backend, &backup).unwrap();
        assert!(backend.routes.lock().unwrap().is_empty());
        assert_eq!(backend.dns.lock().unwrap().as_slice(), ["8.8.8.8"]);
    }

    #[test]
    fn apply_rolls_back_on_route_failure() {
        let backend = MockBackend {
            fail_add: Some("128.0.0.0".to_owned()),
            ..MockBackend::default()
        };
        let err = apply_tun(
            &backend,
            TUN_ADAPTER_NAME,
            &routes(),
            &[TUN_DNS_ADDRESS.into()],
        )
        .unwrap_err();
        assert!(matches!(err, PlatformError::Other(_)));
        // The first route must have been rolled back.
        assert!(backend.routes.lock().unwrap().is_empty());
    }

    #[test]
    fn backup_save_load_and_clear() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state").join("tun_backup.json");
        let backup = TunBackup {
            adapter: TUN_ADAPTER_NAME.into(),
            original_dns: vec!["1.1.1.1".into()],
            added_routes: routes(),
            applied_at_unix: Some(1.0),
        };
        save_backup(&path, &backup).unwrap();
        assert_eq!(load_backup(&path), Some(backup));
        clear_backup(&path);
        assert_eq!(load_backup(&path), None);
    }

    #[test]
    fn recover_stale_tunnel_restores_and_removes_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tun_backup.json");
        let backend = MockBackend {
            routes: Mutex::new(routes()),
            dns: Mutex::new(vec![TUN_DNS_ADDRESS.into()]),
            ..MockBackend::default()
        };
        let backup = TunBackup {
            adapter: TUN_ADAPTER_NAME.into(),
            original_dns: vec!["9.9.9.9".into()],
            added_routes: routes(),
            applied_at_unix: Some(1.0),
        };
        save_backup(&path, &backup).unwrap();

        assert!(recover_stale_tunnel(&backend, &path));
        assert!(!path.exists());
        assert!(backend.routes.lock().unwrap().is_empty());
        assert_eq!(backend.dns.lock().unwrap().as_slice(), ["9.9.9.9"]);
        // Nothing left to recover.
        assert!(!recover_stale_tunnel(&backend, &path));
    }

    #[test]
    fn load_backup_tolerates_bom_and_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tun_backup.json");
        std::fs::write(&path, "\u{feff}{\"adapter\":\"Saya\"}").unwrap();
        let loaded = load_backup(&path).unwrap();
        assert_eq!(loaded.adapter, "Saya");
        std::fs::write(&path, "not json").unwrap();
        assert!(load_backup(&path).is_none());
    }

    #[test]
    fn looks_like_ip_validation() {
        assert!(looks_like_ip("8.8.8.8"));
        assert!(looks_like_ip("2001:db8::1"));
        assert!(!looks_like_ip("Statically"));
        assert!(!looks_like_ip(""));
    }
}
