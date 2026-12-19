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
use std::path::{Path, PathBuf};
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
/// Receive buffer size for reading one packet from a TUN device.
pub const TUN_MTU_PACKET: usize = 65536;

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
    /// Verbatim DNS configuration captured by the backend (for example the
    /// full `/etc/resolv.conf` text on Linux), restored in preference to
    /// `original_dns` so search domains, options and comments survive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_dns_raw: Option<String>,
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
///
/// For IPv6 entries the `gateway` field holds the adapter name: Windows routes
/// IPv6 on-link through the named interface (`netsh interface ipv6 add route`)
/// and the userspace stack drops every IPv6 packet, so nothing leaks around
/// the tunnel.
pub fn ipv6_block_routes(adapter: &str) -> Vec<RouteEntry> {
    vec![
        RouteEntry::new("::", "1", adapter),
        RouteEntry::new("8000::", "1", adapter),
    ]
}

/// Full route set installed for the Saya TUN adapter: the two IPv4 `/1`
/// routes through the adapter address plus the IPv6 blackhole routes.
pub fn all_tun_routes(ipv4_gateway: &str, adapter: &str) -> Vec<RouteEntry> {
    let mut routes = default_tun_routes(ipv4_gateway);
    routes.extend(ipv6_block_routes(adapter));
    routes
}

/// Linux route set for a TUN interface created via `/dev/net/tun`.
///
/// Linux TUN routes are on-link: every route carries the interface name in
/// `gateway` (rendered as `ip route add ... dev <iface>`), not a next-hop
/// address. The two IPv4 `/1` routes send all IPv4 traffic into the tunnel and
/// the two IPv6 `/1` routes blackhole IPv6 (the userspace stack drops it), so
/// nothing leaks around the tunnel.
pub fn linux_tun_routes(iface: &str) -> Vec<RouteEntry> {
    let mut routes = default_tun_routes(iface);
    routes.extend(ipv6_block_routes(iface));
    routes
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
    /// Capture the verbatim DNS configuration to restore later (for example
    /// the full `/etc/resolv.conf` text on Linux). Backends that only manage
    /// per-interface DNS servers return `None`.
    fn snapshot_dns_raw(&self, _adapter: &str) -> Option<String> {
        None
    }
    /// Restore verbatim DNS configuration captured by [`Self::snapshot_dns_raw`].
    fn restore_dns_raw(&self, _adapter: &str, _raw: &str) -> Result<(), PlatformError> {
        Ok(())
    }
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
    let original_dns_raw = backend.snapshot_dns_raw(adapter);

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
        original_dns_raw,
        added_routes: added,
        applied_at_unix: Some(now_unix()),
    })
}

/// Restore the network from a backup: remove added routes and reset DNS.
///
/// When the backup carries verbatim DNS configuration (`original_dns_raw`) it
/// is restored as-is; otherwise the DNS servers are reset via [`RouteBackend::set_dns`].
pub fn restore_tun<B: RouteBackend>(backend: &B, backup: &TunBackup) -> Result<(), PlatformError> {
    for route in &backup.added_routes {
        let _ = backend.delete_route(route);
    }
    match &backup.original_dns_raw {
        Some(raw) => backend.restore_dns_raw(&backup.adapter, raw),
        None => backend.set_dns(&backup.adapter, &backup.original_dns),
    }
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

/// RAII guard for an applied TUN configuration.
///
/// `apply` installs the routes/DNS and writes the crash-recovery backup; the
/// guard restores the original network state on drop (or an explicit
/// [`TunGuard::restore`]). The backup file is kept if restoration fails so the
/// next start can retry via [`recover_stale_tunnel`].
pub struct TunGuard<B: RouteBackend> {
    backend: B,
    backup: TunBackup,
    backup_path: PathBuf,
    active: bool,
}

impl<B: RouteBackend> TunGuard<B> {
    /// Apply routes and DNS, persisting the backup to `backup_path`.
    pub fn apply(
        backend: B,
        backup_path: PathBuf,
        adapter: &str,
        routes: &[RouteEntry],
        dns: &[String],
    ) -> Result<Self, PlatformError> {
        let backup = apply_tun(&backend, adapter, routes, dns)?;
        if let Err(err) = save_backup(&backup_path, &backup) {
            let _ = restore_tun(&backend, &backup);
            return Err(err.into());
        }
        Ok(Self {
            backend,
            backup,
            backup_path,
            active: true,
        })
    }

    /// Snapshot of the original state that will be restored.
    pub fn backup(&self) -> &TunBackup {
        &self.backup
    }

    /// Whether the guard still owns applied settings.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Restore the original routes and DNS. Idempotent.
    pub fn restore(&mut self) -> Result<(), PlatformError> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        let result = restore_tun(&self.backend, &self.backup);
        if result.is_ok() {
            clear_backup(&self.backup_path);
        }
        result
    }

    /// Access the backend (for tests/diagnostics).
    pub fn backend(&self) -> &B {
        &self.backend
    }
}

impl<B: RouteBackend> Drop for TunGuard<B> {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// Real Windows backend implemented with the `route` and `netsh` commands.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct CommandRouteBackend;

#[cfg(windows)]
impl RouteBackend for CommandRouteBackend {
    fn add_route(&self, route: &RouteEntry) -> Result<(), PlatformError> {
        if route.destination.contains(':') {
            let mut cmd = std::process::Command::new("netsh");
            cmd.args([
                "interface",
                "ipv6",
                "add",
                "route",
                &format!("{}/{}", route.destination, route.mask),
                &format!("interface={}", route.gateway),
                "metric=1",
                "publish=no",
            ]);
            return run(cmd);
        }
        let mut cmd = std::process::Command::new("route");
        cmd.args(["ADD", &route.destination]);
        cmd.args(["MASK", &route.mask]);
        cmd.arg(&route.gateway);
        cmd.args(["METRIC", "1"]);
        run(cmd)
    }

    fn delete_route(&self, route: &RouteEntry) -> Result<(), PlatformError> {
        if route.destination.contains(':') {
            let mut cmd = std::process::Command::new("netsh");
            cmd.args([
                "interface",
                "ipv6",
                "delete",
                "route",
                &format!("{}/{}", route.destination, route.mask),
                &format!("interface={}", route.gateway),
            ]);
            return run(cmd);
        }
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

/// Linux backend delegating to `ip route` and `/etc/resolv.conf`.
#[cfg(target_os = "linux")]
#[derive(Debug, Default, Clone, Copy)]
pub struct CommandRouteBackend;

#[cfg(target_os = "linux")]
impl RouteBackend for CommandRouteBackend {
    fn add_route(&self, route: &RouteEntry) -> Result<(), PlatformError> {
        crate::linux::LinuxRouteBackend.add_route(route)
    }
    fn delete_route(&self, route: &RouteEntry) -> Result<(), PlatformError> {
        crate::linux::LinuxRouteBackend.delete_route(route)
    }
    fn snapshot_dns(&self, adapter: &str) -> Result<Vec<String>, PlatformError> {
        crate::linux::LinuxRouteBackend.snapshot_dns(adapter)
    }
    fn set_dns(&self, adapter: &str, servers: &[String]) -> Result<(), PlatformError> {
        crate::linux::LinuxRouteBackend.set_dns(adapter, servers)
    }
    fn snapshot_dns_raw(&self, adapter: &str) -> Option<String> {
        crate::linux::LinuxRouteBackend.snapshot_dns_raw(adapter)
    }
    fn restore_dns_raw(&self, adapter: &str, raw: &str) -> Result<(), PlatformError> {
        crate::linux::LinuxRouteBackend.restore_dns_raw(adapter, raw)
    }
}

/// Non-Windows/Linux stub: route/DNS manipulation is not implemented yet.
#[cfg(all(not(windows), not(target_os = "linux")))]
#[derive(Debug, Default, Clone, Copy)]
pub struct CommandRouteBackend;

#[cfg(all(not(windows), not(target_os = "linux")))]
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
        dns_raw: Mutex<Option<String>>,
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
            *self.dns_raw.lock().unwrap() = None;
            Ok(())
        }
        fn snapshot_dns_raw(&self, _adapter: &str) -> Option<String> {
            self.dns_raw.lock().unwrap().clone()
        }
        fn restore_dns_raw(&self, _adapter: &str, raw: &str) -> Result<(), PlatformError> {
            *self.dns_raw.lock().unwrap() = Some(raw.to_owned());
            Ok(())
        }
    }

    impl RouteBackend for std::sync::Arc<MockBackend> {
        fn add_route(&self, route: &RouteEntry) -> Result<(), PlatformError> {
            (**self).add_route(route)
        }
        fn delete_route(&self, route: &RouteEntry) -> Result<(), PlatformError> {
            (**self).delete_route(route)
        }
        fn snapshot_dns(&self, adapter: &str) -> Result<Vec<String>, PlatformError> {
            (**self).snapshot_dns(adapter)
        }
        fn set_dns(&self, adapter: &str, servers: &[String]) -> Result<(), PlatformError> {
            (**self).set_dns(adapter, servers)
        }
        fn snapshot_dns_raw(&self, adapter: &str) -> Option<String> {
            (**self).snapshot_dns_raw(adapter)
        }
        fn restore_dns_raw(&self, adapter: &str, raw: &str) -> Result<(), PlatformError> {
            (**self).restore_dns_raw(adapter, raw)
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
            original_dns_raw: None,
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
            original_dns_raw: None,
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
        assert_eq!(loaded.original_dns_raw, None);
        std::fs::write(&path, "not json").unwrap();
        assert!(load_backup(&path).is_none());
    }

    #[test]
    fn raw_dns_snapshot_is_saved_and_restored_verbatim() {
        let raw = "# original\nsearch lan example\noptions edns0\nnameserver 8.8.8.8\n";
        let backend = MockBackend {
            dns: Mutex::new(vec!["8.8.8.8".to_owned()]),
            dns_raw: Mutex::new(Some(raw.to_owned())),
            ..MockBackend::default()
        };
        let backup = apply_tun(&backend, "saya0", &routes(), &[TUN_DNS_ADDRESS.into()]).unwrap();
        assert_eq!(backup.original_dns_raw.as_deref(), Some(raw));
        assert_eq!(backend.dns_raw.lock().unwrap().as_deref(), None);
        assert_eq!(backend.dns.lock().unwrap().as_slice(), [TUN_DNS_ADDRESS]);

        restore_tun(&backend, &backup).unwrap();
        assert_eq!(backend.dns_raw.lock().unwrap().as_deref(), Some(raw));
        // The raw path is used instead of set_dns, so parsed servers are untouched.
        assert_eq!(backend.dns.lock().unwrap().as_slice(), [TUN_DNS_ADDRESS]);
        assert!(backend.routes.lock().unwrap().is_empty());
    }

    #[test]
    fn raw_dns_is_only_serialized_when_present() {
        let with_raw = TunBackup {
            adapter: "saya0".into(),
            original_dns_raw: Some("nameserver 1.1.1.1\n".into()),
            ..TunBackup::default()
        };
        let json = serde_json::to_string(&with_raw).unwrap();
        assert!(json.contains("original_dns_raw"));
        let without_raw = TunBackup {
            adapter: "Saya".into(),
            ..TunBackup::default()
        };
        let json = serde_json::to_string(&without_raw).unwrap();
        assert!(!json.contains("original_dns_raw"));
    }

    #[test]
    fn looks_like_ip_validation() {
        assert!(looks_like_ip("8.8.8.8"));
        assert!(looks_like_ip("2001:db8::1"));
        assert!(!looks_like_ip("Statically"));
        assert!(!looks_like_ip(""));
    }

    #[test]
    fn all_tun_routes_include_ipv4_and_ipv6_blackholes() {
        let routes = all_tun_routes(TUN_IPV4_ADDRESS, TUN_ADAPTER_NAME);
        assert_eq!(routes.len(), 4);
        let v4: Vec<_> = routes
            .iter()
            .filter(|r| !r.destination.contains(':'))
            .collect();
        let v6: Vec<_> = routes
            .iter()
            .filter(|r| r.destination.contains(':'))
            .collect();
        assert_eq!(v4.len(), 2);
        assert_eq!(v6.len(), 2);
        assert!(v4.iter().all(|r| r.gateway == TUN_IPV4_ADDRESS));
        assert!(v6.iter().all(|r| r.gateway == TUN_ADAPTER_NAME));
        assert_eq!(v6[0].destination, "::");
        assert_eq!(v6[0].mask, "1");
        assert_eq!(v6[1].destination, "8000::");
    }

    #[test]
    fn linux_tun_routes_use_the_interface_name_as_gateway() {
        let routes = linux_tun_routes("saya0");
        assert_eq!(routes.len(), 4);
        assert!(routes.iter().all(|r| r.gateway == "saya0"));
        assert_eq!(routes[0].destination, "0.0.0.0");
        assert_eq!(routes[0].mask, "128.0.0.0");
        assert_eq!(routes[1].destination, "128.0.0.0");
        assert_eq!(routes[1].mask, "128.0.0.0");
        assert_eq!(routes[2].destination, "::");
        assert_eq!(routes[2].mask, "1");
        assert_eq!(routes[3].destination, "8000::");
        assert_eq!(routes[3].mask, "1");
    }

    #[test]
    fn tun_guard_restores_on_drop_and_clears_backup() {
        let dir = tempfile::tempdir().unwrap();
        let backup_path = dir.path().join("state").join("tun_backup.json");
        use std::sync::Arc;

        let backend = Arc::new(MockBackend {
            dns: Mutex::new(vec!["8.8.8.8".to_owned()]),
            ..MockBackend::default()
        });
        let routes = all_tun_routes(TUN_IPV4_ADDRESS, TUN_ADAPTER_NAME);
        {
            let guard = TunGuard::apply(
                Arc::clone(&backend),
                backup_path.clone(),
                TUN_ADAPTER_NAME,
                &routes,
                &[TUN_DNS_ADDRESS.into()],
            )
            .unwrap();
            assert!(guard.is_active());
            assert!(backup_path.exists());
            assert_eq!(guard.backup().added_routes.len(), 4);
            assert_eq!(backend.routes.lock().unwrap().len(), 4);
        }
        // Dropping the guard restored everything and removed the backup file.
        assert!(!backup_path.exists());
        assert!(backend.routes.lock().unwrap().is_empty());
        assert_eq!(
            backend.dns.lock().unwrap().as_slice(),
            ["8.8.8.8".to_owned()]
        );
    }

    #[test]
    fn tun_guard_explicit_restore_is_idempotent_and_keeps_recoverable_backup() {
        let dir = tempfile::tempdir().unwrap();
        let backup_path = dir.path().join("tun_backup.json");
        let backend = MockBackend::default();
        let mut guard = TunGuard::apply(
            backend,
            backup_path.clone(),
            TUN_ADAPTER_NAME,
            &routes(),
            &[TUN_DNS_ADDRESS.into()],
        )
        .unwrap();
        assert!(guard.is_active());
        guard.restore().unwrap();
        assert!(!guard.is_active());
        assert!(!backup_path.exists());
        // Second restore is a no-op.
        guard.restore().unwrap();
    }
}
