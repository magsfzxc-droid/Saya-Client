//! Linux port helpers (M7). Full TUN/netlink/DNS integration is Linux-only;
//! pure parsers are tested on every platform.

/// Linux TUN clone device path.
pub const LINUX_TUN_DEVICE: &str = "/dev/net/tun";
/// Default Linux TUN interface name.
pub const LINUX_TUN_NAME: &str = "saya0";
/// Linux resolver configuration file (raw fallback when systemd-resolved is
/// not in use).
pub const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";

/// GSettings schema holding the GNOME system proxy mode and bypass list.
pub const GSETTINGS_PROXY_SCHEMA: &str = "org.gnome.system.proxy";
/// GSettings schema holding the HTTP proxy host and port.
pub const GSETTINGS_HTTP_SCHEMA: &str = "org.gnome.system.proxy.http";
/// GSettings schema holding the HTTPS proxy host and port.
pub const GSETTINGS_HTTPS_SCHEMA: &str = "org.gnome.system.proxy.https";
/// GSettings schema holding the SOCKS proxy host and port.
pub const GSETTINGS_SOCKS_SCHEMA: &str = "org.gnome.system.proxy.socks";
/// GSettings mode value for a manual (fixed host/port) proxy.
pub const GSETTINGS_MODE_MANUAL: &str = "manual";
/// Local address GNOME proxy clients are pointed at.
pub const GSETTINGS_LOCAL_HOST: &str = "127.0.0.1";

fn default_gsettings_mode() -> String {
    "none".to_owned()
}

/// Snapshot of the GNOME GSettings proxy keys touched by Saya.
///
/// Serialized as `state/proxy_backup.json` on Linux so a crash or `disconnect`
/// can restore the original desktop proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GsettingsProxySnapshot {
    /// `org.gnome.system.proxy mode` (`none`, `manual` or `auto`).
    #[serde(default = "default_gsettings_mode")]
    pub mode: String,
    /// `org.gnome.system.proxy autoconfig-url`.
    #[serde(default)]
    pub autoconfig_url: String,
    /// `org.gnome.system.proxy use-same-proxy`.
    #[serde(default)]
    pub use_same_proxy: bool,
    /// `org.gnome.system.proxy ignore-hosts`.
    #[serde(default)]
    pub ignore_hosts: Vec<String>,
    /// HTTP proxy host and port.
    #[serde(default)]
    pub http_host: String,
    #[serde(default)]
    pub http_port: u16,
    /// HTTPS proxy host and port.
    #[serde(default)]
    pub https_host: String,
    #[serde(default)]
    pub https_port: u16,
    /// SOCKS proxy host and port.
    #[serde(default)]
    pub socks_host: String,
    #[serde(default)]
    pub socks_port: u16,
}

impl Default for GsettingsProxySnapshot {
    fn default() -> Self {
        Self {
            mode: default_gsettings_mode(),
            autoconfig_url: String::new(),
            use_same_proxy: false,
            ignore_hosts: Vec::new(),
            http_host: String::new(),
            http_port: 0,
            https_host: String::new(),
            https_port: 0,
            socks_host: String::new(),
            socks_port: 0,
        }
    }
}

impl GsettingsProxySnapshot {
    /// Present the GSettings state through the shared [`ProxySettings`] shape
    /// used by `saya status`/`saya doctor`.
    pub fn to_proxy_settings(&self) -> crate::wininet::ProxySettings {
        let mut parts = Vec::new();
        for (scheme, host, port) in [
            ("http", &self.http_host, self.http_port),
            ("https", &self.https_host, self.https_port),
            ("socks", &self.socks_host, self.socks_port),
        ] {
            if !host.is_empty() {
                parts.push(format!("{scheme}={host}:{port}"));
            }
        }
        crate::wininet::ProxySettings {
            enabled: self.mode == GSETTINGS_MODE_MANUAL,
            server: parts.join(";"),
            override_list: self.ignore_hosts.join(";"),
            pac: self.autoconfig_url.clone(),
        }
    }
}

/// State Saya installs in `manual` mode: local HTTP(S)/SOCKS proxies plus the
/// extra bypass entries merged into the existing `ignore-hosts` list.
pub fn gsettings_manual_snapshot(
    original: &GsettingsProxySnapshot,
    http_port: u16,
    socks_port: u16,
    extra_bypass: &[String],
) -> GsettingsProxySnapshot {
    let mut ignore_hosts = original.ignore_hosts.clone();
    for item in extra_bypass {
        let item = item.trim();
        if !item.is_empty() && !ignore_hosts.iter().any(|existing| existing == item) {
            ignore_hosts.push(item.to_owned());
        }
    }
    GsettingsProxySnapshot {
        mode: GSETTINGS_MODE_MANUAL.to_owned(),
        autoconfig_url: original.autoconfig_url.clone(),
        use_same_proxy: false,
        ignore_hosts,
        http_host: GSETTINGS_LOCAL_HOST.to_owned(),
        http_port,
        https_host: GSETTINGS_LOCAL_HOST.to_owned(),
        https_port: http_port,
        socks_host: GSETTINGS_LOCAL_HOST.to_owned(),
        socks_port,
    }
}

/// Extra `ignore-hosts` entries for `--no-system-proxy`-style overrides:
/// a custom `;`-separated list, or the default Saya bypass patterns.
pub fn gsettings_extra_bypass(bypass: Option<&str>) -> Vec<String> {
    match bypass {
        Some(custom) => custom
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect(),
        None => saya_core::gsettings_bypass(),
    }
}

/// Unquote a GVariant string literal printed by `gsettings get` (for example
/// `'manual'` or `'it\'s'`).
pub fn parse_gsettings_string(text: &str) -> Option<String> {
    let text = text.trim();
    let inner = if let Some(rest) = text.strip_prefix('\'') {
        rest.strip_suffix('\'')?
    } else {
        let rest = text.strip_prefix('"')?;
        rest.strip_suffix('"')?
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next()? {
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'r' => out.push('\r'),
            other => out.push(other),
        }
    }
    Some(out)
}

/// Quote a string as a GVariant literal for `gsettings set`.
pub fn quote_gsettings_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

/// Parse a `gsettings get` integer (plain `9080`, `uint32 9080` or `@u 9080`).
pub fn parse_gsettings_u16(text: &str) -> Option<u16> {
    let token = text.split_whitespace().last()?;
    let token = token
        .strip_prefix("@u")
        .or_else(|| token.strip_prefix("@i"))
        .unwrap_or(token);
    token.parse::<u16>().ok()
}

/// Parse a GVariant array of strings printed by `gsettings get`
/// (`['localhost', '127.0.0.1']`; `@as []` yields an empty list).
pub fn parse_gsettings_strv(text: &str) -> Vec<String> {
    let text = text.trim();
    let Some(start) = text.find('[') else {
        return Vec::new();
    };
    let Some(end) = text.rfind(']') else {
        return Vec::new();
    };
    if end <= start {
        return Vec::new();
    }
    let mut result = Vec::new();
    let mut chars = text[start + 1..end].chars().peekable();
    while let Some(&ch) = chars.peek() {
        match ch {
            ',' | ' ' | '\t' | '\n' | '\r' => {
                chars.next();
            }
            '\'' | '"' => {
                let quote = ch;
                chars.next();
                let mut item = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        match chars.next() {
                            Some('n') => item.push('\n'),
                            Some('t') => item.push('\t'),
                            Some('r') => item.push('\r'),
                            Some(other) => item.push(other),
                            None => break,
                        }
                    } else if c == quote {
                        closed = true;
                        break;
                    } else {
                        item.push(c);
                    }
                }
                if closed {
                    result.push(item);
                }
            }
            _ => {
                // Skip an unexpected bare token up to the next comma.
                while let Some(&c) = chars.peek() {
                    if c == ',' {
                        break;
                    }
                    chars.next();
                }
            }
        }
    }
    result
}

/// Render a list of strings as a GVariant `as` literal for `gsettings set`.
pub fn format_gsettings_strv(items: &[String]) -> String {
    let joined = items
        .iter()
        .map(|item| quote_gsettings_string(item))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{joined}]")
}

/// Parse `nameserver` lines from `/etc/resolv.conf` content.
pub fn parse_resolv_conf(text: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("nameserver") {
            let value = rest.split_whitespace().next().unwrap_or("");
            if value.parse::<std::net::IpAddr>().is_ok() {
                servers.push(value.to_owned());
            }
        }
    }
    servers
}

/// Parse DNS servers for `iface` from `resolvectl dns <iface>` output.
///
/// Example line: `Link 9 (saya0): 10.66.0.53 2606:4700:4700::1111`. Lines for
/// other links and tokens that are not IP addresses are ignored; a link with
/// no servers yields an empty list.
pub fn parse_resolvectl_dns(text: &str, iface: &str) -> Vec<String> {
    let marker = format!("({iface}):");
    let mut servers = Vec::new();
    for line in text.lines() {
        let Some((_, rest)) = line.split_once(&marker) else {
            continue;
        };
        for token in rest.split_whitespace() {
            if token.parse::<std::net::IpAddr>().is_ok() {
                servers.push(token.to_owned());
            }
        }
    }
    servers
}

/// One decoded row of `/proc/net/tcp` or `/proc/net/udp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcNetRow {
    pub local_addr: std::net::Ipv4Addr,
    pub local_port: u16,
    pub remote_addr: std::net::Ipv4Addr,
    pub remote_port: u16,
    pub state: u8,
    pub inode: u64,
}

/// Decode a `HEXADDR:HEXPORT` field from `/proc/net/tcp` (IPv4 little-endian hex).
pub fn parse_proc_addr(field: &str) -> Option<(std::net::Ipv4Addr, u16)> {
    let (addr_hex, port_hex) = field.split_once(':')?;
    if addr_hex.len() != 8 || port_hex.len() != 4 {
        return None;
    }
    let value = u32::from_str_radix(addr_hex, 16).ok()?;
    let octets = value.swap_bytes().to_be_bytes();
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((
        std::net::Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]),
        port,
    ))
}

/// Parse `/proc/net/tcp` or `/proc/net/udp` content (IPv4 rows; IPv6 skipped).
pub fn parse_proc_net_table(text: &str) -> Vec<ProcNetRow> {
    let mut rows = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let (Some((local_addr, local_port)), Some((remote_addr, remote_port))) =
            (parse_proc_addr(fields[1]), parse_proc_addr(fields[2]))
        else {
            continue;
        };
        let Ok(state) = u8::from_str_radix(fields[3], 16) else {
            continue;
        };
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        rows.push(ProcNetRow {
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            inode,
        });
    }
    rows
}

/// Pick the socket inode owning a TCP flow (exact 4-tuple, active states first).
pub fn select_proc_tcp_inode(
    rows: &[ProcNetRow],
    local_addr: std::net::Ipv4Addr,
    local_port: u16,
    remote_addr: std::net::Ipv4Addr,
    remote_port: u16,
) -> Option<u64> {
    let active = |state: u8| state == 0x01 || state == 0x02; // ESTABLISHED / SYN_SENT
    rows.iter()
        .find(|r| {
            r.local_addr == local_addr
                && r.local_port == local_port
                && r.remote_addr == remote_addr
                && r.remote_port == remote_port
                && active(r.state)
        })
        .or_else(|| {
            rows.iter().find(|r| {
                r.local_addr == local_addr
                    && r.local_port == local_port
                    && r.remote_addr == remote_addr
                    && r.remote_port == remote_port
            })
        })
        .map(|r| r.inode)
}

/// Render `/etc/resolv.conf` for the given DNS servers (used on restore).
pub fn render_resolv_conf(servers: &[String]) -> String {
    let mut out = String::from("# generated by Saya Client\n");
    for server in servers {
        out.push_str(&format!("nameserver {server}\n"));
    }
    out
}

/// Convert a dotted IPv4 mask to a prefix length (e.g. `128.0.0.0` -> 1).
pub fn mask_to_prefix(mask: &str) -> Option<u8> {
    let addr: std::net::Ipv4Addr = mask.parse().ok()?;
    let value = u32::from(addr);
    let ones = value.leading_ones() as u8;
    if value.checked_shl(u32::from(ones)).unwrap_or(0) == 0 {
        Some(ones)
    } else {
        None
    }
}

/// Whether a process image name is Tor or its pluggable-transport helper.
///
/// Matches both the Windows (`tor.exe`, `lyrebird.exe`) and Unix
/// (`tor`, `lyrebird`) names.
pub fn is_tor_process_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "tor" | "tor.exe" | "lyrebird" | "lyrebird.exe"
    )
}

/// Extract the parent PID from `/proc/<pid>/stat` content.
///
/// The second field is the command in parentheses and may itself contain
/// spaces or parentheses, so parsing starts after the last `)`.
pub fn parse_proc_stat_ppid(stat: &str) -> Option<u32> {
    let close = stat.rfind(')')?;
    let rest = stat.get(close + 2..)?;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<u32>().ok()
}

/// Read `(pid, ppid)` pairs from a `/proc`-like directory.
pub fn scan_proc_table(proc_root: &std::path::Path) -> Vec<(u32, u32)> {
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut table = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        if let Some(ppid) = parse_proc_stat_ppid(&stat) {
            table.push((pid, ppid));
        }
    }
    table.sort_unstable();
    table
}

/// `root` followed by all of its descendants from a `(pid, ppid)` table.
///
/// The result has no duplicates and tolerates malformed/cyclic tables.
pub fn collect_descendants(processes: &[(u32, u32)], root: u32) -> Vec<u32> {
    let mut targets = vec![root];
    let mut index = 0;
    while index < targets.len() {
        let parent = targets[index];
        for (pid, ppid) in processes {
            if *ppid == parent && *pid != 0 && !targets.contains(pid) {
                targets.push(*pid);
            }
        }
        index += 1;
    }
    targets
}

/// Find Tor/`lyrebird` processes under a `/proc`-like directory.
///
/// Uses the `exe` symlink when readable and falls back to `comm` otherwise.
pub fn scan_proc_tor_processes(proc_root: &std::path::Path) -> Vec<crate::process::TorProcess> {
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let dir = entry.path();
        let comm = std::fs::read_to_string(dir.join("comm"))
            .unwrap_or_default()
            .trim()
            .to_owned();
        let exe = match std::fs::read_link(dir.join("exe")) {
            Ok(path) => path.to_string_lossy().into_owned(),
            Err(_) => comm.clone(),
        };
        let base = std::path::Path::new(&exe)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&comm)
            .trim_end_matches(" (deleted)")
            .to_owned();
        if !is_tor_process_name(&base) {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(dir.join("stat")) else {
            continue;
        };
        let Some(ppid) = parse_proc_stat_ppid(&stat) else {
            continue;
        };
        result.push(crate::process::TorProcess { pid, ppid, exe });
    }
    result.sort_by_key(|process| process.pid);
    result
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    use crate::error::PlatformError;
    use crate::tun::{RouteBackend, RouteEntry};
    use crate::wintun::TunDevice;

    pub const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    pub const IFF_TUN: libc::c_short = 0x0001;
    pub const IFF_NO_PI: libc::c_short = 0x1000;

    /// Linux TUN device backed by `/dev/net/tun`.
    pub struct LinuxTun {
        file: File,
        name: String,
    }

    impl LinuxTun {
        /// Open `/dev/net/tun` and create/attach the named interface.
        pub fn open(name: &str) -> Result<Self, PlatformError> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(crate::linux::LINUX_TUN_DEVICE)
                .map_err(|err| {
                    PlatformError::Other(format!(
                        "не удалось открыть {} (нужны права CAP_NET_ADMIN/root): {err}",
                        crate::linux::LINUX_TUN_DEVICE
                    ))
                })?;
            let mut ifreq = [0u8; 40];
            let bytes = name.as_bytes();
            let len = bytes.len().min(15);
            ifreq[..len].copy_from_slice(&bytes[..len]);
            let flags = (IFF_TUN | IFF_NO_PI).to_ne_bytes();
            ifreq[16..18].copy_from_slice(&flags);
            // SAFETY: valid fd and correctly sized ifreq buffer for TUNSETIFF.
            let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, ifreq.as_mut_ptr()) };
            if rc < 0 {
                return Err(PlatformError::Other(format!(
                    "ioctl TUNSETIFF failed: {}",
                    io::Error::last_os_error()
                )));
            }
            Ok(Self {
                file,
                name: name.to_owned(),
            })
        }
    }

    impl TunDevice for LinuxTun {
        fn read_packet(&self, timeout: Duration) -> Option<Vec<u8>> {
            let fd = self.file.as_raw_fd();
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
            // SAFETY: single valid pollfd; timeout in ms.
            let ready = unsafe { libc::poll(&mut pfd, 1, millis) };
            if ready <= 0 || (pfd.revents & libc::POLLIN) == 0 {
                return None;
            }
            let mut buf = vec![0u8; crate::tun::TUN_MTU_PACKET];
            let mut file = &self.file;
            match file.read(&mut buf) {
                Ok(n) if n > 0 => {
                    buf.truncate(n);
                    Some(buf)
                }
                _ => None,
            }
        }

        fn write_packet(&self, packet: &[u8]) -> bool {
            let mut file = &self.file;
            file.write_all(packet).is_ok()
        }

        fn name(&self) -> &str {
            &self.name
        }
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct LinuxRouteBackend;

    fn run_tool(program: &str, args: &[String]) -> Result<(), PlatformError> {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(PlatformError::Io)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(PlatformError::Other(format!(
                "{program} {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    }

    fn capture_tool(program: &str, args: &[String]) -> Result<String, PlatformError> {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(PlatformError::Io)?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(PlatformError::Other(format!(
                "{program} {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    }

    fn run(args: &[String]) -> Result<(), PlatformError> {
        run_tool("ip", args)
    }

    /// Whether `systemd-resolved` is reachable through `resolvectl`.
    ///
    /// When it is, DNS is configured per link with `resolvectl` (so the
    /// `/etc/resolv.conf` symlink into `/run/systemd/resolve/` is left alone);
    /// otherwise the backend falls back to editing `/etc/resolv.conf` directly.
    fn resolvectl_available() -> bool {
        std::process::Command::new("resolvectl")
            .arg("status")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    /// Configure DNS on a link via `systemd-resolved`.
    fn set_resolved_dns(adapter: &str, servers: &[String]) -> Result<(), PlatformError> {
        if servers.is_empty() {
            // `revert` clears DNS servers, routing domains and default-route
            // for the link, returning it to its defaults.
            return run_tool("resolvectl", &["revert".into(), adapter.into()]);
        }
        let mut dns_args = vec!["dns".to_owned(), adapter.to_owned()];
        dns_args.extend(servers.iter().cloned());
        run_tool("resolvectl", &dns_args)?;
        // Route every domain to this link so queries actually use the servers.
        run_tool(
            "resolvectl",
            &["domain".into(), adapter.into(), "~.".into()],
        )
    }

    fn gsettings_get_raw(schema: &str, key: &str) -> Option<String> {
        let output = std::process::Command::new("gsettings")
            .args(["get", schema, key])
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        if output.status.success() {
            Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
        } else {
            None
        }
    }

    fn gsettings_set_value(schema: &str, key: &str, value: &str) -> Result<(), PlatformError> {
        run_tool(
            "gsettings",
            &["set".into(), schema.into(), key.into(), value.into()],
        )
    }

    fn gsettings_required(schema: &str, key: &str) -> Result<String, PlatformError> {
        gsettings_get_raw(schema, key).ok_or_else(|| {
            PlatformError::Unsupported(
                "системный прокси GNOME (gsettings, схема org.gnome.system.proxy) недоступен"
                    .into(),
            )
        })
    }

    /// Whether `gsettings` can read the GNOME proxy schema.
    pub fn gsettings_available() -> bool {
        gsettings_get_raw(crate::linux::GSETTINGS_PROXY_SCHEMA, "mode").is_some()
    }

    /// Read the current GNOME (GSettings) system proxy state.
    pub fn read_gsettings_proxy() -> Result<crate::linux::GsettingsProxySnapshot, PlatformError> {
        use crate::linux::{parse_gsettings_string, parse_gsettings_strv, parse_gsettings_u16};

        let proxy = crate::linux::GSETTINGS_PROXY_SCHEMA;
        let http = crate::linux::GSETTINGS_HTTP_SCHEMA;
        let https = crate::linux::GSETTINGS_HTTPS_SCHEMA;
        let socks = crate::linux::GSETTINGS_SOCKS_SCHEMA;
        let get_string = |schema: &str, key: &str| -> Result<String, PlatformError> {
            let raw = gsettings_required(schema, key)?;
            Ok(parse_gsettings_string(&raw).unwrap_or_default())
        };
        let get_port = |schema: &str, key: &str| -> Result<u16, PlatformError> {
            let raw = gsettings_required(schema, key)?;
            Ok(parse_gsettings_u16(&raw).unwrap_or(0))
        };

        Ok(crate::linux::GsettingsProxySnapshot {
            mode: get_string(proxy, "mode")?,
            autoconfig_url: get_string(proxy, "autoconfig-url")?,
            use_same_proxy: gsettings_required(proxy, "use-same-proxy")?.trim() == "true",
            ignore_hosts: parse_gsettings_strv(&gsettings_required(proxy, "ignore-hosts")?),
            http_host: get_string(http, "host")?,
            http_port: get_port(http, "port")?,
            https_host: get_string(https, "host")?,
            https_port: get_port(https, "port")?,
            socks_host: get_string(socks, "host")?,
            socks_port: get_port(socks, "port")?,
        })
    }

    /// Write a full GNOME proxy state. Data keys are written before `mode` so
    /// desktop clients never observe `manual` with stale hosts mid-update.
    fn write_gsettings_proxy(
        snapshot: &crate::linux::GsettingsProxySnapshot,
    ) -> Result<(), PlatformError> {
        use crate::linux::{
            format_gsettings_strv, quote_gsettings_string, GSETTINGS_HTTPS_SCHEMA,
            GSETTINGS_HTTP_SCHEMA, GSETTINGS_PROXY_SCHEMA, GSETTINGS_SOCKS_SCHEMA,
        };

        gsettings_set_value(
            GSETTINGS_PROXY_SCHEMA,
            "autoconfig-url",
            &quote_gsettings_string(&snapshot.autoconfig_url),
        )?;
        gsettings_set_value(
            GSETTINGS_PROXY_SCHEMA,
            "ignore-hosts",
            &format_gsettings_strv(&snapshot.ignore_hosts),
        )?;
        gsettings_set_value(
            GSETTINGS_PROXY_SCHEMA,
            "use-same-proxy",
            if snapshot.use_same_proxy {
                "true"
            } else {
                "false"
            },
        )?;
        for (schema, host, port) in [
            (
                GSETTINGS_HTTP_SCHEMA,
                &snapshot.http_host,
                snapshot.http_port,
            ),
            (
                GSETTINGS_HTTPS_SCHEMA,
                &snapshot.https_host,
                snapshot.https_port,
            ),
            (
                GSETTINGS_SOCKS_SCHEMA,
                &snapshot.socks_host,
                snapshot.socks_port,
            ),
        ] {
            gsettings_set_value(schema, "host", &quote_gsettings_string(host))?;
            gsettings_set_value(schema, "port", &port.to_string())?;
        }
        gsettings_set_value(
            GSETTINGS_PROXY_SCHEMA,
            "mode",
            &quote_gsettings_string(&snapshot.mode),
        )
    }

    /// Enable the GNOME system proxy pointing HTTP/HTTPS at the Saya proxy
    /// port and SOCKS at the Tor SOCKS port, backing up the original state.
    pub fn enable_gsettings_proxy(
        http_port: u16,
        socks_port: u16,
        backup_file: &std::path::Path,
        bypass: Option<&str>,
    ) -> Result<crate::wininet::ProxySettings, PlatformError> {
        let original = read_gsettings_proxy()?;
        let extra = crate::linux::gsettings_extra_bypass(bypass);
        let target =
            crate::linux::gsettings_manual_snapshot(&original, http_port, socks_port, &extra);
        if !backup_file.is_file() {
            let bytes = serde_json::to_vec_pretty(&original)
                .map_err(|err| PlatformError::Other(err.to_string()))?;
            crate::wininet::write_backup_bytes(backup_file, &bytes)?;
        }
        write_gsettings_proxy(&target)?;
        Ok(target.to_proxy_settings())
    }

    /// Restore GNOME proxy settings from `backup_file`.
    ///
    /// Returns `false` when there is no backup. A corrupt backup is removed
    /// without touching settings (`true`); on write failure the backup is kept
    /// so the restore can be retried.
    pub fn restore_gsettings_proxy(backup_file: &std::path::Path) -> bool {
        let Ok(text) = std::fs::read_to_string(backup_file) else {
            return false;
        };
        let Ok(snapshot) = serde_json::from_str::<crate::linux::GsettingsProxySnapshot>(&text)
        else {
            let _ = std::fs::remove_file(backup_file);
            return true;
        };
        match write_gsettings_proxy(&snapshot) {
            Ok(()) => {
                let _ = std::fs::remove_file(backup_file);
                true
            }
            Err(_) => false,
        }
    }

    /// Configure a Linux TUN interface: assign the IPv4 address, set the MTU
    /// and bring the link up.
    pub fn configure_link(
        name: &str,
        address: &str,
        mask: &str,
        mtu: u32,
    ) -> Result<(), PlatformError> {
        let prefix = crate::linux::mask_to_prefix(mask)
            .ok_or_else(|| PlatformError::Other(format!("invalid IPv4 mask {mask}")))?;
        run(&[
            "addr".into(),
            "replace".into(),
            format!("{address}/{prefix}"),
            "dev".into(),
            name.into(),
        ])?;
        run(&[
            "link".into(),
            "set".into(),
            "dev".into(),
            name.into(),
            "mtu".into(),
            mtu.to_string(),
            "up".into(),
        ])
    }

    impl RouteBackend for LinuxRouteBackend {
        fn add_route(&self, route: &RouteEntry) -> Result<(), PlatformError> {
            if route.destination.contains(':') {
                run(&[
                    "-6".into(),
                    "route".into(),
                    "add".into(),
                    format!("{}/{}", route.destination, route.mask),
                    "dev".into(),
                    route.gateway.clone(),
                    "metric".into(),
                    "1".into(),
                ])
            } else {
                let prefix = crate::linux::mask_to_prefix(&route.mask).ok_or_else(|| {
                    PlatformError::Other(format!("invalid IPv4 mask {}", route.mask))
                })?;
                // `gateway` carries the interface name on Linux; TUN routes are
                // installed on-link (`dev`), never via a next-hop gateway.
                run(&[
                    "route".into(),
                    "add".into(),
                    format!("{}/{}", route.destination, prefix),
                    "dev".into(),
                    route.gateway.clone(),
                    "metric".into(),
                    "1".into(),
                ])
            }
        }

        fn delete_route(&self, route: &RouteEntry) -> Result<(), PlatformError> {
            if route.destination.contains(':') {
                run(&[
                    "-6".into(),
                    "route".into(),
                    "del".into(),
                    format!("{}/{}", route.destination, route.mask),
                    "dev".into(),
                    route.gateway.clone(),
                ])
            } else {
                let prefix = crate::linux::mask_to_prefix(&route.mask).ok_or_else(|| {
                    PlatformError::Other(format!("invalid IPv4 mask {}", route.mask))
                })?;
                run(&[
                    "route".into(),
                    "del".into(),
                    format!("{}/{}", route.destination, prefix),
                    "dev".into(),
                    route.gateway.clone(),
                ])
            }
        }

        fn snapshot_dns(&self, adapter: &str) -> Result<Vec<String>, PlatformError> {
            if resolvectl_available() {
                let output = capture_tool("resolvectl", &["dns".into(), adapter.into()])?;
                return Ok(crate::linux::parse_resolvectl_dns(&output, adapter));
            }
            let text = std::fs::read_to_string(crate::linux::RESOLV_CONF_PATH).unwrap_or_default();
            Ok(crate::linux::parse_resolv_conf(&text))
        }

        fn set_dns(&self, adapter: &str, servers: &[String]) -> Result<(), PlatformError> {
            if resolvectl_available() {
                return set_resolved_dns(adapter, servers);
            }
            std::fs::write(
                crate::linux::RESOLV_CONF_PATH,
                crate::linux::render_resolv_conf(servers),
            )
            .map_err(PlatformError::Io)
        }

        fn snapshot_dns_raw(&self, _adapter: &str) -> Option<String> {
            // With systemd-resolved the per-link state is restored via
            // `resolvectl revert`, not by rewriting a file.
            if resolvectl_available() {
                return None;
            }
            std::fs::read_to_string(crate::linux::RESOLV_CONF_PATH).ok()
        }

        fn restore_dns_raw(&self, adapter: &str, raw: &str) -> Result<(), PlatformError> {
            if resolvectl_available() {
                return set_resolved_dns(adapter, &[]);
            }
            std::fs::write(crate::linux::RESOLV_CONF_PATH, raw).map_err(PlatformError::Io)
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::{
    configure_link, enable_gsettings_proxy, gsettings_available, read_gsettings_proxy,
    restore_gsettings_proxy, LinuxRouteBackend, LinuxTun,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolv_conf_roundtrip_ignores_comments_and_garbage() {
        let parsed = parse_resolv_conf(
            "# comment\nnameserver 192.168.1.1\nsearch lan\nnameserver 2606:4700:4700::1111\nnameserver bogus\n",
        );
        assert_eq!(parsed, vec!["192.168.1.1", "2606:4700:4700::1111"]);
        let rendered = render_resolv_conf(&parsed);
        assert_eq!(parse_resolv_conf(&rendered), parsed);
    }

    #[test]
    fn resolvectl_dns_output_parser_selects_the_link() {
        let sample = "Link 2 (eth0): 192.168.1.1 192.168.1.2\n\
Link 9 (saya0): 10.66.0.53 2606:4700:4700::1111\n";
        assert_eq!(
            parse_resolvectl_dns(sample, "saya0"),
            vec!["10.66.0.53", "2606:4700:4700::1111"]
        );
        assert_eq!(
            parse_resolvectl_dns(sample, "eth0"),
            vec!["192.168.1.1", "192.168.1.2"]
        );
        // An empty link (fresh TUN interface) has no servers.
        assert!(parse_resolvectl_dns("Link 9 (saya0):\n", "saya0").is_empty());
        // `saya0` must not match `saya0extra`, and garbage tokens are skipped.
        assert!(parse_resolvectl_dns("Link 9 (saya0extra): 1.1.1.1\n", "saya0").is_empty());
        assert_eq!(
            parse_resolvectl_dns("Link 9 (saya0): bogus 1.1.1.1\n", "saya0"),
            vec!["1.1.1.1"]
        );
        assert!(parse_resolvectl_dns("", "saya0").is_empty());
    }

    #[test]
    fn proc_net_tcp_parser_finds_flow_inode() {
        // 0100007F:1F90 = 127.0.0.1:8080? port 0x1F90=8080; local 10.66.0.1 = 0100420A.
        let sample = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
 0: 0100420A:9C40 04030201:0050 01 00000000:00000000 00:00000000 00000000  1000        0 424242 1 0\n\
 1: 0100420A:9C40 04030201:01BB 06 00000000:00000000 00:00000000 00000000  1000        0 777777 1 0\n";
        let rows = parse_proc_net_table(sample);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].local_addr, std::net::Ipv4Addr::new(10, 66, 0, 1));
        assert_eq!(rows[0].local_port, 40000);
        assert_eq!(rows[0].remote_addr, std::net::Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(rows[0].remote_port, 80);
        assert_eq!(rows[0].state, 1);
        assert_eq!(rows[0].inode, 424242);
        assert_eq!(
            select_proc_tcp_inode(
                &rows,
                std::net::Ipv4Addr::new(10, 66, 0, 1),
                40000,
                std::net::Ipv4Addr::new(1, 2, 3, 4),
                80
            ),
            Some(424242)
        );
        assert!(parse_proc_addr("bogus").is_none());
    }

    #[test]
    fn proc_stat_ppid_handles_spaces_and_parentheses_in_comm() {
        assert_eq!(parse_proc_stat_ppid("1234 (tor) S 56 78 0 0"), Some(56));
        assert_eq!(parse_proc_stat_ppid("77 (a (b) c) R 1 2"), Some(1));
        assert_eq!(parse_proc_stat_ppid("garbage"), None);
        assert_eq!(parse_proc_stat_ppid("1 (x)"), None);
        assert_eq!(parse_proc_stat_ppid("1 (x) S"), None);
    }

    #[test]
    fn collect_descendants_walks_children_and_ignores_cycles() {
        let table = [
            (100, 1),
            (200, 100),
            (201, 200),
            (300, 100),
            (400, 1),
            (500, 501),
            (501, 500),
        ];
        let mut targets = collect_descendants(&table, 100);
        targets.sort_unstable();
        assert_eq!(targets, vec![100, 200, 201, 300]);
        // A reachable cycle cannot loop forever.
        assert_eq!(collect_descendants(&table, 400), vec![400]);
        assert_eq!(collect_descendants(&[(10, 10)], 10), vec![10]);
    }

    #[test]
    fn tor_process_name_matches_bundle_binaries() {
        assert!(is_tor_process_name("tor"));
        assert!(is_tor_process_name("tor.exe"));
        assert!(is_tor_process_name("lyrebird"));
        assert!(is_tor_process_name("LYREBIRD.EXE"));
        assert!(!is_tor_process_name("tor-browser"));
        assert!(!is_tor_process_name("torsocks"));
        assert!(!is_tor_process_name(""));
    }

    #[test]
    fn scan_proc_tree_finds_tor_and_lyrebird() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for (pid, comm, ppid) in [
            (100u32, "tor", 50u32),
            (200, "lyrebird", 100),
            (300, "bash", 1),
        ] {
            let proc_dir = root.join(pid.to_string());
            std::fs::create_dir_all(&proc_dir).unwrap();
            std::fs::write(proc_dir.join("comm"), format!("{comm}\n")).unwrap();
            std::fs::write(
                proc_dir.join("stat"),
                format!("{pid} ({comm}) S {ppid} 0 0"),
            )
            .unwrap();
        }
        std::fs::write(root.join("notapid"), "x").unwrap();

        let found = scan_proc_tor_processes(root);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].pid, 100);
        assert_eq!(found[0].ppid, 50);
        assert_eq!(found[0].exe, "tor");
        assert_eq!(found[1].pid, 200);
        assert_eq!(found[1].ppid, 100);
        assert_eq!(found[1].exe, "lyrebird");

        assert_eq!(scan_proc_table(root), vec![(100, 50), (200, 100), (300, 1)]);
        assert!(scan_proc_tor_processes(&root.join("missing")).is_empty());
    }

    #[test]
    fn gsettings_string_quoting_roundtrips() {
        for value in ["", "manual", "it's a \\ test", "line\nbreak", "кириллица"] {
            let quoted = quote_gsettings_string(value);
            assert!(quoted.starts_with('\'') && quoted.ends_with('\''));
            assert_eq!(parse_gsettings_string(&quoted).as_deref(), Some(value));
        }
        assert_eq!(
            parse_gsettings_string("'manual'").as_deref(),
            Some("manual")
        );
        assert_eq!(parse_gsettings_string("\"auto\"").as_deref(), Some("auto"));
        assert_eq!(parse_gsettings_string("manual"), None);
        assert_eq!(parse_gsettings_string("'unterminated"), None);
    }

    #[test]
    fn gsettings_int_parser_handles_gvariant_forms() {
        assert_eq!(parse_gsettings_u16("9080\n"), Some(9080));
        assert_eq!(parse_gsettings_u16("uint32 9150"), Some(9150));
        assert_eq!(parse_gsettings_u16("@u 8388"), Some(8388));
        assert_eq!(parse_gsettings_u16("@i 8080"), Some(8080));
        assert_eq!(parse_gsettings_u16("bogus"), None);
        assert_eq!(parse_gsettings_u16(""), None);
        assert_eq!(parse_gsettings_u16("70000"), None);
    }

    #[test]
    fn gsettings_strv_parser_and_formatter_roundtrip() {
        assert!(parse_gsettings_strv("@as []").is_empty());
        assert!(parse_gsettings_strv("[]").is_empty());
        assert_eq!(
            parse_gsettings_strv("['localhost', '127.0.0.1', '::1']"),
            vec!["localhost", "127.0.0.1", "::1"]
        );
        assert_eq!(
            parse_gsettings_strv("['it\\'s', \"quoted\", '.ru']"),
            vec!["it's", "quoted", ".ru"]
        );
        assert_eq!(parse_gsettings_strv("['a', 3, 'c']"), vec!["a", "c"]);

        let items = vec![
            "localhost".to_owned(),
            "it's".to_owned(),
            ".ru".to_owned(),
            "10.0.0.0/8".to_owned(),
        ];
        let rendered = format_gsettings_strv(&items);
        assert_eq!(rendered, "['localhost', 'it\\'s', '.ru', '10.0.0.0/8']");
        assert_eq!(parse_gsettings_strv(&rendered), items);
        assert_eq!(format_gsettings_strv(&[]), "[]");
        assert!(parse_gsettings_strv(&format_gsettings_strv(&[])).is_empty());
    }

    #[test]
    fn gsettings_manual_snapshot_merges_bypass_and_ports() {
        let original = GsettingsProxySnapshot {
            mode: "auto".to_owned(),
            autoconfig_url: "http://pac.local/proxy.pac".to_owned(),
            use_same_proxy: true,
            ignore_hosts: vec!["localhost".to_owned(), ".corp.local".to_owned()],
            http_host: "proxy.corp".to_owned(),
            http_port: 3128,
            https_host: "proxy.corp".to_owned(),
            https_port: 3128,
            socks_host: "socks.corp".to_owned(),
            socks_port: 1080,
        };
        let extra = vec![
            "localhost".to_owned(),
            ".ru".to_owned(),
            " .su ".to_owned(),
            String::new(),
        ];
        let target = gsettings_manual_snapshot(&original, 9080, 9150, &extra);
        assert_eq!(target.mode, "manual");
        assert!(!target.use_same_proxy);
        assert_eq!(target.autoconfig_url, "http://pac.local/proxy.pac");
        assert_eq!(
            target.ignore_hosts,
            vec!["localhost", ".corp.local", ".ru", ".su"]
        );
        assert_eq!(
            (target.http_host.as_str(), target.http_port),
            ("127.0.0.1", 9080)
        );
        assert_eq!(
            (target.https_host.as_str(), target.https_port),
            ("127.0.0.1", 9080)
        );
        assert_eq!(
            (target.socks_host.as_str(), target.socks_port),
            ("127.0.0.1", 9150)
        );

        let settings = target.to_proxy_settings();
        assert!(settings.enabled);
        assert_eq!(
            settings.server,
            "http=127.0.0.1:9080;https=127.0.0.1:9080;socks=127.0.0.1:9150"
        );
        assert_eq!(settings.override_list, "localhost;.corp.local;.ru;.su");
        assert_eq!(settings.pac, "http://pac.local/proxy.pac");

        let untouched = original.to_proxy_settings();
        assert!(!untouched.enabled);
        assert_eq!(
            untouched.server,
            "http=proxy.corp:3128;https=proxy.corp:3128;socks=socks.corp:1080"
        );

        // JSON roundtrip (backup file format) and tolerant missing fields.
        let json = serde_json::to_string(&target).unwrap();
        assert_eq!(
            serde_json::from_str::<GsettingsProxySnapshot>(&json).unwrap(),
            target
        );
        let partial: GsettingsProxySnapshot = serde_json::from_str("{}").unwrap();
        assert_eq!(partial.mode, "none");
        assert!(!partial.use_same_proxy);
        let legacy: GsettingsProxySnapshot =
            serde_json::from_str(r#"{"mode": "manual", "http_port": 1}"#).unwrap();
        assert_eq!(legacy.mode, "manual");
        assert_eq!(legacy.http_port, 1);
        assert!(legacy.ignore_hosts.is_empty());
    }

    #[test]
    fn gsettings_extra_bypass_uses_custom_or_default_list() {
        let custom = gsettings_extra_bypass(Some("only.local; *.test ;;"));
        assert_eq!(custom, vec!["only.local", "*.test"]);
        let defaults = gsettings_extra_bypass(None);
        assert_eq!(defaults, saya_core::gsettings_bypass());
        assert!(defaults.iter().any(|entry| entry.as_str() == ".ru"));
        assert!(defaults.iter().any(|entry| entry.as_str() == "localhost"));
    }
}
