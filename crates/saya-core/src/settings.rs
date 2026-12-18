//! User settings: modes, ports, inbound defaults and split-tunneling rules.
//!
//! `Settings` is persisted to `settings.json`. Loading is BOM-tolerant and
//! sanitises values; saving validates first and writes atomically.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::constants::{
    DEFAULT_CONTROL_PORT, DEFAULT_HTTP_PORT, DEFAULT_SHADOWSOCKS_LISTEN, DEFAULT_SOCKS_PORT,
    DEFAULT_WIREGUARD_LISTEN, DEFAULT_WIREGUARD_MTU, MAX_WIREGUARD_MTU, MIN_USER_PORT,
    MIN_WIREGUARD_MTU,
};
use crate::error::CoreError;

/// Tor transport mode (`tor_mode` in settings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TorMode {
    /// Try fresh bridges, last good mode, snowflake, obfs4 and direct in order.
    #[default]
    Auto,
    /// Fresh obfs4/WebTunnel bridges fetched through Moat.
    Fresh,
    /// Snowflake bridges.
    Snowflake,
    /// Built-in obfs4 bridges.
    Obfs4,
    /// Direct connection to the Tor network.
    Direct,
    /// User-supplied bridge lines.
    Custom,
}

impl TorMode {
    /// Canonical lowercase name used in settings, CLI and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Fresh => "fresh",
            Self::Snowflake => "snowflake",
            Self::Obfs4 => "obfs4",
            Self::Direct => "direct",
            Self::Custom => "custom",
        }
    }
}

impl fmt::Display for TorMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TorMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "fresh" => Ok(Self::Fresh),
            "snowflake" => Ok(Self::Snowflake),
            "obfs4" => Ok(Self::Obfs4),
            "direct" => Ok(Self::Direct),
            "custom" => Ok(Self::Custom),
            other => Err(format!("unknown Tor mode: {other}")),
        }
    }
}

/// How applications reach the Tor network (`work_mode` in settings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WorkMode {
    /// Use Tor's own SOCKS5/HTTP ports directly (optional system proxy).
    #[default]
    Proxy,
    /// Full system TUN tunnel through Tor.
    Tun,
    /// TUN tunnel with per-application Tor/Direct rules.
    TunSplit,
    /// WireGuard-compatible inbound server.
    Wireguard,
    /// Shadowsocks AEAD inbound server.
    Shadowsocks,
}

impl WorkMode {
    /// Canonical kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Tun => "tun",
            Self::TunSplit => "tun-split",
            Self::Wireguard => "wireguard",
            Self::Shadowsocks => "shadowsocks",
        }
    }

    /// Whether this mode requires a TUN device and elevated privileges.
    pub const fn requires_tun(self) -> bool {
        matches!(self, Self::Tun | Self::TunSplit)
    }
}

impl fmt::Display for WorkMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WorkMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "proxy" => Ok(Self::Proxy),
            "tun" => Ok(Self::Tun),
            "tun-split" => Ok(Self::TunSplit),
            "wireguard" => Ok(Self::Wireguard),
            "shadowsocks" => Ok(Self::Shadowsocks),
            other => Err(format!("unknown work mode: {other}")),
        }
    }
}

/// Default action for applications without an explicit rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SplitPolicy {
    /// Everything goes through Tor except listed rules.
    #[default]
    AllExceptListed,
    /// Only listed rules go through Tor; everything else goes direct.
    OnlyListed,
}

impl SplitPolicy {
    /// Canonical kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllExceptListed => "all-except-listed",
            Self::OnlyListed => "only-listed",
        }
    }

    /// Action used for a process that has no matching rule.
    pub const fn default_action(self) -> RuleAction {
        match self {
            Self::AllExceptListed => RuleAction::Tor,
            Self::OnlyListed => RuleAction::Direct,
        }
    }
}

/// Routing decision for a split-tunneling rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleAction {
    /// Send traffic through Tor.
    Tor,
    /// Send traffic directly (outside Tor).
    Direct,
}

impl RuleAction {
    /// Canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tor => "tor",
            Self::Direct => "direct",
        }
    }
}

/// How an [`AppRule`] is matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum MatchKind {
    /// Full path to the executable (preferred, safer).
    #[default]
    Path,
    /// Executable file name only (case-insensitive, weaker).
    Name,
}

/// One application rule for split tunneling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRule {
    /// Full executable path (`MatchKind::Path`) or file name (`MatchKind::Name`).
    pub app: String,
    /// Route through Tor or directly.
    pub action: RuleAction,
    /// Match mode; serialized under the `match` key.
    #[serde(default, rename = "match")]
    pub match_by: MatchKind,
}

/// Supported Shadowsocks AEAD methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum ShadowsocksMethod {
    /// AES-256-GCM.
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    /// ChaCha20-IETF-Poly1305.
    #[default]
    #[serde(rename = "chacha20-ietf-poly1305")]
    ChaCha20IetfPoly1305,
    /// Shadowsocks 2022 AES-256-GCM.
    #[serde(rename = "2022-blake3-aes-256-gcm")]
    Blake3Aes256Gcm,
}

impl ShadowsocksMethod {
    /// Canonical Shadowsocks method name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20IetfPoly1305 => "chacha20-ietf-poly1305",
            Self::Blake3Aes256Gcm => "2022-blake3-aes-256-gcm",
        }
    }
}

/// WireGuard inbound settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WireguardSettings {
    /// Listen address; defaults to loopback only.
    pub listen: String,
    /// Tunnel MTU (1280..=1500).
    pub mtu: u16,
}

impl Default for WireguardSettings {
    fn default() -> Self {
        Self {
            listen: DEFAULT_WIREGUARD_LISTEN.to_owned(),
            mtu: DEFAULT_WIREGUARD_MTU,
        }
    }
}

/// Shadowsocks inbound settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShadowsocksSettings {
    /// Listen address; defaults to loopback only.
    pub listen: String,
    /// AEAD method.
    pub method: ShadowsocksMethod,
}

impl Default for ShadowsocksSettings {
    fn default() -> Self {
        Self {
            listen: DEFAULT_SHADOWSOCKS_LISTEN.to_owned(),
            method: ShadowsocksMethod::default(),
        }
    }
}

/// Inbound mode settings grouped under `inbound`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct InboundSettings {
    /// WireGuard inbound.
    pub wireguard: WireguardSettings,
    /// Shadowsocks inbound.
    pub shadowsocks: ShadowsocksSettings,
}

/// Split-tunneling configuration grouped under `split_tunneling`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SplitTunnelingSettings {
    /// Policy for processes without a rule.
    pub policy: SplitPolicy,
    /// Ordered application rules.
    pub rules: Vec<AppRule>,
}

/// Persistent application settings (`settings.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// How Tor connects to the Tor network.
    pub tor_mode: TorMode,
    /// User-supplied bridge lines (used by `tor_mode = "custom"`).
    pub custom_bridges: String,
    /// Whether to configure the Windows system proxy in `proxy` mode.
    pub system_proxy: bool,
    /// Whether to connect automatically when the UI starts.
    pub auto_connect: bool,
    /// Tor SOCKS5 port.
    pub socks_port: u16,
    /// Tor HTTP CONNECT port.
    pub http_port: u16,
    /// Tor ControlPort.
    pub control_port: u16,
    /// Last Tor transport mode that completed bootstrap.
    #[serde(
        default,
        deserialize_with = "deserialize_last_good_mode",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_good_mode: Option<TorMode>,
    /// Optional manual Tor directory; empty means managed download.
    pub tor_dir: String,
    /// Optional upstream proxy (`socks5://`, `socks4a://`, `http://`, `https://`).
    pub upstream_proxy: String,
    /// Selected work mode.
    pub work_mode: WorkMode,
    /// Inbound mode settings.
    pub inbound: InboundSettings,
    /// Split-tunneling policy and rules.
    pub split_tunneling: SplitTunnelingSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            tor_mode: TorMode::Auto,
            custom_bridges: String::new(),
            system_proxy: true,
            auto_connect: false,
            socks_port: DEFAULT_SOCKS_PORT,
            http_port: DEFAULT_HTTP_PORT,
            control_port: DEFAULT_CONTROL_PORT,
            last_good_mode: None,
            tor_dir: String::new(),
            upstream_proxy: String::new(),
            work_mode: WorkMode::Proxy,
            inbound: InboundSettings::default(),
            split_tunneling: SplitTunnelingSettings::default(),
        }
    }
}

impl Settings {
    /// Repair recoverable values: whitespace, invalid/low ports, duplicate ports,
    /// duplicate rules and redundant `last_good_mode = auto`.
    ///
    /// Unrecoverable problems (custom mode without bridges, malformed upstream
    /// proxy or listen address) are reported by [`Settings::validate`].
    pub fn sanitize(&mut self) {
        self.custom_bridges = normalize_bridge_lines(&self.custom_bridges);
        self.tor_dir = self.tor_dir.trim().to_owned();
        self.upstream_proxy = self.upstream_proxy.trim().to_owned();

        if self.last_good_mode == Some(TorMode::Auto) {
            self.last_good_mode = None;
        }

        let mut used: Vec<u16> = Vec::with_capacity(5);
        self.socks_port = unique_port(self.socks_port, DEFAULT_SOCKS_PORT, &mut used);
        self.http_port = unique_port(self.http_port, DEFAULT_HTTP_PORT, &mut used);
        self.control_port = unique_port(self.control_port, DEFAULT_CONTROL_PORT, &mut used);

        let fallback_wg: SocketAddr = DEFAULT_WIREGUARD_LISTEN
            .parse()
            .expect("default WireGuard listen address is valid");
        let wg_addr = parse_or(self.inbound.wireguard.listen.trim(), fallback_wg);
        let wg_port = unique_port(wg_addr.port(), fallback_wg.port(), &mut used);
        self.inbound.wireguard.listen = SocketAddr::new(wg_addr.ip(), wg_port).to_string();

        let fallback_ss: SocketAddr = DEFAULT_SHADOWSOCKS_LISTEN
            .parse()
            .expect("default Shadowsocks listen address is valid");
        let ss_addr = parse_or(self.inbound.shadowsocks.listen.trim(), fallback_ss);
        let ss_port = unique_port(ss_addr.port(), fallback_ss.port(), &mut used);
        self.inbound.shadowsocks.listen = SocketAddr::new(ss_addr.ip(), ss_port).to_string();

        if !(MIN_WIREGUARD_MTU..=MAX_WIREGUARD_MTU).contains(&self.inbound.wireguard.mtu) {
            self.inbound.wireguard.mtu = DEFAULT_WIREGUARD_MTU;
        }

        let mut seen = HashSet::new();
        let mut rules = Vec::with_capacity(self.split_tunneling.rules.len());
        for rule in self.split_tunneling.rules.drain(..) {
            let app = rule.app.trim().to_owned();
            if app.is_empty() {
                continue;
            }
            let key = (app.to_ascii_lowercase(), rule.match_by as u8);
            if seen.insert(key) {
                rules.push(AppRule {
                    app,
                    action: rule.action,
                    match_by: rule.match_by,
                });
            }
        }
        self.split_tunneling.rules = rules;
    }

    /// Check settings for unrecoverable problems.
    pub fn validate(&self) -> Result<(), CoreError> {
        validate_port("socks_port", self.socks_port)?;
        validate_port("http_port", self.http_port)?;
        validate_port("control_port", self.control_port)?;

        let wg_addr = parse_listen("inbound.wireguard.listen", &self.inbound.wireguard.listen)?;
        let ss_addr = parse_listen(
            "inbound.shadowsocks.listen",
            &self.inbound.shadowsocks.listen,
        )?;

        let all = [
            ("socks_port", self.socks_port),
            ("http_port", self.http_port),
            ("control_port", self.control_port),
            ("inbound.wireguard.listen", wg_addr.port()),
            ("inbound.shadowsocks.listen", ss_addr.port()),
        ];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                if all[i].1 == all[j].1 {
                    return Err(CoreError::validation(format!(
                        "port conflict: {} and {} both use {}",
                        all[i].0, all[j].0, all[i].1
                    )));
                }
            }
        }

        if !(MIN_WIREGUARD_MTU..=MAX_WIREGUARD_MTU).contains(&self.inbound.wireguard.mtu) {
            return Err(CoreError::validation(format!(
                "inbound.wireguard.mtu must be in {MIN_WIREGUARD_MTU}..={MAX_WIREGUARD_MTU}"
            )));
        }

        if contains_control_chars(&self.tor_dir) {
            return Err(CoreError::validation(
                "tor_dir must not contain control characters",
            ));
        }

        if self.tor_mode == TorMode::Custom {
            if self.custom_bridges.is_empty() {
                return Err(CoreError::validation(
                    "custom_bridges must not be empty when tor_mode is custom",
                ));
            }
            validate_bridge_lines(&self.custom_bridges)?;
        } else if !self.custom_bridges.is_empty() {
            validate_bridge_lines(&self.custom_bridges)?;
        }

        if contains_control_chars(&self.upstream_proxy) {
            return Err(CoreError::validation(
                "upstream_proxy must not contain control characters",
            ));
        }
        if !self.upstream_proxy.is_empty() {
            validate_upstream_proxy(&self.upstream_proxy)?;
        }

        for (index, rule) in self.split_tunneling.rules.iter().enumerate() {
            if rule.app.trim().is_empty() {
                return Err(CoreError::validation(format!(
                    "split_tunneling.rules[{index}].app must not be empty"
                )));
            }
            if contains_control_chars(&rule.app) {
                return Err(CoreError::validation(format!(
                    "split_tunneling.rules[{index}].app must not contain control characters"
                )));
            }
            if rule.match_by == MatchKind::Name
                && (rule.app.contains('/') || rule.app.contains('\\'))
            {
                return Err(CoreError::validation(format!(
                    "split_tunneling.rules[{index}] uses name matching but contains a path separator"
                )));
            }
        }

        Ok(())
    }

    /// Parse settings from JSON bytes, tolerating a UTF-8 BOM.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self::default());
        }
        let mut settings: Self = serde_json::from_slice(bytes)?;
        settings.sanitize();
        settings.validate()?;
        Ok(settings)
    }

    /// Load `settings.json`; a missing file yields defaults.
    pub fn load(path: &Path) -> Result<Self, CoreError> {
        match fs::read(path) {
            Ok(bytes) => Self::from_json_bytes(&bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err.into()),
        }
    }

    /// Serialize to pretty JSON with a trailing newline.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, CoreError> {
        self.validate()?;
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Validate and atomically write `settings.json` (temp file + replace).
    pub fn save(&self, path: &Path) -> Result<(), CoreError> {
        let bytes = self.to_json_bytes()?;
        atomic_write(path, &bytes)?;
        Ok(())
    }
}

fn deserialize_last_good_mode<'de, D>(deserializer: D) -> Result<Option<TorMode>, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de::Error as _;

    let raw = Option::<String>::deserialize(deserializer)?;
    match raw.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(value) => TorMode::from_str(value).map(Some).map_err(D::Error::custom),
    }
}

fn normalize_bridge_lines(value: &str) -> String {
    value
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_or(value: &str, fallback: SocketAddr) -> SocketAddr {
    value.parse().unwrap_or(fallback)
}

fn unique_port(preferred: u16, fallback: u16, used: &mut Vec<u16>) -> u16 {
    let start = if preferred >= MIN_USER_PORT {
        preferred
    } else {
        fallback
    };
    for port in start..=u16::MAX {
        if !used.contains(&port) {
            used.push(port);
            return port;
        }
    }
    // Wrap around from the minimum user port. With at most five used ports
    // this always finds a free value.
    for candidate in MIN_USER_PORT..start {
        if !used.contains(&candidate) {
            used.push(candidate);
            return candidate;
        }
    }
    unreachable!("port space exhausted")
}

fn validate_port(name: &str, port: u16) -> Result<(), CoreError> {
    if port < MIN_USER_PORT {
        return Err(CoreError::validation(format!(
            "{name} must be in {MIN_USER_PORT}..=65535, got {port}"
        )));
    }
    Ok(())
}

fn parse_listen(name: &str, value: &str) -> Result<SocketAddr, CoreError> {
    let addr: SocketAddr = value.trim().parse().map_err(|_| {
        CoreError::validation(format!(
            "{name} must be an IP socket address like 127.0.0.1:51820"
        ))
    })?;
    if addr.port() < MIN_USER_PORT {
        return Err(CoreError::validation(format!(
            "{name} port must be in {MIN_USER_PORT}..=65535"
        )));
    }
    Ok(addr)
}

fn contains_control_chars(value: &str) -> bool {
    value.chars().any(|ch| ch.is_control())
}

fn validate_bridge_lines(value: &str) -> Result<(), CoreError> {
    for (index, line) in value.lines().enumerate() {
        if line.chars().any(|ch| ch.is_control()) {
            return Err(CoreError::validation(format!(
                "custom_bridges line {} contains control characters",
                index + 1
            )));
        }
        let mut tokens = line.split_whitespace();
        let first = tokens.next().unwrap_or_default();
        let transport = if first.eq_ignore_ascii_case("bridge") {
            tokens.next().unwrap_or_default()
        } else {
            first
        };
        if !matches!(
            transport.to_ascii_lowercase().as_str(),
            "obfs4" | "webtunnel" | "snowflake" | "meek_lite"
        ) {
            return Err(CoreError::validation(format!(
                "custom_bridges line {} has unsupported transport; expected one of obfs4, webtunnel, snowflake, meek_lite",
                index + 1
            )));
        }
    }
    Ok(())
}

/// Validate an upstream proxy URL without credentials.
///
/// Accepted forms: `socks5://host:port`, `socks4a://host:port`,
/// `http://host:port`, `https://host:port`. Userinfo (`@`), paths, queries,
/// fragments, whitespace and ports below 1024 are rejected.
pub fn validate_upstream_proxy(value: &str) -> Result<(), CoreError> {
    let invalid = |reason: &str| CoreError::validation(format!("upstream_proxy: {reason}"));

    if value
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(invalid("must not contain whitespace or control characters"));
    }
    let (scheme, rest) = value
        .split_once("://")
        .ok_or_else(|| invalid("expected scheme://host:port"))?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "socks5" | "socks4a" | "http" | "https") {
        return Err(invalid(
            "supported schemes are socks5, socks4a, http and https",
        ));
    }
    if rest.is_empty() {
        return Err(invalid("host:port is missing"));
    }
    if rest.contains('@') {
        return Err(invalid("credentials in upstream_proxy are not supported"));
    }
    if rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(invalid("path, query and fragment are not allowed"));
    }
    let (host, port) = split_host_port(rest).ok_or_else(|| invalid("expected host:port"))?;
    if host.is_empty() {
        return Err(invalid("host is empty"));
    }
    if !host_is_valid(host) {
        return Err(invalid("host must be an IP address or hostname"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| invalid("port is not a valid number"))?;
    if port < MIN_USER_PORT {
        return Err(invalid(
            "port must be in 1024..=65535 (privileged ports are not allowed)",
        ));
    }
    Ok(())
}

fn split_host_port(rest: &str) -> Option<(&str, &str)> {
    if let Some(rest) = rest.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?;
        return Some((host, port));
    }
    let (host, port) = rest.rsplit_once(':')?;
    Some((host, port))
}

fn host_is_valid(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

/// Atomically write `bytes` to `path` via a sibling temporary file and rename.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| CoreError::validation("target path has no valid file name"))?;
    let tmp = match parent {
        Some(parent) => parent.join(format!(".{file_name}.tmp-{}", std::process::id())),
        None => Path::new(&format!(".{file_name}.tmp-{}", std::process::id())).to_path_buf(),
    };

    let write_result = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::field_reassign_with_default)]

    use super::*;
    use crate::constants::APP_VERSION;

    #[test]
    fn defaults_are_valid_and_have_expected_ports() {
        let settings = Settings::default();
        settings.validate().expect("defaults must validate");
        assert_eq!(settings.tor_mode, TorMode::Auto);
        assert_eq!(settings.work_mode, WorkMode::Proxy);
        assert_eq!(settings.socks_port, 9150);
        assert_eq!(settings.http_port, 9080);
        assert_eq!(settings.control_port, 9151);
        assert_eq!(settings.inbound.wireguard.listen, "127.0.0.1:51820");
        assert_eq!(settings.inbound.shadowsocks.listen, "127.0.0.1:8388");
        assert_eq!(
            settings.split_tunneling.policy,
            SplitPolicy::AllExceptListed
        );
        assert!(settings.custom_bridges.is_empty());
    }

    #[test]
    fn json_roundtrip_preserves_settings() {
        let mut settings = Settings::default();
        settings.tor_mode = TorMode::Snowflake;
        settings.work_mode = WorkMode::TunSplit;
        settings.last_good_mode = Some(TorMode::Obfs4);
        settings.split_tunneling.policy = SplitPolicy::OnlyListed;
        settings.split_tunneling.rules = vec![
            AppRule {
                app: r"C:\Program Files\App\app.exe".into(),
                action: RuleAction::Tor,
                match_by: MatchKind::Path,
            },
            AppRule {
                app: "game.exe".into(),
                action: RuleAction::Direct,
                match_by: MatchKind::Name,
            },
        ];

        let bytes = settings.to_json_bytes().expect("serialize");
        let parsed = Settings::from_json_bytes(&bytes).expect("parse");
        assert_eq!(parsed, settings);
    }

    #[test]
    fn deserializes_documented_architecture_example() {
        let json = br#"{
            "tor_mode": "auto",
            "custom_bridges": "",
            "system_proxy": true,
            "auto_connect": false,
            "socks_port": 9150,
            "http_port": 9080,
            "control_port": 9151,
            "last_good_mode": "",
            "tor_dir": "",
            "upstream_proxy": "",
            "work_mode": "proxy",
            "inbound": {
                "wireguard": { "listen": "127.0.0.1:51820", "mtu": 1400 },
                "shadowsocks": { "listen": "127.0.0.1:8388", "method": "chacha20-ietf-poly1305" }
            },
            "split_tunneling": {
                "policy": "all-except-listed",
                "rules": [
                    { "app": "C:\\Program Files\\App\\app.exe", "action": "direct", "match": "path" }
                ]
            }
        }"#;
        let settings = Settings::from_json_bytes(json).expect("parse example");
        assert_eq!(settings.last_good_mode, None);
        assert_eq!(settings.work_mode, WorkMode::Proxy);
        assert_eq!(settings.split_tunneling.rules.len(), 1);
        assert_eq!(settings.split_tunneling.rules[0].action, RuleAction::Direct);
        assert_eq!(settings.split_tunneling.rules[0].match_by, MatchKind::Path);
    }

    #[test]
    fn bom_and_missing_fields_are_tolerated() {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(br#"{"tor_mode":"direct","socks_port":9250}"#);
        let settings = Settings::from_json_bytes(&bytes).expect("parse with BOM");
        assert_eq!(settings.tor_mode, TorMode::Direct);
        assert_eq!(settings.socks_port, 9250);
        assert_eq!(settings.http_port, 9080);
        assert_eq!(settings.work_mode, WorkMode::Proxy);
    }

    #[test]
    fn empty_file_is_default_and_empty_whitespace_is_default() {
        assert_eq!(
            Settings::from_json_bytes(b"").expect("empty"),
            Settings::default()
        );
        assert_eq!(
            Settings::from_json_bytes(b" \r\n\t").expect("whitespace"),
            Settings::default()
        );
    }

    #[test]
    fn invalid_json_is_an_error() {
        let err = Settings::from_json_bytes(b"{not json").expect_err("must fail");
        assert!(matches!(err, CoreError::Json(_)));
    }

    #[test]
    fn low_ports_and_conflicts_are_sanitized() {
        let mut settings = Settings::default();
        settings.socks_port = 80;
        settings.http_port = 9150;
        settings.control_port = 9150;
        settings.inbound.wireguard.listen = "127.0.0.1:9150".into();
        settings.inbound.shadowsocks.listen = "not-an-address".into();
        settings.inbound.wireguard.mtu = 10;
        settings.last_good_mode = Some(TorMode::Auto);
        settings.sanitize();

        settings
            .validate()
            .expect("sanitized settings must validate");
        assert_eq!(settings.socks_port, 9150);
        assert_eq!(settings.http_port, 9151);
        assert_eq!(settings.control_port, 9152);
        assert_ne!(settings.inbound.wireguard.listen, "127.0.0.1:9150");
        assert_eq!(settings.inbound.shadowsocks.listen, "127.0.0.1:8388");
        assert_eq!(settings.inbound.wireguard.mtu, DEFAULT_WIREGUARD_MTU);
        assert_eq!(settings.last_good_mode, None);
    }

    #[test]
    fn sanitize_normalizes_bridges_and_deduplicates_rules() {
        let mut settings = Settings::default();
        settings.custom_bridges =
            "  obfs4 1.2.3.4:443 AABB cert=abc  \r\n\r\n Bridge snowflake 1.2.3.4:80  \n".into();
        settings.tor_dir = "  C:\\Tor  ".into();
        settings.upstream_proxy = "  socks5://127.0.0.1:1080  ".into();
        settings.split_tunneling.rules = vec![
            AppRule {
                app: " C:\\App\\app.exe ".into(),
                action: RuleAction::Direct,
                match_by: MatchKind::Path,
            },
            AppRule {
                app: "c:\\app\\APP.EXE".into(),
                action: RuleAction::Tor,
                match_by: MatchKind::Path,
            },
            AppRule {
                app: "   ".into(),
                action: RuleAction::Tor,
                match_by: MatchKind::Name,
            },
        ];
        settings.sanitize();

        assert_eq!(
            settings.custom_bridges,
            "obfs4 1.2.3.4:443 AABB cert=abc\nBridge snowflake 1.2.3.4:80"
        );
        assert_eq!(settings.tor_dir, "C:\\Tor");
        assert_eq!(settings.upstream_proxy, "socks5://127.0.0.1:1080");
        assert_eq!(settings.split_tunneling.rules.len(), 1);
        assert_eq!(settings.split_tunneling.rules[0].app, "C:\\App\\app.exe");
        settings.validate().expect("validate");
    }

    #[test]
    fn custom_mode_requires_bridges() {
        let mut settings = Settings::default();
        settings.tor_mode = TorMode::Custom;
        settings.custom_bridges = "  \n ".into();
        settings.sanitize();
        let err = settings.validate().expect_err("custom without bridges");
        assert!(err.to_string().contains("custom_bridges"));
    }

    #[test]
    fn unsupported_bridge_transport_is_rejected() {
        let mut settings = Settings::default();
        settings.tor_mode = TorMode::Custom;
        settings.custom_bridges = "vanilla 1.2.3.4:443".into();
        let err = settings.validate().expect_err("vanilla unsupported");
        assert!(err.to_string().contains("unsupported transport"));

        settings.custom_bridges = "obfs4 1.2.3.4:443 AABB cert=abc".into();
        settings.validate().expect("obfs4 ok");
    }

    #[test]
    fn upstream_proxy_validation_accepts_supported_forms() {
        for value in [
            "socks5://127.0.0.1:1080",
            "socks4a://127.0.0.1:1080",
            "http://proxy.local:8080",
            "https://proxy.local:8443",
            "socks5://[::1]:1080",
        ] {
            validate_upstream_proxy(value).unwrap_or_else(|e| panic!("{value}: {e}"));
        }
    }

    #[test]
    fn upstream_proxy_validation_rejects_bad_forms() {
        for value in [
            "127.0.0.1:1080",
            "ftp://127.0.0.1:1080",
            "socks5://user:pass@127.0.0.1:1080",
            "socks5://127.0.0.1:80",
            "socks5://127.0.0.1",
            "socks5://127.0.0.1:1080/path",
            "socks5://127.0.0.1:99999",
            "socks5://127.0.0.1:1080 extra",
            "socks5://[::1:1080",
            "socks5://:1080",
        ] {
            assert!(
                validate_upstream_proxy(value).is_err(),
                "expected rejection: {value}"
            );
        }
    }

    #[test]
    fn listen_address_must_be_ip_socket_address() {
        let mut settings = Settings::default();
        settings.inbound.wireguard.listen = "localhost:51820".into();
        let err = settings.validate().expect_err("hostname listen must fail");
        assert!(err.to_string().contains("wireguard.listen"));
    }

    #[test]
    fn invalid_mtu_is_rejected() {
        let mut settings = Settings::default();
        settings.inbound.wireguard.mtu = 9000;
        let err = settings.validate().expect_err("mtu");
        assert!(err.to_string().contains("mtu"));
    }

    #[test]
    fn name_rule_with_path_separator_is_rejected() {
        let mut settings = Settings::default();
        settings.split_tunneling.rules.push(AppRule {
            app: r"C:\App\app.exe".into(),
            action: RuleAction::Direct,
            match_by: MatchKind::Name,
        });
        let err = settings.validate().expect_err("name with path");
        assert!(err.to_string().contains("path separator"));
    }

    #[test]
    fn control_characters_are_rejected_in_strings() {
        let mut settings = Settings::default();
        settings.tor_dir = "C:\\Tor\nSocksPort 0.0.0.0:9150".into();
        assert!(settings.validate().is_err());

        let mut settings = Settings::default();
        settings.upstream_proxy = "socks5://127.0.0.1:1080\n".into();
        assert!(settings.validate().is_err());
    }

    #[test]
    fn save_and_load_roundtrip_creates_directories() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("nested").join("settings.json");
        let mut settings = Settings::default();
        settings.tor_mode = TorMode::Obfs4;
        settings.split_tunneling.rules.push(AppRule {
            app: "browser.exe".into(),
            action: RuleAction::Direct,
            match_by: MatchKind::Name,
        });
        settings.save(&path).expect("save");
        assert!(path.is_file());

        let loaded = Settings::load(&path).expect("load");
        assert_eq!(loaded, settings);
        // No temporary files are left behind.
        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[test]
    fn save_overwrites_existing_file() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("settings.json");
        let mut first = Settings::default();
        first.socks_port = 9250;
        first.save(&path).expect("first save");
        let mut second = Settings::default();
        second.socks_port = 9350;
        second.save(&path).expect("second save");
        let loaded = Settings::load(&path).expect("load");
        assert_eq!(loaded.socks_port, 9350);
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.ends_with('\n'));
        assert!(raw.contains("\"socks_port\": 9350"));
    }

    #[test]
    fn save_rejects_invalid_settings_without_touching_file() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("settings.json");
        Settings::default().save(&path).expect("seed");
        let before = fs::read(&path).unwrap();

        let mut invalid = Settings::default();
        invalid.tor_mode = TorMode::Custom;
        invalid.custom_bridges.clear();
        assert!(invalid.save(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn load_missing_file_returns_defaults() {
        let temp = tempfile::tempdir().expect("tempdir");
        let loaded = Settings::load(&temp.path().join("missing.json")).expect("defaults");
        assert_eq!(loaded, Settings::default());
    }

    #[test]
    fn load_with_bom_and_crlf_works() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("settings.json");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(
            b"{\r\n  \"tor_mode\": \"direct\",\r\n  \"socks_port\": 9250\r\n}\r\n",
        );
        fs::write(&path, bytes).unwrap();
        let loaded = Settings::load(&path).expect("load");
        assert_eq!(loaded.tor_mode, TorMode::Direct);
        assert_eq!(loaded.socks_port, 9250);
    }

    #[test]
    fn load_sanitizes_on_disk_values() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("settings.json");
        fs::write(
            &path,
            br#"{"socks_port":80,"http_port":80,"control_port":80,"last_good_mode":"auto"}"#,
        )
        .unwrap();
        let loaded = Settings::load(&path).expect("load");
        assert_eq!(loaded.socks_port, 9150);
        assert_eq!(loaded.http_port, 9080);
        assert_eq!(loaded.control_port, 9151);
        assert_eq!(loaded.last_good_mode, None);
    }

    #[test]
    fn modes_roundtrip_strings() {
        for mode in [
            TorMode::Auto,
            TorMode::Fresh,
            TorMode::Snowflake,
            TorMode::Obfs4,
            TorMode::Direct,
            TorMode::Custom,
        ] {
            assert_eq!(mode.as_str().parse::<TorMode>().unwrap(), mode);
        }
        for mode in [
            WorkMode::Proxy,
            WorkMode::Tun,
            WorkMode::TunSplit,
            WorkMode::Wireguard,
            WorkMode::Shadowsocks,
        ] {
            assert_eq!(mode.as_str().parse::<WorkMode>().unwrap(), mode);
        }
        assert!(WorkMode::Tun.requires_tun());
        assert!(WorkMode::TunSplit.requires_tun());
        assert!(!WorkMode::Proxy.requires_tun());
        assert!(!WorkMode::Wireguard.requires_tun());
        assert!(!WorkMode::Shadowsocks.requires_tun());
    }

    #[test]
    fn policy_default_actions_match_semantics() {
        assert_eq!(
            SplitPolicy::AllExceptListed.default_action(),
            RuleAction::Tor
        );
        assert_eq!(SplitPolicy::OnlyListed.default_action(), RuleAction::Direct);
    }

    #[test]
    fn version_constant_is_exposed() {
        assert!(!APP_VERSION.is_empty());
    }
}
