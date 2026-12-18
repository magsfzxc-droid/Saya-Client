//! Typed lifecycle events and states shared by the daemon and frontends.

use serde::{Deserialize, Serialize};

use crate::settings::{RuleAction, TorMode};

/// High-level lifecycle state of the Saya daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonState {
    /// Nothing is running.
    Idle,
    /// Checking the environment, preparing Tor bundle and ports.
    Preparing,
    /// Launching Tor and waiting for bootstrap.
    Connecting,
    /// Tor is bootstrapped and the selected work mode is active.
    Connected,
    /// Stopping inbounds, Tor and restoring system state.
    Disconnecting,
    /// Operation failed; see the accompanying message and hints.
    Error,
}

impl DaemonState {
    /// Canonical snake_case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Preparing => "preparing",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Disconnecting => "disconnecting",
            Self::Error => "error",
        }
    }
}

/// Log severity levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Ok,
    Debug,
    Trace,
}

impl LogLevel {
    /// Canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Ok => "ok",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

/// Kind of a local inbound service/status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InboundKind {
    /// Direct use of Tor's SOCKS5/HTTP ports.
    Proxy,
    /// WireGuard-compatible UDP inbound.
    Wireguard,
    /// Shadowsocks AEAD TCP inbound.
    Shadowsocks,
}

impl InboundKind {
    /// Canonical kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Wireguard => "wireguard",
            Self::Shadowsocks => "shadowsocks",
        }
    }
}

/// Listening ports of active inbound services.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InboundPorts {
    /// WireGuard UDP port when active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<u16>,
    /// Shadowsocks TCP port when active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadowsocks: Option<u16>,
}

/// Typed daemon event delivered to TUI/CLI/API subscribers.
///
/// Destination domains, IPs and secrets must never be put into `Log` at
/// `info` level; `ExitIp` and `RuleMatched` are explicit structured events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DaemonEvent {
    /// Lifecycle state transition.
    StateChanged {
        state: DaemonState,
        message: String,
        #[serde(default)]
        hints: Vec<String>,
    },
    /// Bootstrap or preparation progress (0..=100).
    Progress { percent: u8, detail: String },
    /// One Tor transport attempt inside a mode sequence.
    Attempt {
        tor_mode: TorMode,
        index: u8,
        total: u8,
        via_local_proxy: bool,
    },
    /// Allocated Tor and inbound ports.
    Ports {
        socks: u16,
        http: u16,
        control: u16,
        inbound: InboundPorts,
    },
    /// Exit IP check result.
    ExitIp {
        ip: Option<String>,
        is_tor: Option<bool>,
        country: Option<String>,
        country_name: Option<String>,
        city: Option<String>,
        org: Option<String>,
        error: Option<String>,
    },
    /// Log line (without destination addresses/secrets at `info`).
    Log {
        level: LogLevel,
        target: String,
        text: String,
    },
    /// Inbound service status change.
    InboundStatus {
        kind: InboundKind,
        running: bool,
        listen: String,
        connections: u32,
    },
    /// A split-tunneling rule matched a process.
    RuleMatched { process: String, action: RuleAction },
}

impl DaemonEvent {
    /// Short event name for logs/tests.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::StateChanged { .. } => "state_changed",
            Self::Progress { .. } => "progress",
            Self::Attempt { .. } => "attempt",
            Self::Ports { .. } => "ports",
            Self::ExitIp { .. } => "exit_ip",
            Self::Log { .. } => "log",
            Self::InboundStatus { .. } => "inbound_status",
            Self::RuleMatched { .. } => "rule_matched",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_serialize_with_type_tag() {
        let event = DaemonEvent::StateChanged {
            state: DaemonState::Connected,
            message: "Tor is ready".into(),
            hints: vec![],
        };
        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(value["type"], "state_changed");
        assert_eq!(value["state"], "connected");
        assert_eq!(value["message"], "Tor is ready");
        assert_eq!(value["hints"], serde_json::json!([]));

        let roundtrip: DaemonEvent = serde_json::from_value(value).unwrap();
        assert_eq!(roundtrip, event);
    }

    #[test]
    fn attempt_and_ports_events_roundtrip() {
        let attempt = DaemonEvent::Attempt {
            tor_mode: TorMode::Snowflake,
            index: 2,
            total: 5,
            via_local_proxy: true,
        };
        let value = serde_json::to_value(&attempt).unwrap();
        assert_eq!(value["type"], "attempt");
        assert_eq!(value["tor_mode"], "snowflake");
        assert_eq!(value["via_local_proxy"], true);
        assert_eq!(
            serde_json::from_value::<DaemonEvent>(value).unwrap(),
            attempt
        );

        let ports = DaemonEvent::Ports {
            socks: 9150,
            http: 9080,
            control: 9151,
            inbound: InboundPorts {
                wireguard: Some(51820),
                shadowsocks: None,
            },
        };
        let value = serde_json::to_value(&ports).unwrap();
        assert_eq!(value["type"], "ports");
        assert_eq!(value["inbound"]["wireguard"], 51820);
        assert!(value["inbound"].get("shadowsocks").is_none());
        assert_eq!(serde_json::from_value::<DaemonEvent>(value).unwrap(), ports);
    }

    #[test]
    fn exit_ip_event_omits_explicit_nulls_only_if_serializer_allows() {
        let event = DaemonEvent::ExitIp {
            ip: Some("185.220.101.1".into()),
            is_tor: Some(true),
            country: Some("DE".into()),
            country_name: Some("Германия".into()),
            city: None,
            org: None,
            error: None,
        };
        let json = serde_json::to_string(&event).unwrap();
        let parsed: DaemonEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, event);
    }

    #[test]
    fn log_and_inbound_events_serialize_kebab_or_lowercase() {
        let log = DaemonEvent::Log {
            level: LogLevel::Info,
            target: "saya_tor::supervisor".into(),
            text: "bootstrap 100%".into(),
        };
        let value = serde_json::to_value(&log).unwrap();
        assert_eq!(value["type"], "log");
        assert_eq!(value["level"], "info");

        let ok = DaemonEvent::Log {
            level: LogLevel::Ok,
            target: "saya_tor::manager".into(),
            text: "connected".into(),
        };
        let value = serde_json::to_value(&ok).unwrap();
        assert_eq!(value["level"], "ok");
        assert_eq!(LogLevel::Ok.as_str(), "ok");

        let status = DaemonEvent::InboundStatus {
            kind: InboundKind::Shadowsocks,
            running: true,
            listen: "127.0.0.1:8388".into(),
            connections: 3,
        };
        let value = serde_json::to_value(&status).unwrap();
        assert_eq!(value["type"], "inbound_status");
        assert_eq!(value["kind"], "shadowsocks");
        assert_eq!(value["running"], true);
        assert_eq!(value["connections"], 3);
    }

    #[test]
    fn rule_matched_event_roundtrips() {
        let event = DaemonEvent::RuleMatched {
            process: "browser.exe".into(),
            action: RuleAction::Direct,
        };
        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(value["type"], "rule_matched");
        assert_eq!(value["action"], "direct");
        assert_eq!(serde_json::from_value::<DaemonEvent>(value).unwrap(), event);
        assert_eq!(event.kind(), "rule_matched");
    }

    #[test]
    fn event_kinds_are_stable() {
        let events = [
            DaemonEvent::Progress {
                percent: 50,
                detail: "bootstrapping".into(),
            },
            DaemonEvent::ExitIp {
                ip: None,
                is_tor: None,
                country: None,
                country_name: None,
                city: None,
                org: None,
                error: Some("timeout".into()),
            },
        ];
        assert_eq!(events[0].kind(), "progress");
        assert_eq!(events[1].kind(), "exit_ip");
    }
}
