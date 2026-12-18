//! Core domain types shared by all Saya Client crates.
//!
//! This crate must stay platform-independent: no OS calls, no network I/O.

#![forbid(unsafe_code)]

pub mod constants;
pub mod error;
pub mod events;
pub mod paths;
pub mod settings;

pub use constants::{APP_ID, APP_NAME, APP_VERSION};
pub use error::CoreError;
pub use events::{DaemonEvent, DaemonState, InboundKind, InboundPorts, LogLevel};
pub use paths::AppPaths;
pub use settings::{
    atomic_write, validate_upstream_proxy, AppRule, InboundSettings, MatchKind, RuleAction,
    Settings, ShadowsocksMethod, ShadowsocksSettings, SplitPolicy, SplitTunnelingSettings, TorMode,
    WireguardSettings, WorkMode,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_metadata_is_set() {
        assert_eq!(APP_NAME, "Saya Client");
        assert_eq!(APP_ID, "Saya");
        assert!(!APP_VERSION.is_empty());
    }
}
