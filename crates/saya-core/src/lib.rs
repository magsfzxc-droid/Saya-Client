//! Core domain types shared by all Saya Client crates.
//!
//! This crate must stay platform-independent: no OS calls, no network I/O.

#![forbid(unsafe_code)]

pub mod bridges;
pub mod bypass;
pub mod constants;
pub mod error;
pub mod events;
pub mod mirrors;
pub mod paths;
pub mod settings;

pub use bridges::{FALLBACK_OBFS4_BRIDGES, FALLBACK_SNOWFLAKE_BRIDGES, LOCAL_PROXY_PORTS};
pub use bypass::{
    chromium_bypass, firefox_bypass, wininet_bypass, BYPASS_LOCAL_PATTERNS, BYPASS_RU_PATTERNS,
};
pub use constants::{country_name, APP_ID, APP_NAME, APP_VERSION, COUNTRY_RU};
pub use error::CoreError;
pub use events::{DaemonEvent, DaemonState, InboundKind, InboundPorts, LogLevel};
pub use mirrors::{
    artifact_name, artifact_urls, checksum_urls, listing_urls, MIRROR_BASES, PINNED_TOR_SHA256,
    PINNED_TOR_VERSION,
};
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
