//! Core domain types shared by all Saya Client crates.
//!
//! This crate must stay platform-independent: no OS calls, no network I/O.

#![forbid(unsafe_code)]

/// Human-readable application name.
pub const APP_NAME: &str = "Saya Client";

/// Stable application identifier used in paths and window titles.
pub const APP_ID: &str = "Saya";

/// Application version from the workspace package metadata.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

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
