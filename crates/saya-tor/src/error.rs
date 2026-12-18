//! Error type for the Tor lifecycle crate.

use thiserror::Error;

/// Errors returned by Tor bundle, torrc, supervision and control operations.
#[derive(Debug, Error)]
pub enum TorError {
    /// Local filesystem error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Download or archive verification error (message mirrors the reference).
    #[error("{0}")]
    Download(String),
    /// Operation was cancelled by the caller.
    #[error("operation cancelled")]
    Cancelled,
    /// Invalid user-supplied bridge lines (newline-joined diagnostics).
    #[error("{0}")]
    Bridge(String),
    /// Upstream proxy string validation/normalization error.
    #[error("{0}")]
    Upstream(String),
    /// `torrc` generation error (unknown mode, missing bridges, ...).
    #[error("{0}")]
    Torrc(String),
    /// Network layer error.
    #[error(transparent)]
    Net(#[from] saya_net::NetError),
    /// JSON serialization/parsing error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Any other Tor lifecycle error.
    #[error("{0}")]
    Other(String),
}

impl TorError {
    /// Whether this error represents a cancelled operation.
    pub fn is_cancelled(&self) -> bool {
        matches!(
            self,
            Self::Cancelled | Self::Net(saya_net::NetError::Cancelled)
        )
    }
}
