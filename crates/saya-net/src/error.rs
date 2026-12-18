//! Error type shared by network helpers.

use thiserror::Error;

/// Errors returned by `saya-net` operations.
#[derive(Debug, Error)]
pub enum NetError {
    /// Operating-system socket or file error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// TLS setup or handshake failure.
    #[error("TLS error: {0}")]
    Tls(String),
    /// Malformed URL or unsupported URL scheme.
    #[error("invalid URL: {0}")]
    Url(String),
    /// HTTP protocol or non-success status error.
    #[error("HTTP error: {0}")]
    Http(String),
    /// SOCKS5 negotiation failure.
    #[error("SOCKS5 error: {0}")]
    Socks(String),
    /// JSON parsing error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Operation was cancelled by the caller.
    #[error("operation cancelled")]
    Cancelled,
}
