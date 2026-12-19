//! Platform layer error type.

use thiserror::Error;

/// Errors returned by operating-system integrations.
#[derive(Debug, Error)]
pub enum PlatformError {
    /// Local filesystem error (backups, temp files).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Windows registry operation failed.
    #[error("registry error: {0}")]
    Registry(String),
    /// Feature is unavailable on the current platform.
    #[error("unsupported platform: {0}")]
    Unsupported(String),
    /// Any other platform operation failure.
    #[error("{0}")]
    Other(String),
}
