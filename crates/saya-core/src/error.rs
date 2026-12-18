//! Error types for the core crate.

use thiserror::Error;

/// Errors returned by `saya-core` operations (settings I/O and validation).
#[derive(Debug, Error)]
pub enum CoreError {
    /// Filesystem error while reading, writing or creating directories.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Stored JSON could not be parsed.
    #[error("invalid settings JSON: {0}")]
    Json(#[from] serde_json::Error),

    /// Settings contain values that cannot be used safely.
    #[error("invalid settings: {0}")]
    Validation(String),
}

impl CoreError {
    /// Create a validation error with the given message.
    pub fn validation(message: impl Into<String>) -> Self {
        Self::Validation(message.into())
    }
}
