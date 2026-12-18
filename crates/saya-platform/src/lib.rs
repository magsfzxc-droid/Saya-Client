//! Platform-specific integrations.
//!
//! All OS APIs live here behind `cfg(windows)` / `cfg(unix)` so the rest of the
//! workspace stays portable. Implemented from milestone M1 onwards.

#![allow(unsafe_code)]
