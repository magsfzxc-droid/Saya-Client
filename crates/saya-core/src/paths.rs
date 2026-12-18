//! Application data paths (`%LOCALAPPDATA%\Saya` by default, `SAYA_HOME` overrides).

use std::env;
use std::io;
use std::path::{Path, PathBuf};

use crate::constants::{APP_ID, ENV_SAYA_HOME};

/// Resolved layout of Saya Client data directories and well-known files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    root: PathBuf,
}

impl AppPaths {
    /// Build paths rooted at an explicit directory.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Resolve paths from the environment.
    ///
    /// Order:
    /// 1. `SAYA_HOME` if set and non-empty;
    /// 2. `%LOCALAPPDATA%\Saya` on Windows (and anywhere `LOCALAPPDATA` is set);
    /// 3. `$HOME/.local/share/Saya` as a portable fallback;
    /// 4. `./Saya` if no home is known.
    pub fn from_env() -> Self {
        Self::resolve(
            env::var_os(ENV_SAYA_HOME),
            env::var_os("LOCALAPPDATA"),
            env::var_os("HOME"),
        )
    }

    /// Pure variant of [`AppPaths::from_env`] for tests and embedders.
    pub fn resolve(
        saya_home: Option<std::ffi::OsString>,
        local_app_data: Option<std::ffi::OsString>,
        home: Option<std::ffi::OsString>,
    ) -> Self {
        if let Some(dir) = saya_home.filter(|value| !value.is_empty()) {
            return Self::new(dir);
        }
        if let Some(base) = local_app_data.filter(|value| !value.is_empty()) {
            return Self::new(PathBuf::from(base).join(APP_ID));
        }
        if let Some(base) = home.filter(|value| !value.is_empty()) {
            return Self::new(
                PathBuf::from(base)
                    .join(".local")
                    .join("share")
                    .join(APP_ID),
            );
        }
        Self::new(APP_ID)
    }

    /// Root directory of all application data.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Directory for the installed Tor Expert Bundle (`bin\tor-<version>`).
    pub fn bin_dir(&self) -> PathBuf {
        self.root.join("bin")
    }

    /// Directory for runtime state: `torrc`, data dir, PID file, backups.
    pub fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }

    /// Directory for caches (fresh bridges, temporary downloads).
    pub fn cache_dir(&self) -> PathBuf {
        self.root.join("cache")
    }

    /// Temporary download directory inside the cache.
    pub fn tmp_dir(&self) -> PathBuf {
        self.cache_dir().join("tmp")
    }

    /// Directory for logs.
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// `settings.json`.
    pub fn settings_file(&self) -> PathBuf {
        self.root.join("settings.json")
    }

    /// `state\torrc`.
    pub fn torrc_file(&self) -> PathBuf {
        self.state_dir().join("torrc")
    }

    /// `state\tor-data` (Tor `DataDirectory`).
    pub fn tor_data_dir(&self) -> PathBuf {
        self.state_dir().join("tor-data")
    }

    /// `state\tor.pid`.
    pub fn tor_pid_file(&self) -> PathBuf {
        self.state_dir().join("tor.pid")
    }

    /// `state\proxy_backup.json`.
    pub fn proxy_backup_file(&self) -> PathBuf {
        self.state_dir().join("proxy_backup.json")
    }

    /// `state\tun_backup.json`.
    pub fn tun_backup_file(&self) -> PathBuf {
        self.state_dir().join("tun_backup.json")
    }

    /// `state\inbounds.json`.
    pub fn inbounds_file(&self) -> PathBuf {
        self.state_dir().join("inbounds.json")
    }

    /// `cache\fresh_bridges.json`.
    pub fn fresh_bridges_file(&self) -> PathBuf {
        self.cache_dir().join("fresh_bridges.json")
    }

    /// `logs\tor.log`.
    pub fn tor_log_file(&self) -> PathBuf {
        self.logs_dir().join("tor.log")
    }

    /// `logs\saya.log`.
    pub fn saya_log_file(&self) -> PathBuf {
        self.logs_dir().join("saya.log")
    }

    /// Directory of an installed Tor bundle for an exact version.
    pub fn tor_bundle_dir(&self, version: &str) -> PathBuf {
        self.bin_dir().join(format!("tor-{version}"))
    }

    /// Create all base directories if they do not exist.
    pub fn ensure(&self) -> io::Result<()> {
        for dir in [
            self.root(),
            &self.bin_dir(),
            &self.state_dir(),
            &self.cache_dir(),
            &self.tmp_dir(),
            &self.logs_dir(),
        ] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;

    #[test]
    fn says_home_env_wins() {
        let paths = AppPaths::resolve(
            Some(OsString::from(r"D:\custom-saya")),
            Some(OsString::from(r"C:\Users\x\AppData\Local")),
            Some(OsString::from(r"C:\Users\x")),
        );
        assert_eq!(paths.root(), Path::new(r"D:\custom-saya"));
    }

    #[test]
    fn local_app_data_is_default() {
        let paths = AppPaths::resolve(
            None,
            Some(OsString::from(r"C:\Users\x\AppData\Local")),
            Some(OsString::from(r"C:\Users\x")),
        );
        assert_eq!(
            paths.root(),
            Path::new(r"C:\Users\x\AppData\Local")
                .join("Saya")
                .as_path()
        );
    }

    #[test]
    fn empty_says_home_is_ignored() {
        let paths = AppPaths::resolve(
            Some(OsString::new()),
            Some(OsString::from(r"C:\Local")),
            None,
        );
        assert_eq!(paths.root(), Path::new(r"C:\Local").join("Saya").as_path());
    }

    #[test]
    fn home_fallback_is_used() {
        let paths = AppPaths::resolve(None, None, Some(OsString::from("/home/user")));
        assert_eq!(paths.root(), Path::new("/home/user/.local/share/Saya"));
    }

    #[test]
    fn well_known_files_are_under_root() {
        let paths = AppPaths::new("/tmp/saya");
        assert_eq!(paths.settings_file(), Path::new("/tmp/saya/settings.json"));
        assert_eq!(paths.torrc_file(), Path::new("/tmp/saya/state/torrc"));
        assert_eq!(paths.tor_pid_file(), Path::new("/tmp/saya/state/tor.pid"));
        assert_eq!(
            paths.fresh_bridges_file(),
            Path::new("/tmp/saya/cache/fresh_bridges.json")
        );
        assert_eq!(paths.tor_log_file(), Path::new("/tmp/saya/logs/tor.log"));
        assert_eq!(
            paths.tor_bundle_dir("0.4.8.12"),
            Path::new("/tmp/saya/bin/tor-0.4.8.12")
        );
    }

    #[test]
    fn ensure_creates_all_directories() {
        let temp = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::new(temp.path().join("Saya"));
        paths.ensure().expect("ensure");
        for dir in [
            paths.root(),
            &paths.bin_dir(),
            &paths.state_dir(),
            &paths.cache_dir(),
            &paths.tmp_dir(),
            &paths.logs_dir(),
        ] {
            assert!(dir.is_dir(), "missing {}", dir.display());
        }
        // Idempotent.
        paths.ensure().expect("ensure twice");
    }
}
