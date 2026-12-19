//! Discovery and inspection of Tor Expert Bundle installations.
//!
//! A bundle is identified by its standard layout relative to a root directory:
//!
//! ```text
//! <root>/tor/tor            (tor.exe on Windows)
//! <root>/tor/pluggable_transports/lyrebird   (lyrebird.exe on Windows)
//! <root>/data/geoip
//! <root>/data/geoip6
//! <root>/tor/pluggable_transports/pt_config.json   (optional)
//! ```

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use saya_core::{AppPaths, FALLBACK_OBFS4_BRIDGES, FALLBACK_SNOWFLAKE_BRIDGES};
use serde_json::Value;

/// Tor executable file name inside a bundle (`tor.exe` on Windows).
#[cfg(windows)]
pub const TOR_EXE_FILE: &str = "tor.exe";
/// Tor executable file name inside a bundle (`tor` on Unix).
#[cfg(not(windows))]
pub const TOR_EXE_FILE: &str = "tor";
/// Pluggable-transport helper file name inside a bundle (`lyrebird.exe` on
/// Windows).
#[cfg(windows)]
pub const LYREBIRD_EXE_FILE: &str = "lyrebird.exe";
/// Pluggable-transport helper file name inside a bundle (`lyrebird` on Unix).
#[cfg(not(windows))]
pub const LYREBIRD_EXE_FILE: &str = "lyrebird";

/// A usable Tor Expert Bundle installation (managed or manual).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorInstall {
    /// Root directory of the bundle.
    pub root: PathBuf,
    /// `tor/tor` (`tor/tor.exe` on Windows).
    pub tor_exe: PathBuf,
    /// `tor/pluggable_transports/lyrebird` (`lyrebird.exe` on Windows).
    pub lyrebird_exe: PathBuf,
    /// `data/geoip`.
    pub geoip: PathBuf,
    /// `data/geoip6`.
    pub geoip6: PathBuf,
    /// Optional `tor/pluggable_transports/pt_config.json`.
    pub pt_config: Option<PathBuf>,
    /// Version string (`"manual"` for user-provided folders).
    pub version: String,
    /// `"managed"` for bundles installed under `bin/`, otherwise `"manual"`.
    pub source: String,
}

/// Extract the numeric parts of a version string for ordering.
///
/// Mirrors Python `_version_key`: up to four decimal integer runs are compared
/// lexicographically; a version without digits sorts as `[0]`.
pub fn version_key(version: &str) -> Vec<u64> {
    let mut parts = Vec::new();
    let mut current: Option<u64> = None;
    for ch in version.chars() {
        if let Some(digit) = ch.to_digit(10) {
            let value = digit as u64;
            current = Some(
                current
                    .unwrap_or(0)
                    .saturating_mul(10)
                    .saturating_add(value),
            );
        } else if let Some(value) = current.take() {
            parts.push(value);
            if parts.len() == 4 {
                return parts;
            }
        }
    }
    if let Some(value) = current {
        parts.push(value);
    }
    if parts.is_empty() {
        parts.push(0);
    }
    parts
}

/// Normalize a path lexically (absolute, `.`/`..` removed) without touching
/// the filesystem. Mirrors `Path.resolve()` for ordinary paths without
/// resolving symlinks or adding the Windows verbatim `\\?\` prefix.
pub(crate) fn absolute_lexical(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn is_file(path: &Path) -> bool {
    path.is_file()
}

/// Build a [`TorInstall`] for the standard Expert Bundle layout under `root`.
pub fn make_install_from_root(root: &Path, version: &str, source: &str) -> Option<TorInstall> {
    let tor_exe = root.join("tor").join(TOR_EXE_FILE);
    let lyrebird_exe = root
        .join("tor")
        .join("pluggable_transports")
        .join(LYREBIRD_EXE_FILE);
    let geoip = root.join("data").join("geoip");
    let geoip6 = root.join("data").join("geoip6");
    let pt_config_path = root
        .join("tor")
        .join("pluggable_transports")
        .join("pt_config.json");
    if is_file(&tor_exe) && is_file(&lyrebird_exe) && is_file(&geoip) && is_file(&geoip6) {
        Some(TorInstall {
            root: root.to_path_buf(),
            tor_exe,
            lyrebird_exe,
            geoip,
            geoip6,
            pt_config: is_file(&pt_config_path).then_some(pt_config_path),
            version: version.to_owned(),
            source: source.to_owned(),
        })
    } else {
        None
    }
}

fn collect_first_layout_files(dir: &Path, found: &mut BTreeMap<&'static str, PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(String, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let path = entry.path();
        if path.is_file() {
            files.push((name.to_ascii_lowercase(), name, path));
        }
    }
    // Deterministic order independent of directory enumeration order.
    files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (lower, _name, path) in files {
        let slot: Option<&'static str> = match lower.as_str() {
            name if name == TOR_EXE_FILE => Some(TOR_EXE_FILE),
            name if name == LYREBIRD_EXE_FILE => Some(LYREBIRD_EXE_FILE),
            "geoip" => Some("geoip"),
            "geoip6" => Some("geoip6"),
            _ => None,
        };
        if let Some(key) = slot {
            found.entry(key).or_insert(path);
        }
    }
}

fn walk_layout(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    found: &mut BTreeMap<&'static str, PathBuf>,
) {
    if depth > max_depth {
        return;
    }
    collect_first_layout_files(dir, found);
    if depth == max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut subdirs: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = entry.file_name().to_string_lossy().into_owned();
            subdirs.push((name, path));
        }
    }
    subdirs.sort_by(|a, b| a.0.cmp(&b.0));
    for (_name, path) in subdirs {
        walk_layout(&path, depth + 1, max_depth, found);
    }
}

/// Find a usable Tor installation inside `folder` (Expert Bundle or nested).
///
/// First tries the standard bundle layout directly in `folder` and
/// `folder/tor`, then performs a shallow (5 levels) case-insensitive search.
pub fn resolve_install_dir(folder: &Path) -> Option<TorInstall> {
    let folder = absolute_lexical(folder);
    if !folder.is_dir() {
        return None;
    }

    for candidate in [folder.clone(), folder.join("tor")] {
        if let Some(install) = make_install_from_root(&candidate, "manual", "manual") {
            return Some(install);
        }
    }

    let mut found = BTreeMap::new();
    walk_layout(&folder, 0, 5, &mut found);
    let tor_exe = found.remove(TOR_EXE_FILE)?;
    let lyrebird_exe = found.remove(LYREBIRD_EXE_FILE)?;
    let geoip = found.remove("geoip")?;
    let geoip6 = found.remove("geoip6")?;
    let pt_config = lyrebird_exe
        .parent()
        .map(|parent| parent.join("pt_config.json"))
        .filter(|path| path.is_file());
    let root = tor_exe
        .parent()
        .and_then(|parent| parent.parent())
        .map(Path::to_path_buf)
        .unwrap_or_default();
    Some(TorInstall {
        root,
        tor_exe,
        lyrebird_exe,
        geoip,
        geoip6,
        pt_config,
        version: "manual".to_owned(),
        source: "manual".to_owned(),
    })
}

/// Find the newest valid managed bundle under `<root>/bin/tor-*`.
pub fn find_installed(paths: &AppPaths) -> Option<TorInstall> {
    let bin = paths.bin_dir();
    if !bin.is_dir() {
        return None;
    }
    let entries = fs::read_dir(&bin).ok()?;
    let mut found: Vec<TorInstall> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let version = if name.len() > 4 && name[..4].eq_ignore_ascii_case("tor-") {
            &name[4..]
        } else {
            continue;
        };
        if let Some(install) = make_install_from_root(&path, version, "managed") {
            if install.is_valid() {
                found.push(install);
            }
        }
    }
    found.sort_by_key(|install| std::cmp::Reverse(version_key(&install.version)));
    found.into_iter().next()
}

/// Resolve a manual folder first, then the newest managed installation.
pub fn resolve_install(paths: &AppPaths, manual_dir: &str) -> Option<TorInstall> {
    if !manual_dir.is_empty() {
        if let Some(install) = resolve_install_dir(Path::new(manual_dir)) {
            return Some(install);
        }
    }
    find_installed(paths)
}

impl TorInstall {
    fn read_pt_config(&self) -> Value {
        let Some(path) = &self.pt_config else {
            return Value::Object(serde_json::Map::new());
        };
        let Ok(text) = fs::read_to_string(path) else {
            return Value::Object(serde_json::Map::new());
        };
        match serde_json::from_str::<Value>(&text) {
            Ok(value @ Value::Object(_)) => value,
            _ => Value::Object(serde_json::Map::new()),
        }
    }

    fn bridges_from_config(&self, kind: &str, fallback: &[&str]) -> Vec<String> {
        let data = self.read_pt_config();
        if let Some(values) = data
            .get("bridges")
            .and_then(Value::as_object)
            .and_then(|bridges| bridges.get(kind))
            .and_then(Value::as_array)
        {
            let good: Vec<String> = values
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect();
            if !good.is_empty() {
                return good;
            }
        }
        fallback.iter().map(|value| (*value).to_owned()).collect()
    }

    /// Built-in obfs4 bridge lines (`pt_config.json`, else fallback list).
    pub fn builtin_obfs4(&self) -> Vec<String> {
        self.bridges_from_config("obfs4", &FALLBACK_OBFS4_BRIDGES)
    }

    /// Built-in Snowflake bridge lines.
    ///
    /// The official broker entry (`front=www.google.com`) from the fallback
    /// list comes first because the Snowflake plugin uses the first line's
    /// parameters; `pt_config.json` entries containing `rsc.cdn77.org` are
    /// skipped because that CDN is unreachable in Russia.
    pub fn builtin_snowflake(&self) -> Vec<String> {
        let config = self.bridges_from_config("snowflake", &[]);
        let candidates = FALLBACK_SNOWFLAKE_BRIDGES
            .iter()
            .map(|line| (*line).to_owned())
            .chain(config);
        let mut merged = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for raw in candidates {
            let line = raw.trim();
            if line.is_empty() || line.contains("rsc.cdn77.org") || !seen.insert(line.to_owned()) {
                continue;
            }
            merged.push(line.to_owned());
        }
        merged
    }

    /// Whether all required bundle files currently exist.
    pub fn is_valid(&self) -> bool {
        [&self.tor_exe, &self.lyrebird_exe, &self.geoip, &self.geoip6]
            .into_iter()
            .all(|path| path.is_file())
    }
}

/// Compare two versions like Python tuples (used for sorting in tests).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    version_key(a).cmp(&version_key(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, b"x").unwrap();
    }

    fn create_bundle(root: &Path) {
        touch(&root.join("tor").join(TOR_EXE_FILE));
        touch(
            &root
                .join("tor")
                .join("pluggable_transports")
                .join(LYREBIRD_EXE_FILE),
        );
        touch(&root.join("data").join("geoip"));
        touch(&root.join("data").join("geoip6"));
    }

    #[test]
    fn version_key_orders_numeric_parts_and_limits_to_four() {
        assert_eq!(version_key("16.0.4"), vec![16, 0, 4]);
        assert_eq!(version_key("v0.4.8.12-beta1"), vec![0, 4, 8, 12]);
        assert_eq!(version_key("no-digits"), vec![0]);
        assert_eq!(compare_versions("16.0.4", "9.9.9"), Ordering::Greater);
        assert_eq!(compare_versions("1.2.3.4.5", "1.2.3.4.9"), Ordering::Equal);
    }

    #[test]
    fn standard_layout_and_pt_config_are_detected() {
        let tmp = tempfile::tempdir().unwrap();
        create_bundle(tmp.path());
        let pt = tmp
            .path()
            .join("tor")
            .join("pluggable_transports")
            .join("pt_config.json");
        assert!(!make_install_from_root(tmp.path(), "1.0", "managed")
            .unwrap()
            .pt_config
            .is_some());
        touch(&pt);
        let install = make_install_from_root(tmp.path(), "1.0", "managed").unwrap();
        assert_eq!(install.pt_config.as_deref(), Some(pt.as_path()));
        assert!(install.is_valid());
        assert_eq!(install.builtin_obfs4().len(), FALLBACK_OBFS4_BRIDGES.len());
    }

    #[test]
    fn pt_config_bridges_override_fallbacks_and_snowflake_filters_cdn77() {
        let tmp = tempfile::tempdir().unwrap();
        create_bundle(tmp.path());
        let pt = tmp
            .path()
            .join("tor")
            .join("pluggable_transports")
            .join("pt_config.json");
        fs::write(
            &pt,
            r#"{
                "bridges": {
                    "obfs4": ["  obfs4 ONE  ", "", 5, "obfs4 TWO"],
                    "snowflake": [
                        "snowflake CDN url=https://1098762253.rsc.cdn77.org/",
                        "snowflake EXTRA url=https://example.invalid/",
                        "snowflake EXTRA url=https://example.invalid/",
                        "   "
                    ]
                }
            }"#,
        )
        .unwrap();
        let install = make_install_from_root(tmp.path(), "1.0", "managed").unwrap();
        assert_eq!(install.builtin_obfs4(), vec!["obfs4 ONE", "obfs4 TWO"]);

        let snow = install.builtin_snowflake();
        assert!(snow[0].contains("front=www.google.com"));
        assert!(snow.iter().all(|line| !line.contains("rsc.cdn77.org")));
        assert_eq!(
            snow.iter()
                .filter(|line| line.contains("example.invalid"))
                .count(),
            1
        );
        assert_eq!(
            snow.iter()
                .filter(|line| line.contains("front=www.google.com"))
                .count(),
            1
        );

        // Invalid JSON falls back to the built-in list.
        fs::write(&pt, "not json").unwrap();
        let install = make_install_from_root(tmp.path(), "1.0", "managed").unwrap();
        assert_eq!(install.builtin_obfs4().len(), FALLBACK_OBFS4_BRIDGES.len());
        assert_eq!(
            install.builtin_snowflake().len(),
            FALLBACK_SNOWFLAKE_BRIDGES
                .iter()
                .filter(|line| !line.contains("rsc.cdn77.org"))
                .count()
        );
    }

    #[test]
    fn snowflake_fallback_always_contains_official_broker_first() {
        let tmp = tempfile::tempdir().unwrap();
        create_bundle(tmp.path());
        let install = make_install_from_root(tmp.path(), "1.0", "managed").unwrap();
        let snow = install.builtin_snowflake();
        assert!(snow[0].contains("snowflake-broker.torproject.net"));
        assert!(snow.iter().all(|line| !line.contains("rsc.cdn77.org")));
    }

    #[test]
    fn manual_dir_finds_direct_layout_and_nested_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let direct = tmp.path().join("direct");
        create_bundle(&direct);
        let install = resolve_install_dir(&direct).unwrap();
        assert_eq!(install.version, "manual");
        assert_eq!(install.source, "manual");
        assert_eq!(install.root, absolute_lexical(&direct));

        // Candidate `folder/tor` as a root expects `folder/tor/tor/tor`,
        // mirroring the Python fallback layout.
        let nested_std = tmp.path().join("with-tor-child");
        create_bundle(&nested_std.join("tor"));
        let install = resolve_install_dir(&nested_std).unwrap();
        assert_eq!(install.root, absolute_lexical(&nested_std.join("tor")));

        // A standard layout nested three levels below the search root still has
        // all required files within the five-level walk limit.
        let root = tmp.path().join("deep");
        let bundle = root.join("a").join("b").join("bundle");
        create_bundle(&bundle);
        let install = resolve_install_dir(&root).unwrap();
        assert!(install.tor_exe.ends_with(TOR_EXE_FILE));
        assert!(install.lyrebird_exe.ends_with(LYREBIRD_EXE_FILE));
        assert!(install.geoip.ends_with("geoip"));
        assert!(install.geoip6.ends_with("geoip6"));
        assert_eq!(install.source, "manual");

        // Missing folder or incomplete folder.
        assert!(resolve_install_dir(&tmp.path().join("absent")).is_none());
        let incomplete = tmp.path().join("incomplete");
        touch(&incomplete.join("tor").join(TOR_EXE_FILE));
        assert!(resolve_install_dir(&incomplete).is_none());
    }

    fn touch_flat(dir: &Path) {
        for file in [TOR_EXE_FILE, LYREBIRD_EXE_FILE, "geoip", "geoip6"] {
            touch(&dir.join(file));
        }
    }

    #[test]
    fn manual_search_respects_depth_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let mut deep = tmp.path().join("root");
        // Files at depth 6 from the search root are ignored.
        for i in 1..=6 {
            deep = deep.join(i.to_string());
        }
        touch_flat(&deep);
        assert!(resolve_install_dir(&tmp.path().join("root")).is_none());

        // Files at depth 5 are still found.
        let tmp2 = tempfile::tempdir().unwrap();
        let mut deep2 = tmp2.path().join("root");
        for i in 1..=5 {
            deep2 = deep2.join(i.to_string());
        }
        touch_flat(&deep2);
        let install = resolve_install_dir(&tmp2.path().join("root")).unwrap();
        assert!(install.is_valid());
        assert_eq!(install.geoip, deep2.join("geoip"));
    }

    #[test]
    fn find_installed_selects_newest_valid_bundle() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(tmp.path().join("Saya"));
        fs::create_dir_all(paths.bin_dir()).unwrap();
        create_bundle(&paths.bin_dir().join("tor-0.4.8.12"));
        create_bundle(&paths.bin_dir().join("tor-16.0.4"));
        create_bundle(&paths.bin_dir().join("tor-9.9.9"));
        // Invalid newer directory is ignored.
        fs::create_dir_all(paths.bin_dir().join("tor-99.0.0")).unwrap();
        // Non-matching directory is ignored.
        create_bundle(&paths.bin_dir().join("other-100.0.0"));

        let found = find_installed(&paths).unwrap();
        assert_eq!(found.version, "16.0.4");
        assert_eq!(found.source, "managed");
        assert_eq!(found.root, paths.bin_dir().join("tor-16.0.4"));

        // Manual directory takes priority in resolve_install.
        let manual = tmp.path().join("manual");
        create_bundle(&manual);
        let resolved = resolve_install(&paths, manual.to_str().unwrap()).unwrap();
        assert_eq!(resolved.source, "manual");
        // Non-existent manual dir falls back to managed.
        let resolved =
            resolve_install(&paths, tmp.path().join("missing").to_str().unwrap()).unwrap();
        assert_eq!(resolved.version, "16.0.4");
    }

    #[test]
    fn find_installed_returns_none_without_bin_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(tmp.path().join("Saya"));
        assert!(find_installed(&paths).is_none());
        assert!(resolve_install(&paths, "").is_none());
    }
}
