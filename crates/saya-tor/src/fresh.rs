//! Cache of fresh obfs4/webtunnel bridges obtained from Moat.

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use saya_core::AppPaths;
use serde::Serialize;
use serde_json::Value;

use crate::bridges::filter_fresh_bridges;
use crate::error::TorError;

/// Cache lifetime after which fresh bridges are considered stale (12 hours).
pub const FRESH_BRIDGES_TTL_SECS: f64 = 12.0 * 3600.0;

/// Age after which the cache is refreshed in the background (15 minutes).
pub const FRESH_BRIDGES_REFRESH_AFTER_SECS: f64 = 15.0 * 60.0;

fn now_unix() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

fn value_to_python_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => "None".to_owned(),
        Value::Bool(true) => "True".to_owned(),
        Value::Bool(false) => "False".to_owned(),
        Value::Number(number) => number.to_string(),
        other => other.to_string(),
    }
}

/// Age of `cache\fresh_bridges.json` in seconds, or `None` if missing/invalid.
pub fn fresh_bridges_age(paths: &AppPaths) -> Option<f64> {
    let text = fs::read_to_string(paths.fresh_bridges_file()).ok()?;
    let data: Value = serde_json::from_str(&text).ok()?;
    let ts = data.get("ts")?.as_f64()?;
    Some((now_unix() - ts).max(0.0))
}

/// Read fresh bridges if the cache exists and is not older than `max_age`.
pub fn load_fresh_bridges(paths: &AppPaths, max_age: f64) -> Vec<String> {
    let Some(age) = fresh_bridges_age(paths) else {
        return Vec::new();
    };
    if age > max_age {
        return Vec::new();
    }
    let Ok(text) = fs::read_to_string(paths.fresh_bridges_file()) else {
        return Vec::new();
    };
    let Ok(data) = serde_json::from_str::<Value>(&text) else {
        return Vec::new();
    };
    let Some(lines) = data.get("bridges").and_then(Value::as_array) else {
        return Vec::new();
    };
    let strings: Vec<String> = lines.iter().map(value_to_python_string).collect();
    filter_fresh_bridges(&strings)
}

/// Read fresh bridges using the default 12-hour TTL.
pub fn load_fresh_bridges_ttl(paths: &AppPaths) -> Vec<String> {
    load_fresh_bridges(paths, FRESH_BRIDGES_TTL_SECS)
}

fn serialize_payload(ts: f64, bridges: &[String]) -> Result<String, TorError> {
    #[derive(Serialize)]
    struct Payload<'a> {
        ts: f64,
        bridges: &'a [String],
    }
    let payload = Payload { ts, bridges };
    let mut out = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b" ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, formatter);
    payload.serialize(&mut serializer)?;
    String::from_utf8(out).map_err(|err| TorError::Other(err.to_string()))
}

/// Filter and atomically save fresh bridges to `cache\fresh_bridges.json`.
///
/// If filtering leaves no usable bridges, the existing cache is left untouched.
pub fn save_fresh_bridges(paths: &AppPaths, lines: &[String]) -> Result<(), TorError> {
    let bridges = filter_fresh_bridges(lines);
    if bridges.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(paths.cache_dir())?;
    let target = paths.fresh_bridges_file();
    let tmp = target.with_extension("tmp");
    let payload = serialize_payload(now_unix(), &bridges)?;
    fs::write(&tmp, payload)?;
    if let Err(err) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

/// Remove the fresh bridge cache, ignoring filesystem errors.
pub fn clear_fresh_bridges(paths: &AppPaths) {
    let _ = fs::remove_file(paths.fresh_bridges_file());
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn paths_in(tmp: &tempfile::TempDir) -> AppPaths {
        AppPaths::new(tmp.path().join("Saya"))
    }

    #[test]
    fn save_and_load_roundtrip_filters_and_uses_atomic_json() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = paths_in(&tmp);
        let lines = vec![
            "obfs4 192.0.2.1:443 CERT cert=x".to_owned(),
            "snowflake 192.0.2.2:80 ICE".to_owned(),
            "webtunnel https://example.invalid/path".to_owned(),
            "obfs4 2001:db8::1:443 CERT".to_owned(),
            "obfs4 192.0.2.1:443 CERT cert=x".to_owned(),
        ];
        save_fresh_bridges(&paths, &lines).unwrap();

        let raw = fs::read_to_string(paths.fresh_bridges_file()).unwrap();
        assert!(raw.starts_with("{\n \"ts\": "), "unexpected JSON: {raw}");
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert!(parsed["ts"].as_f64().is_some());
        assert_eq!(
            parsed["bridges"],
            json!([
                "obfs4 192.0.2.1:443 CERT cert=x",
                "webtunnel https://example.invalid/path"
            ])
        );
        assert!(!paths.fresh_bridges_file().with_extension("tmp").exists());

        let loaded = load_fresh_bridges_ttl(&paths);
        assert_eq!(
            loaded,
            vec![
                "obfs4 192.0.2.1:443 CERT cert=x",
                "webtunnel https://example.invalid/path"
            ]
        );
        let age = fresh_bridges_age(&paths).unwrap();
        assert!((0.0..5.0).contains(&age), "unexpected age {age}");
    }

    #[test]
    fn stale_missing_and_corrupt_caches_load_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = paths_in(&tmp);

        assert!(fresh_bridges_age(&paths).is_none());
        assert!(load_fresh_bridges_ttl(&paths).is_empty());

        // Stale timestamp relative to explicit older timestamp.
        fs::create_dir_all(paths.cache_dir()).unwrap();
        fs::write(
            paths.fresh_bridges_file(),
            serde_json::to_string(&json!({
                "ts": now_unix() - 100.0,
                "bridges": ["obfs4 192.0.2.1:443 CERT"]
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(load_fresh_bridges(&paths, 10.0).is_empty());
        assert_eq!(load_fresh_bridges(&paths, 1000.0).len(), 1);

        // Future timestamp clamps age to zero.
        fs::write(
            paths.fresh_bridges_file(),
            serde_json::to_string(&json!({"ts": now_unix() + 1000.0, "bridges": []})).unwrap(),
        )
        .unwrap();
        assert_eq!(fresh_bridges_age(&paths), Some(0.0));

        // Corrupt JSON and non-list bridges.
        for content in [
            "not json",
            "{\"ts\": 1, \"bridges\": \"nope\"}",
            "{\"bridges\": []}",
            "[]",
        ] {
            fs::write(paths.fresh_bridges_file(), content).unwrap();
            assert!(load_fresh_bridges(&paths, f64::MAX).is_empty());
        }
        fs::write(paths.fresh_bridges_file(), "not json").unwrap();
        assert!(fresh_bridges_age(&paths).is_none());
    }

    #[test]
    fn save_ignores_empty_filtered_lists_and_clear_removes_file() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = paths_in(&tmp);
        save_fresh_bridges(&paths, &["snowflake X".to_owned()]).unwrap();
        assert!(!paths.fresh_bridges_file().exists());

        save_fresh_bridges(&paths, &["obfs4 192.0.2.1:443 CERT".to_owned()]).unwrap();
        assert!(paths.fresh_bridges_file().is_file());
        // Unusable lines do not overwrite an existing cache.
        save_fresh_bridges(&paths, &["garbage".to_owned()]).unwrap();
        assert_eq!(load_fresh_bridges_ttl(&paths).len(), 1);

        clear_fresh_bridges(&paths);
        assert!(!paths.fresh_bridges_file().exists());
        // Clearing a missing cache is a no-op.
        clear_fresh_bridges(&paths);
    }

    #[test]
    fn non_string_bridge_entries_are_coerced_like_python_and_then_filtered() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = paths_in(&tmp);
        fs::create_dir_all(paths.cache_dir()).unwrap();
        fs::write(
            paths.fresh_bridges_file(),
            serde_json::to_string(&json!({
                "ts": now_unix(),
                "bridges": [
                    "obfs4 192.0.2.1:443 CERT",
                    null,
                    42,
                    true,
                    "webtunnel https://example.invalid"
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            load_fresh_bridges_ttl(&paths),
            vec![
                "obfs4 192.0.2.1:443 CERT",
                "webtunnel https://example.invalid"
            ]
        );
    }
}
