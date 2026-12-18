//! Tor Project Moat API client for fetching fresh bridges.
//!
//! Two endpoints are tried in order: `/moat/circumvention/settings` with a
//! country/transport payload, then `/moat/circumvention/builtin`. Requests may
//! go directly or through an already-running local HTTP Tor port.

use std::time::Duration;

use serde_json::{json, Value};

use crate::error::NetError;
use crate::http::{http_request_direct, https_request_via_http_proxy};

/// Moat settings endpoint (country-specific built-in bridges).
pub const MOAT_SETTINGS_URL: &str = "https://bridges.torproject.org/moat/circumvention/settings";
/// Moat builtin endpoint (generic fallback).
pub const MOAT_BUILTIN_URL: &str = "https://bridges.torproject.org/moat/circumvention/builtin";

const MOAT_MAX_BODY: usize = 1024 * 1024;

fn push_strings(values: Option<&Value>, lines: &mut Vec<String>) {
    if let Some(Value::Array(items)) = values {
        for item in items {
            if let Some(text) = item.as_str() {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    lines.push(trimmed.to_owned());
                }
            }
        }
    }
}

fn add_bridge_strings(bridges: Option<&Value>, lines: &mut Vec<String>) {
    if let Some(obj) = bridges.and_then(Value::as_object) {
        push_strings(obj.get("bridge_strings"), lines);
    }
}

/// Parse a Moat `settings` or `builtin` JSON response into bridge lines.
///
/// Duplicates are removed preserving order. Non-strings and blank entries are
/// ignored.
pub fn parse_moat_settings(data: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    match data {
        Value::Object(obj) => {
            if let Some(Value::Array(settings)) = obj.get("settings") {
                for item in settings {
                    if let Some(item_obj) = item.as_object() {
                        add_bridge_strings(item_obj.get("bridges"), &mut lines);
                    }
                }
            }
            // Builtin format: {"obfs4": ["obfs4 ..."], "snowflake": [...]}
            for key in ["obfs4", "webtunnel", "snowflake", "meek_lite", "meek"] {
                push_strings(obj.get(key), &mut lines);
            }
        }
        Value::Array(items) => {
            for item in items {
                if let Some(item_obj) = item.as_object() {
                    add_bridge_strings(item_obj.get("bridges"), &mut lines);
                }
            }
        }
        _ => {}
    }

    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in lines {
        if seen.insert(line.clone()) {
            out.push(line);
        }
    }
    out
}

fn url_path(url: &str) -> (String, &str) {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    match rest.find('/') {
        Some(idx) => (rest[..idx].to_owned(), &rest[idx..]),
        None => (rest.to_owned(), "/"),
    }
}

fn moat_post(
    url: &str,
    payload: &Value,
    timeout: Duration,
    proxy_port: Option<u16>,
) -> Result<Value, NetError> {
    let body = serde_json::to_vec(payload)
        .map_err(|e| NetError::Http(format!("failed to encode Moat payload: {e}")))?;
    let headers = [
        ("Content-Type", "application/vnd.api+json"),
        ("Accept", "application/vnd.api+json"),
    ];
    let (host, path) = url_path(url);
    let host = host.as_str();

    let resp = match proxy_port {
        Some(port) => https_request_via_http_proxy(
            port,
            "POST",
            host,
            path,
            &headers,
            &body,
            timeout,
            MOAT_MAX_BODY,
        )?,
        None => http_request_direct("POST", url, &headers, &body, timeout, MOAT_MAX_BODY)?,
    };
    if !(200..300).contains(&resp.status) {
        let detail = String::from_utf8_lossy(&resp.body[..resp.body.len().min(300)]).into_owned();
        return Err(NetError::Http(format!(
            "HTTP {}: {}",
            resp.status,
            if detail.is_empty() {
                "request failed".to_owned()
            } else {
                detail
            }
        )));
    }
    serde_json::from_slice::<Value>(&resp.body)
        .map_err(|_| NetError::Http("Moat returned non-JSON".to_owned()))
}

/// Fetch recommended bridges for `country` from Moat.
///
/// `proxy_port` optionally routes the request through an existing local Tor
/// HTTP tunnel port.
pub fn moat_fetch_bridges(
    country: &str,
    timeout: Duration,
    proxy_port: Option<u16>,
) -> Result<Vec<String>, NetError> {
    let payload = json!({
        "country": country,
        "transports": ["obfs4", "webtunnel", "snowflake"],
    });
    let builtin = json!({});
    let requests = [(MOAT_SETTINGS_URL, &payload), (MOAT_BUILTIN_URL, &builtin)];
    let mut errors: Vec<String> = Vec::new();
    for (url, body) in requests {
        match moat_post(url, body, timeout, proxy_port) {
            Ok(data) => {
                let lines = parse_moat_settings(&data);
                if !lines.is_empty() {
                    return Ok(lines);
                }
                errors.push("server returned empty bridge list".to_owned());
            }
            Err(err) => errors.push(err.to_string()),
        }
    }
    Err(NetError::Http(if errors.is_empty() {
        "failed to fetch bridges".to_owned()
    } else {
        errors.join("; ")
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_settings_and_builtin_formats() {
        let settings = json!({
            "settings": [
                {"bridges": {"bridge_strings": ["obfs4 A", "  webtunnel B  ", "", 5]}},
                {"bridges": {"bridge_strings": ["obfs4 A", "snowflake C"]}},
                {"other": true}
            ]
        });
        assert_eq!(
            parse_moat_settings(&settings),
            vec!["obfs4 A", "webtunnel B", "snowflake C"]
        );

        let builtin = json!({
            "obfs4": ["obfs4 X", "obfs4 X"],
            "snowflake": ["snowflake Y"],
            "meek": ["meek Z"],
            "unknown": ["ignored"]
        });
        assert_eq!(
            parse_moat_settings(&builtin),
            vec!["obfs4 X", "snowflake Y", "meek Z"]
        );

        let array = json!([
            {"bridges": {"bridge_strings": ["obfs4 Q"]}},
            {"bridges": {"bridge_strings": ["obfs4 Q", "webtunnel R"]}}
        ]);
        assert_eq!(parse_moat_settings(&array), vec!["obfs4 Q", "webtunnel R"]);

        assert!(parse_moat_settings(&json!({"error": "x"})).is_empty());
        assert!(parse_moat_settings(&json!("text")).is_empty());
    }

    #[test]
    fn url_path_splits_host_and_path() {
        assert_eq!(
            url_path(MOAT_SETTINGS_URL),
            (
                "bridges.torproject.org".to_owned(),
                "/moat/circumvention/settings"
            )
        );
        assert_eq!(
            url_path("https://example.com"),
            ("example.com".to_owned(), "/")
        );
    }
}
