//! Exit-node IP and Tor-status checks through a local SOCKS5 proxy.

use std::time::Duration;

use serde_json::Value;

use crate::error::NetError;
use crate::http::https_get_via_socks;

const CHECK_MAX_BODY: usize = 256 * 1024;

/// Exit node information resolved through Tor.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExitInfo {
    pub ip: String,
    pub is_tor: Option<bool>,
    pub country: String,
    pub country_name: String,
    pub city: String,
    pub org: String,
}

/// Extract the first IPv4-looking address from arbitrary text.
pub fn extract_ipv4(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut start = None;
    for (idx, byte) in bytes.iter().enumerate() {
        let is_candidate = byte.is_ascii_digit() || *byte == b'.';
        if is_candidate {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            if let Some(ip) = validate_ipv4(&text[s..idx]) {
                return Some(ip);
            }
        }
    }
    if let Some(s) = start {
        return validate_ipv4(&text[s..]);
    }
    None
}

fn validate_ipv4(candidate: &str) -> Option<String> {
    let parts: Vec<&str> = candidate.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    for part in &parts {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if part.parse::<u16>().ok()? > 255 {
            return None;
        }
    }
    Some(candidate.to_owned())
}

fn json_object(body: &[u8]) -> Option<Value> {
    serde_json::from_slice::<Value>(body).ok()
}

/// Result from `check.torproject.org/api/ip`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckTorInfo {
    pub ip: String,
    pub is_tor: Option<bool>,
}

/// Pure parser for the `check.torproject.org/api/ip` JSON body.
pub fn parse_check_tor(body: &[u8]) -> Option<CheckTorInfo> {
    let data = json_object(body)?;
    let obj = data.as_object()?;
    let mut ip = String::new();
    for key in ["IP", "ip"] {
        if let Some(value) = obj.get(key) {
            match value {
                Value::String(s) => {
                    if !s.is_empty() {
                        ip = extract_ipv4(s).unwrap_or_else(|| s.clone());
                        break;
                    }
                }
                Value::Number(n) => {
                    ip = n.to_string();
                    break;
                }
                _ => {}
            }
        }
    }
    if ip.is_empty() {
        if let Some(Value::String(raw)) = obj.get("ip") {
            if let Some(found) = extract_ipv4(raw) {
                ip = found;
            }
        }
    }
    let is_tor = obj.get("IsTor").and_then(Value::as_bool);
    Some(CheckTorInfo { ip, is_tor })
}

fn apply_mapped(info: &mut ExitInfo, mapped: impl IntoIterator<Item = (&'static str, String)>) {
    for (key, value) in mapped {
        if value.is_empty() {
            continue;
        }
        match key {
            "ip" if info.ip.is_empty() => info.ip = value,
            "country" if info.country.is_empty() => info.country = value,
            "country_name" if info.country_name.is_empty() => info.country_name = value,
            "city" if info.city.is_empty() => info.city = value,
            "org" if info.org.is_empty() => info.org = value,
            _ => {}
        }
    }
}

fn str_field(obj: &serde_json::Map<String, Value>, key: &str) -> String {
    obj.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Apply an `ipwho.is` response to `info`. Returns `false` for unusable data.
pub fn apply_ipwho_is(body: &[u8], info: &mut ExitInfo) -> bool {
    let Some(data) = json_object(body) else {
        return false;
    };
    let Some(obj) = data.as_object() else {
        return false;
    };
    if obj.get("success") == Some(&Value::Bool(false)) {
        return false;
    }
    let org = obj
        .get("connection")
        .and_then(Value::as_object)
        .map(|c| str_field(c, "org"))
        .unwrap_or_default();
    apply_mapped(
        info,
        [
            ("ip", str_field(obj, "ip")),
            ("country", str_field(obj, "country_code")),
            ("country_name", str_field(obj, "country")),
            ("city", str_field(obj, "city")),
            ("org", org),
        ],
    );
    true
}

/// Apply an `ipinfo.io/json` response to `info`. Returns `false` for unusable data.
pub fn apply_ipinfo(body: &[u8], info: &mut ExitInfo) -> bool {
    let Some(data) = json_object(body) else {
        return false;
    };
    let Some(obj) = data.as_object() else {
        return false;
    };
    if obj.get("success") == Some(&Value::Bool(false)) {
        return false;
    }
    apply_mapped(
        info,
        [
            ("ip", str_field(obj, "ip")),
            ("country", str_field(obj, "country")),
            ("city", str_field(obj, "city")),
            ("org", str_field(obj, "org")),
        ],
    );
    true
}

/// Apply an `api.ipify.org/?format=json` response to `info`. Returns `false` for unusable data.
pub fn apply_ipify(body: &[u8], info: &mut ExitInfo) -> bool {
    let Some(data) = json_object(body) else {
        return false;
    };
    let Some(obj) = data.as_object() else {
        return false;
    };
    if obj.get("success") == Some(&Value::Bool(false)) {
        return false;
    }
    apply_mapped(info, [("ip", str_field(obj, "ip"))]);
    true
}

/// Query the exit node's IP and geo information through a local SOCKS5 proxy.
///
/// Mirrors the Python reference: first ask `check.torproject.org`, then fill
/// missing fields from `ipwho.is`, `ipinfo.io` and `api.ipify.org`.
pub fn check_exit(proxy_port: u16, timeout: Duration) -> Result<ExitInfo, NetError> {
    let mut result = ExitInfo::default();
    let mut first_error = String::new();

    match https_get_via_socks(
        proxy_port,
        "check.torproject.org",
        "/api/ip",
        timeout,
        CHECK_MAX_BODY,
    ) {
        Ok(resp) if resp.status == 200 => {
            if let Some(parsed) = parse_check_tor(&resp.body) {
                result.ip = parsed.ip;
                result.is_tor = parsed.is_tor;
            }
        }
        Ok(_) => {}
        Err(err) => first_error = err.to_string(),
    }

    let geo_timeout = timeout.min(Duration::from_secs(12));
    let sources: [(&str, &str); 3] = [
        ("ipwho.is", "/"),
        ("ipinfo.io", "/json"),
        ("api.ipify.org", "/?format=json"),
    ];
    for (host, path) in sources {
        if !result.ip.is_empty() && !result.country.is_empty() {
            break;
        }
        let Ok(resp) = https_get_via_socks(proxy_port, host, path, geo_timeout, CHECK_MAX_BODY)
        else {
            continue;
        };
        if resp.status != 200 {
            continue;
        }
        match host {
            "ipwho.is" => {
                apply_ipwho_is(&resp.body, &mut result);
            }
            "ipinfo.io" => {
                apply_ipinfo(&resp.body, &mut result);
            }
            "api.ipify.org" => {
                apply_ipify(&resp.body, &mut result);
            }
            _ => {}
        }
    }

    if result.ip.is_empty() {
        let message = if !first_error.is_empty() {
            first_error
        } else {
            "failed to determine exit IP through proxy".to_owned()
        };
        return Err(NetError::Http(message));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_check_tor_response_variants() {
        let parsed = parse_check_tor(br#"{"IsTor":true,"IP":"185.220.101.1"}"#).unwrap();
        assert_eq!(parsed.ip, "185.220.101.1");
        assert_eq!(parsed.is_tor, Some(true));

        let parsed = parse_check_tor(br#"{"is_tor":false,"ip":"203.0.113.9"}"#).unwrap();
        assert_eq!(parsed.ip, "203.0.113.9");
        assert_eq!(parsed.is_tor, None);

        let parsed = parse_check_tor(br#"{"ip":"203.0.113.77"}"#).unwrap();
        assert_eq!(parsed.ip, "203.0.113.77");

        // Embedded IPv4 in a string field.
        let parsed = parse_check_tor(br#"{"ip":"Your IP is 198.51.100.4"}"#).unwrap();
        assert_eq!(parsed.ip, "198.51.100.4");

        assert!(parse_check_tor(b"not json").is_none());
    }

    #[test]
    fn extract_ipv4_validates_octets() {
        assert_eq!(
            extract_ipv4("hello 999.1.1.1 then 1.2.3.4!").as_deref(),
            Some("1.2.3.4")
        );
        assert_eq!(extract_ipv4("no address"), None);
        assert_eq!(extract_ipv4("1.2.3"), None);
        assert_eq!(extract_ipv4("1.2.3.4.5"), None);
    }

    #[test]
    fn geo_mapping_fills_only_missing_fields() {
        let mut info = ExitInfo {
            ip: "192.0.2.1".into(),
            is_tor: Some(true),
            country: String::new(),
            country_name: String::new(),
            city: String::new(),
            org: String::new(),
        };
        assert!(apply_ipwho_is(
            br#"{"success":true,"ip":"192.0.2.9","country_code":"DE","country":"Germany","city":"Berlin","connection":{"org":"Org"}}"#,
            &mut info
        ));
        assert_eq!(info.ip, "192.0.2.1");
        assert_eq!(info.country, "DE");
        assert_eq!(info.country_name, "Germany");
        assert_eq!(info.city, "Berlin");
        assert_eq!(info.org, "Org");

        assert!(!apply_ipwho_is(br#"{"success":false}"#, &mut info));
        assert!(apply_ipinfo(
            br#"{"ip":"198.51.100.2","country":"NL","city":"Amsterdam","org":"AS1"}"#,
            &mut info
        ));
        assert_eq!(info.country, "DE");
        assert_eq!(info.city, "Berlin");

        let mut only_ip = ExitInfo::default();
        assert!(apply_ipify(br#"{"ip":"198.51.100.3"}"#, &mut only_ip));
        assert_eq!(only_ip.ip, "198.51.100.3");
        assert_eq!(only_ip.country, "");
    }
}
