//! User-supplied bridge normalization and fresh bridge cache filtering.

use std::collections::HashSet;
use std::time::Duration;

use saya_core::bridges::SUPPORTED_BRIDGE_TYPES;

use crate::error::TorError;

/// Split text into lines like Python `str.splitlines()`.
fn split_lines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let bytes = text.as_bytes();
    while i < text.len() {
        let ch = text[i..].chars().next().expect("in-bounds char");
        let is_break = matches!(
            ch,
            '\n' | '\r'
                | '\u{000b}'
                | '\u{000c}'
                | '\u{001c}'
                | '\u{001d}'
                | '\u{001e}'
                | '\u{0085}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if is_break {
            out.push(&text[start..i]);
            i += ch.len_utf8();
            if ch == '\r' && i < text.len() && bytes[i] == b'\n' {
                i += 1;
            }
            start = i;
        } else {
            i += ch.len_utf8();
        }
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

fn collapse_horizontal_whitespace(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_ws = false;
    for ch in line.chars() {
        if ch == ' ' || ch == '\t' {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    out
}

/// Validate and normalize bridge lines entered by the user.
///
/// Rules match the Python reference:
/// - blank lines and `#` comments are ignored;
/// - an optional leading `Bridge ` prefix is stripped (case-insensitive);
/// - runs of spaces/tabs collapse into one space;
/// - control characters (`< 32`), lines longer than 2000 characters, unknown
///   bridge types and missing payloads are reported with line numbers;
/// - all errors are joined with `\n` and returned as [`TorError::Bridge`];
/// - duplicates are removed preserving order.
pub fn normalize_bridge_lines(text: &str) -> Result<Vec<String>, TorError> {
    let mut result: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for (index, raw) in split_lines(text).into_iter().enumerate() {
        let lineno = index + 1;
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() >= 7 && line[..7].eq_ignore_ascii_case("bridge ") {
            line = line[7..].trim();
        }
        let collapsed = collapse_horizontal_whitespace(line);
        if collapsed.chars().any(|ch| (ch as u32) < 32) {
            errors.push(format!("Строка {lineno}: недопустимые управляющие символы"));
            continue;
        }
        if collapsed.chars().count() > 2000 {
            errors.push(format!("Строка {lineno}: слишком длинная"));
            continue;
        }
        let (raw_type, payload) = match collapsed.split_once(' ') {
            Some((kind, rest)) => (kind, Some(rest)),
            None => (collapsed.as_str(), None),
        };
        let btype = raw_type.to_ascii_lowercase();
        if !SUPPORTED_BRIDGE_TYPES.contains(&btype.as_str()) {
            errors.push(format!(
                "Строка {lineno}: неизвестный тип моста «{raw_type}». Поддерживаются: {}",
                SUPPORTED_BRIDGE_TYPES.join(", ")
            ));
            continue;
        }
        let Some(payload) = payload.map(str::trim).filter(|value| !value.is_empty()) else {
            errors.push(format!("Строка {lineno}: неполная строка моста"));
            continue;
        };
        result.push(format!("{btype} {payload}"));
    }
    if !errors.is_empty() {
        return Err(TorError::Bridge(errors.join("\n")));
    }
    let mut seen = HashSet::new();
    result.retain(|line| seen.insert(line.clone()));
    Ok(result)
}

/// Keep only usable obfs4/webtunnel bridges from a source list.
///
/// Lines containing the documentation IPv6 prefix `2001:db8:` are dropped,
/// invalid lines are skipped and duplicates are removed preserving order.
pub fn filter_fresh_bridges<I, S>(lines: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw in lines {
        let raw = raw.as_ref();
        let line = raw.trim();
        if line.is_empty() || line.to_ascii_lowercase().contains("2001:db8:") {
            continue;
        }
        let Ok(norm) = normalize_bridge_lines(line) else {
            continue;
        };
        let Some(first) = norm.first() else {
            continue;
        };
        let btype = first
            .split_once(' ')
            .map(|(kind, _)| kind)
            .unwrap_or(first)
            .to_ascii_lowercase();
        if (btype == "obfs4" || btype == "webtunnel") && seen.insert(first.clone()) {
            out.push(first.clone());
        }
    }
    out
}

/// Fetch fresh bridges from Moat through a running Tor HTTP tunnel port.
pub fn fetch_fresh_bridges_via_local(
    proxy_port: u16,
    timeout: Duration,
    country: &str,
) -> Result<Vec<String>, TorError> {
    let lines = saya_net::moat_fetch_bridges(country, timeout, Some(proxy_port))?;
    Ok(filter_fresh_bridges(&lines))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_valid_lines_prefixes_whitespace_and_duplicates() {
        let text = "\
# comment

Bridge obfs4\tAAA   BBB
  webtunnel CCC  \r\n\
snowflake DDD\r\
meek_lite EEE
obfs4 AAA BBB
";
        let lines = normalize_bridge_lines(text).unwrap();
        assert_eq!(
            lines,
            vec![
                "obfs4 AAA BBB",
                "webtunnel CCC",
                "snowflake DDD",
                "meek_lite EEE",
            ]
        );
    }

    #[test]
    fn collects_all_errors_with_line_numbers() {
        let text = "obfs4 OK\nunknown PAYLOAD\nobfs4\nwebtunnel A\x01B\n";
        let err = normalize_bridge_lines(text).unwrap_err();
        let message = err.to_string();
        let lines: Vec<&str> = message.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("Строка 2: неизвестный тип моста «unknown»"));
        assert!(lines[0].contains("obfs4, webtunnel, snowflake, meek_lite"));
        assert!(lines[1].contains("Строка 3: неполная строка моста"));
        assert!(lines[2].contains("Строка 4: недопустимые управляющие символы"));
    }

    #[test]
    fn rejects_too_long_lines() {
        let long = format!("obfs4 {}", "a".repeat(2000));
        let err = normalize_bridge_lines(&long).unwrap_err().to_string();
        assert_eq!(err, "Строка 1: слишком длинная");
        // Exactly 2000 characters is accepted.
        let ok_line = format!("obfs4 {}", "a".repeat(1994));
        assert_eq!(ok_line.chars().count(), 2000);
        assert!(normalize_bridge_lines(&ok_line).is_ok());
    }

    #[test]
    fn empty_and_comment_only_text_is_valid_and_empty() {
        assert_eq!(
            normalize_bridge_lines("\n# only comments\n   \n").unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(normalize_bridge_lines("").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn filter_fresh_keeps_obfs4_and_webtunnel_without_fake_ipv6() {
        let input = vec![
            "obfs4 192.0.2.1:443 CERT cert=x iat-mode=0".to_owned(),
            "snowflake 192.0.2.2:80 ICECERT".to_owned(),
            "Bridge webtunnel https://example.invalid/path".to_owned(),
            "obfs4 2001:db8::1:443 CERT".to_owned(),
            "2001:DB8:ff::1 obfs4 not-even-bridge".to_owned(),
            "meek_lite 192.0.2.3:80 URL".to_owned(),
            "unknown TYPE".to_owned(),
            "   ".to_owned(),
            "obfs4 192.0.2.1:443 CERT cert=x iat-mode=0".to_owned(),
            "webtunnel https://example.invalid/path".to_owned(),
        ];
        assert_eq!(
            filter_fresh_bridges(&input),
            vec![
                "obfs4 192.0.2.1:443 CERT cert=x iat-mode=0",
                "webtunnel https://example.invalid/path",
            ]
        );
        // Generic iterator/slice forms work as well.
        assert!(filter_fresh_bridges(Vec::<String>::new()).is_empty());
        assert!(filter_fresh_bridges(["snowflake X", "bad"]).is_empty());
    }
}
