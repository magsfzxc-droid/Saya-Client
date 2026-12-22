//! `torrc` generation and upstream proxy parsing.
//!
//! Mirrors the Python reference `_q`, `_exec_path`, `parse_upstream_proxy` and
//! `build_torrc` functions from `volya/tor_manager.py`.

use std::path::Path;

use saya_core::AppPaths;
use saya_net::TorPorts;

use crate::bridges::normalize_bridge_lines;
use crate::bundle::TorInstall;
use crate::error::TorError;

/// Python `str.isspace()` (also treats the information separators as space).
fn py_isspace(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '\u{001c}'..='\u{001f}')
}

fn has_space(text: &str) -> bool {
    text.chars().any(py_isspace)
}

fn trim_py(text: &str) -> &str {
    text.trim_matches(py_isspace)
}

/// Format a filesystem path as a `torrc` value.
///
/// Tor treats paths with forward slashes and a drive letter as relative, so
/// ordinary paths are written as-is (backslashes, unquoted). When the path
/// contains whitespace the Windows 8.3 short path is used; if that is
/// unavailable the path is quoted with forward slashes (Tor treats a
/// backslash inside quotes as an escape).
pub fn q(path: impl AsRef<Path>) -> String {
    let s = path.as_ref().to_string_lossy().replace('"', "");
    if !has_space(&s) {
        return s;
    }
    if let Some(short) = saya_platform::short_path(Path::new(&s)) {
        let short = short.to_string_lossy().into_owned();
        if !has_space(&short) {
            return short;
        }
    }
    format!("\"{}\"", s.replace('\\', "/"))
}

/// Format an executable path for a `ClientTransportPlugin ... exec` line.
///
/// Tor passes the command after `exec` to `CreateProcess` with almost no
/// quoting, so quotes in the path break launching. The shortest available
/// form (8.3 on Windows, forward slashes otherwise) is used.
pub fn exec_path(path: impl AsRef<Path>) -> String {
    let s = path.as_ref().to_string_lossy().replace('"', "");
    if cfg!(windows) && has_space(&s) {
        if let Some(short) = saya_platform::short_path(Path::new(&s)) {
            let short = short.to_string_lossy().into_owned();
            if !has_space(&short) {
                return short;
            }
        }
    }
    s.replace('\\', "/")
}

/// Parse an upstream proxy address into a `torrc` directive.
///
/// Supported forms: `socks5://host:port`, `socks4a://host:port`,
/// `http://host:port`, `https://host:port`; an empty string means no
/// upstream proxy. The scheme is optional and defaults to `socks5://`.
pub fn parse_upstream_proxy(text: &str) -> Result<Option<String>, TorError> {
    let raw = trim_py(text);
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.chars().any(|ch| (ch as u32) < 32 || py_isspace(ch)) {
        return Err(TorError::Upstream(
            "Адрес прокси не должен содержать пробелов и управляющих символов.".to_owned(),
        ));
    }
    let normalized = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("socks5://{raw}")
    };
    let (scheme, rest) = normalized
        .split_once("://")
        .expect("normalized value always contains a scheme separator");
    let scheme = scheme.to_ascii_lowercase();
    let rest = rest.trim_matches('/');
    if rest.contains('@') {
        return Err(TorError::Upstream(
            "Прокси с логином и паролем не поддерживается: используйте прокси без пароля \
             или локальный порт другого приложения."
                .to_owned(),
        ));
    }
    if rest.contains('/') {
        return Err(TorError::Upstream(
            "Укажите только адрес и порт прокси, без пути.".to_owned(),
        ));
    }
    if !rest.contains(':') {
        return Err(TorError::Upstream(
            "Укажите порт прокси, например socks5://127.0.0.1:1080.".to_owned(),
        ));
    }
    let (host, port_text) = rest.rsplit_once(':').expect("checked for colon above");
    let host = host.trim_matches(|ch| ch == '[' || ch == ']');
    let port = if !port_text.is_empty() && port_text.bytes().all(|b| b.is_ascii_digit()) {
        port_text
            .parse::<u32>()
            .ok()
            .filter(|p| (1..=65535).contains(p))
    } else {
        None
    };
    let Some(port) = port.filter(|_| !host.is_empty()) else {
        return Err(TorError::Upstream(
            "Неверный адрес или порт прокси.".to_owned(),
        ));
    };
    if host.chars().any(|ch| matches!(ch, ' ' | '"' | '\\')) {
        return Err(TorError::Upstream("Неверный адрес прокси.".to_owned()));
    }
    match scheme.as_str() {
        "socks5" | "socks5h" => Ok(Some(format!("Socks5Proxy {host}:{port}"))),
        "socks4a" => Ok(Some(format!("Socks4Proxy {host}:{port}"))),
        "http" | "https" => Ok(Some(format!("HTTPSProxy {host}:{port}"))),
        other => Err(TorError::Upstream(format!(
            "Неизвестный тип прокси «{other}». Поддерживаются socks5://, socks4a://, http://."
        ))),
    }
}

fn strip_bridge_prefix(line: &str) -> Option<String> {
    let trimmed = trim_py(line);
    let stripped = if trimmed.len() >= 7 && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"bridge ")
    {
        trim_py(&trimmed[7..])
    } else {
        trimmed
    };
    (!stripped.is_empty()).then(|| stripped.to_owned())
}

/// Build the `torrc` text for the selected connection mode.
///
/// `mode` is one of `direct`, `obfs4`, `snowflake`, `custom`, `fresh`.
/// `custom_bridges` is used for `custom`, `fresh_bridges` for `fresh` and
/// `upstream_proxy` (when non-empty) adds the upstream proxy directive.
#[allow(clippy::too_many_arguments)]
pub fn build_torrc(
    paths: &AppPaths,
    install: &TorInstall,
    mode: &str,
    ports: &TorPorts,
    custom_bridges: &str,
    upstream_proxy: &str,
    fresh_bridges: &str,
) -> Result<String, TorError> {
    let mut lines = vec![
        "# Generated by Volya. This file is overwritten on every connect.".to_owned(),
        // Isolate by destination and by SOCKS username/password: the TUN
        // relay rotates credentials across a few groups so parallel flows can
        // use different Tor circuits instead of one shared bottleneck.
        format!(
            "SocksPort 127.0.0.1:{} IsolateSOCKSAuth IsolateDestAddr",
            ports.socks
        ),
        format!("HTTPTunnelPort 127.0.0.1:{}", ports.http),
        format!("ControlPort 127.0.0.1:{}", ports.control),
        "CookieAuthentication 1".to_owned(),
        format!("DataDirectory {}", q(paths.tor_data_dir())),
        format!("GeoIPFile {}", q(&install.geoip)),
        format!("GeoIPv6File {}", q(&install.geoip6)),
        "Log notice stdout".to_owned(),
        "AvoidDiskWrites 1".to_owned(),
    ];
    if let Some(upstream) = parse_upstream_proxy(upstream_proxy)? {
        lines.push(upstream);
    }

    if mode == "direct" {
        return Ok(lines.join("\n") + "\n");
    }

    let lyre = exec_path(&install.lyrebird_exe);
    if mode == "obfs4" {
        let mut bridges = Vec::new();
        for raw in install.builtin_obfs4() {
            if let Some(bridge) = strip_bridge_prefix(&raw) {
                bridges.push(format!("Bridge {bridge}"));
            }
        }
        lines.push(String::new());
        lines.push("UseBridges 1".to_owned());
        lines.push(format!("ClientTransportPlugin obfs4 exec {lyre}"));
        lines.extend(bridges);
        return Ok(lines.join("\n") + "\n");
    }

    if mode == "snowflake" {
        let mut bridges = Vec::new();
        for raw in install.builtin_snowflake() {
            if let Some(bridge) = strip_bridge_prefix(&raw) {
                bridges.push(format!("Bridge {bridge}"));
            }
        }
        lines.push(String::new());
        lines.push("UseBridges 1".to_owned());
        lines.push(format!("ClientTransportPlugin snowflake exec {lyre}"));
        lines.extend(bridges);
        return Ok(lines.join("\n") + "\n");
    }

    if mode == "custom" || mode == "fresh" {
        let raw_bridges = if mode == "fresh" {
            fresh_bridges
        } else {
            custom_bridges
        };
        let bridges = normalize_bridge_lines(raw_bridges)?;
        if bridges.is_empty() {
            let message = if mode == "fresh" {
                "Нет доступных свежих мостов — обновите их подключением через Snowflake."
            } else {
                "В режиме «Свои мосты» не добавлено ни одной строки моста. \
                 Откройте настройки и вставьте мосты."
            };
            return Err(TorError::Torrc(message.to_owned()));
        }
        let types: Vec<&str> = bridges
            .iter()
            .filter_map(|line| line.split(' ').next())
            .collect();
        lines.push(String::new());
        lines.push("UseBridges 1".to_owned());
        let lyre_types: Vec<&str> = ["meek_lite", "obfs4", "webtunnel"]
            .into_iter()
            .filter(|kind| types.contains(kind))
            .collect();
        if !lyre_types.is_empty() {
            lines.push(format!(
                "ClientTransportPlugin {} exec {lyre}",
                lyre_types.join(",")
            ));
        }
        if types.contains(&"snowflake") {
            lines.push(format!("ClientTransportPlugin snowflake exec {lyre}"));
        }
        lines.extend(bridges.iter().map(|bridge| format!("Bridge {bridge}")));
        return Ok(lines.join("\n") + "\n");
    }

    Err(TorError::Torrc(format!(
        "Неизвестный режим подключения: {mode}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{make_install_from_root, TorInstall, LYREBIRD_EXE_FILE, TOR_EXE_FILE};
    use std::fs;

    fn fake_install(root: &Path) -> TorInstall {
        let tor = root.join("tor");
        fs::create_dir_all(tor.join("pluggable_transports")).unwrap();
        fs::create_dir_all(root.join("data")).unwrap();
        for file in [
            tor.join(TOR_EXE_FILE),
            tor.join("pluggable_transports").join(LYREBIRD_EXE_FILE),
            root.join("data").join("geoip"),
            root.join("data").join("geoip6"),
        ] {
            fs::write(file, b"x").unwrap();
        }
        make_install_from_root(root, "test", "managed").unwrap()
    }

    fn ports(socks: u16, http: u16, control: u16) -> TorPorts {
        TorPorts::new(socks, http, control)
    }

    #[test]
    fn direct_torrc_has_ports_cookie_geoip_and_no_bridges() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(tmp.path().join("Saya"));
        let install = fake_install(&tmp.path().join("bundle"));
        let text = build_torrc(
            &paths,
            &install,
            "direct",
            &ports(9150, 9080, 9151),
            "",
            "",
            "",
        )
        .unwrap();
        assert!(
            text.starts_with("# Generated by Volya. This file is overwritten on every connect.\n")
        );
        assert!(text.contains("SocksPort 127.0.0.1:9150 IsolateSOCKSAuth IsolateDestAddr"));
        assert!(text.contains("HTTPTunnelPort 127.0.0.1:9080"));
        assert!(text.contains("ControlPort 127.0.0.1:9151"));
        assert!(text.contains("CookieAuthentication 1"));
        assert!(text.contains("GeoIPFile"));
        assert!(text.contains("GeoIPv6File"));
        assert!(text.contains("Log notice stdout"));
        assert!(text.contains("AvoidDiskWrites 1"));
        assert!(text.contains("DataDirectory"));
        assert!(text.ends_with('\n'));
        assert!(!text.contains("UseBridges"));
        assert!(!text.contains("Proxy "));
    }

    #[test]
    fn obfs4_and_snowflake_torrc_use_config_bridges() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(tmp.path().join("Saya"));
        let root = tmp.path().join("bundle");
        fake_install(&root);
        let pt = root
            .join("tor")
            .join("pluggable_transports")
            .join("pt_config.json");
        fs::write(
            &pt,
            r#"{
                "bridges": {
                    "obfs4": ["obfs4 10.0.0.1:443 FINGER cert=xyz iat-mode=0"],
                    "snowflake": ["snowflake 192.0.2.3:80 FINGER url=https://example/ front=x"]
                }
            }"#,
        )
        .unwrap();
        let mut install = fake_install(&root);
        install.pt_config = Some(pt);

        let obfs = build_torrc(&paths, &install, "obfs4", &ports(1, 2, 3), "", "", "").unwrap();
        assert!(obfs.contains("UseBridges 1"));
        assert!(obfs.contains("ClientTransportPlugin obfs4 exec"));
        assert!(obfs.contains("Bridge obfs4 10.0.0.1:443 FINGER cert=xyz iat-mode=0"));
        assert!(!obfs.contains("10.0.0.2"));
        assert!(!obfs.contains("Snowflake"));

        let sf = build_torrc(&paths, &install, "snowflake", &ports(1, 2, 3), "", "", "").unwrap();
        assert!(sf.contains("UseBridges 1"));
        assert!(sf.contains("ClientTransportPlugin snowflake exec"));
        assert!(sf.contains("Bridge snowflake 192.0.2.3:80 FINGER url=https://example/ front=x"));
        assert!(!sf.contains("ClientTransportPlugin obfs4"));
    }

    #[test]
    fn custom_torrc_orders_plugins_and_bridge_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(tmp.path().join("Saya"));
        let install = fake_install(&tmp.path().join("bundle"));
        let custom = "Bridge obfs4 1.2.3.4:443 FP cert=abc iat-mode=0\n\
                      webtunnel 5.6.7.8:443 FP2 url=https://example.org/abc ver=0.0.1\n\
                      snowflake 192.0.2.3:80 FP3 url=https://broker/ front=a.com\n";
        let text = build_torrc(
            &paths,
            &install,
            "custom",
            &ports(9150, 9080, 9151),
            custom,
            "",
            "",
        )
        .unwrap();
        assert!(text.contains("UseBridges 1"));
        assert!(text.contains("ClientTransportPlugin obfs4,webtunnel exec"));
        assert!(text.contains("ClientTransportPlugin snowflake exec"));
        assert!(text.contains("Bridge webtunnel 5.6.7.8:443"));
        assert!(text.contains("Bridge snowflake 192.0.2.3:80"));
        assert!(text.contains("Bridge obfs4 1.2.3.4:443 FP cert=abc iat-mode=0"));
        // The plugin command is the forward-slashed lyrebird path.
        let lyre = exec_path(&install.lyrebird_exe);
        assert!(text.contains(&format!(
            "ClientTransportPlugin obfs4,webtunnel exec {lyre}"
        )));
        assert!(!lyre.contains('\\'));
        assert!(!lyre.contains('"'));

        let left = text.find("ClientTransportPlugin obfs4,webtunnel").unwrap();
        let right = text.find("ClientTransportPlugin snowflake").unwrap();
        assert!(left < right);
    }

    #[test]
    fn custom_meek_lite_only_and_empty_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(tmp.path().join("Saya"));
        let install = fake_install(&tmp.path().join("bundle"));
        let text = build_torrc(
            &paths,
            &install,
            "custom",
            &ports(1, 2, 3),
            "meek_lite 192.0.2.1:80 url=https://example/ front=x",
            "",
            "",
        )
        .unwrap();
        assert!(text.contains("ClientTransportPlugin meek_lite exec"));
        assert!(!text.contains("ClientTransportPlugin snowflake"));

        let empty_custom = build_torrc(&paths, &install, "custom", &ports(1, 2, 3), "", "", "")
            .unwrap_err()
            .to_string();
        assert_eq!(
            empty_custom,
            "В режиме «Свои мосты» не добавлено ни одной строки моста. \
             Откройте настройки и вставьте мосты."
        );

        let empty_fresh = build_torrc(&paths, &install, "fresh", &ports(1, 2, 3), "", "", "")
            .unwrap_err()
            .to_string();
        assert_eq!(
            empty_fresh,
            "Нет доступных свежих мостов — обновите их подключением через Snowflake."
        );
    }

    #[test]
    fn fresh_mode_torrc_uses_fresh_bridges() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(tmp.path().join("Saya"));
        let install = fake_install(&tmp.path().join("bundle"));
        let fresh = "obfs4 1.2.3.4:443 FP1 cert=abc iat-mode=0\n\
                     webtunnel 5.6.7.8:443 FP2 url=https://example/ ver=0.0.5\n";
        let text = build_torrc(
            &paths,
            &install,
            "fresh",
            &ports(1, 2, 3),
            "obfs4 custom ignored",
            "",
            fresh,
        )
        .unwrap();
        assert!(text.contains("UseBridges 1"));
        assert!(text.contains("ClientTransportPlugin obfs4,webtunnel exec"));
        assert!(text.contains("Bridge obfs4 1.2.3.4:443 FP1 cert=abc iat-mode=0"));
        assert!(text.contains("Bridge webtunnel 5.6.7.8:443 FP2 url=https://example/ ver=0.0.5"));
        assert!(!text.contains("custom ignored"));
        assert!(!text.contains("snowflake exec"));
    }

    #[test]
    fn path_helpers_match_reference_quoting() {
        let plain = q(r"C:\Users\Test\geoip");
        assert_eq!(plain, r"C:\Users\Test\geoip");
        assert!(!plain.starts_with('"'));

        // Non-existent paths with whitespace have no 8.3 short name.
        let spaced = q(r"C:\no such dir\geoip");
        assert_eq!(spaced, "\"C:/no such dir/geoip\"");
        let spaced_exec = exec_path(r"C:\no such dir\lyrebird.exe");
        assert_eq!(spaced_exec, "C:/no such dir/lyrebird.exe");

        let plain_exec = exec_path(r"C:\Tor\lyrebird.exe");
        assert_eq!(plain_exec, "C:/Tor/lyrebird.exe");
        // Double quotes are removed from both helpers.
        assert_eq!(q(r#"C:\a"b\geoip"#), r"C:\ab\geoip");
        assert_eq!(exec_path(r#"C:\a"b\lyre.exe"#), "C:/ab/lyre.exe");
    }

    #[test]
    fn upstream_proxy_parses_valid_forms() {
        assert_eq!(
            parse_upstream_proxy("socks5://127.0.0.1:1080").unwrap(),
            Some("Socks5Proxy 127.0.0.1:1080".to_owned())
        );
        assert_eq!(
            parse_upstream_proxy(" 127.0.0.1:1080 ").unwrap(),
            Some("Socks5Proxy 127.0.0.1:1080".to_owned())
        );
        assert_eq!(
            parse_upstream_proxy("SOCKS5H://localhost:9150").unwrap(),
            Some("Socks5Proxy localhost:9150".to_owned())
        );
        assert_eq!(
            parse_upstream_proxy("socks4a://[::1]:1080").unwrap(),
            Some("Socks4Proxy ::1:1080".to_owned())
        );
        assert_eq!(
            parse_upstream_proxy("http://10.0.0.1:3128").unwrap(),
            Some("HTTPSProxy 10.0.0.1:3128".to_owned())
        );
        assert_eq!(
            parse_upstream_proxy("https://proxy.example:443/").unwrap(),
            Some("HTTPSProxy proxy.example:443".to_owned())
        );
        assert_eq!(parse_upstream_proxy("").unwrap(), None);
        assert_eq!(parse_upstream_proxy("   ").unwrap(), None);
    }

    #[test]
    fn upstream_proxy_rejects_invalid_forms() {
        let cases = [
            (
                "socks5://127.0.0.1",
                "Укажите порт прокси, например socks5://127.0.0.1:1080.",
            ),
            ("socks5://127.0.0.1:0", "Неверный адрес или порт прокси."),
            (
                "socks5://127.0.0.1:70000",
                "Неверный адрес или порт прокси.",
            ),
            (
                "ftp://127.0.0.1:21",
                "Неизвестный тип прокси «ftp». Поддерживаются socks5://, socks4a://, http://.",
            ),
            (
                "socks5://user:pass@127.0.0.1:1080",
                "Прокси с логином и паролем не поддерживается: используйте прокси без пароля \
                 или локальный порт другого приложения.",
            ),
            (
                "socks5://127.0.0.1:1080/path",
                "Укажите только адрес и порт прокси, без пути.",
            ),
            (
                "socks5://127.0.0.1:1080 evil",
                "Адрес прокси не должен содержать пробелов и управляющих символов.",
            ),
            (
                "socks5://127.0.0.1:1080\u{7}",
                "Адрес прокси не должен содержать пробелов и управляющих символов.",
            ),
            ("socks5://:1080", "Неверный адрес или порт прокси."),
            ("socks5://host:abc", "Неверный адрес или порт прокси."),
            ("socks5://ho\"st:1080", "Неверный адрес прокси."),
            ("socks5://ho\\st:1080", "Неверный адрес прокси."),
        ];
        for (input, expected) in cases {
            let err = parse_upstream_proxy(input).unwrap_err().to_string();
            assert_eq!(err, expected, "input {input:?}");
        }
    }

    #[test]
    fn upstream_proxy_is_emitted_in_torrc() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(tmp.path().join("Saya"));
        let install = fake_install(&tmp.path().join("bundle"));
        let text = build_torrc(
            &paths,
            &install,
            "direct",
            &ports(9150, 9080, 9151),
            "",
            "socks5://127.0.0.1:1080",
            "",
        )
        .unwrap();
        assert!(text.contains("\nSocks5Proxy 127.0.0.1:1080\n"));
        let text2 = build_torrc(
            &paths,
            &install,
            "direct",
            &ports(9150, 9080, 9151),
            "",
            "http://10.0.0.1:8080",
            "",
        )
        .unwrap();
        assert!(text2.contains("\nHTTPSProxy 10.0.0.1:8080\n"));
        let text3 = build_torrc(
            &paths,
            &install,
            "direct",
            &ports(9150, 9080, 9151),
            "",
            "",
            "",
        )
        .unwrap();
        assert!(!text3.contains("Proxy "));

        // Invalid upstream proxy propagates as an error.
        let err = build_torrc(
            &paths,
            &install,
            "direct",
            &ports(1, 2, 3),
            "",
            "ftp://x:1",
            "",
        )
        .unwrap_err();
        assert!(matches!(err, TorError::Upstream(_)));
    }

    #[test]
    fn unknown_mode_and_invalid_custom_bridges_are_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(tmp.path().join("Saya"));
        let install = fake_install(&tmp.path().join("bundle"));
        let err = build_torrc(&paths, &install, "warp", &ports(1, 2, 3), "", "", "").unwrap_err();
        assert_eq!(err.to_string(), "Неизвестный режим подключения: warp");

        let err = build_torrc(
            &paths,
            &install,
            "custom",
            &ports(1, 2, 3),
            "openvpn 1.2.3.4:1194 x",
            "",
            "",
        )
        .unwrap_err();
        assert!(matches!(err, TorError::Bridge(_)));
        assert!(err.to_string().contains("Строка 1: неизвестный тип моста"));
    }
}
