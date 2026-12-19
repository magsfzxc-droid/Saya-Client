//! Proxy bypass lists for the Windows system proxy and browser profiles.

/// Russian sites and services reached directly instead of through Tor.
///
/// Banks, government services and marketplaces often block Tor, and Russian
/// sites load faster directly. Used for the Windows `ProxyOverride` value and
/// for browser profiles launched by Saya.
pub const BYPASS_RU_PATTERNS: &[&str] = &[
    // National and Cyrillic domains.
    "*.ru",
    "*.su",
    "*.xn--p1ai",
    "*.рф",
    "*.moscow",
    "*.xn--80adxhks",
    "*.tatar",
    "*.xn--p1acf",
    // Large Russian sites on other domains and their CDNs.
    "vk.com",
    "*.vk.com",
    "userapi.com",
    "*.userapi.com",
    "vk-cdn.net",
    "*.vk-cdn.net",
    "vkuser.net",
    "*.vkuser.net",
    "vkuservideo.net",
    "*.vkuservideo.net",
    "yandex.com",
    "*.yandex.com",
    "yandex.net",
    "*.yandex.net",
    "yastatic.net",
    "*.yastatic.net",
    "yandexcloud.net",
    "*.yandexcloud.net",
    "sberbank.com",
    "*.sberbank.com",
    "sber.com",
    "*.sber.com",
    "tinkoff.org",
    "*.tinkoff.org",
    "tbank.com",
    "*.tbank.com",
    "ozon.com",
    "*.ozon.com",
    "wildberries.com",
    "*.wildberries.com",
    "2gis.com",
    "*.2gis.com",
    "habr.com",
    "*.habr.com",
    "rt.com",
    "*.rt.com",
    "4pda.to",
    "*.4pda.to",
    "rutracker.org",
    "*.rutracker.org",
    "rutracker.net",
    "*.rutracker.net",
    "rutracker.cc",
    "*.rutracker.cc",
    "rutor.info",
    "*.rutor.info",
    "rutor.org",
    "*.rutor.org",
    "kinozal.tv",
    "*.kinozal.tv",
    "nnmclub.to",
    "*.nnmclub.to",
];

/// Local addresses always reached directly.
pub const BYPASS_LOCAL_PATTERNS: [&str; 5] =
    ["localhost", "127.0.0.1", "10.*", "192.168.*", "172.16.*"];

fn dedup_joining<'a>(items: impl IntoIterator<Item = &'a str>, sep: &str) -> String {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(item) {
            out.push(item);
        }
    }
    out.join(sep)
}

/// `ProxyOverride` string for the Windows system proxy (`;`-separated).
pub fn wininet_bypass() -> String {
    dedup_joining(
        ["<local>"]
            .into_iter()
            .chain(BYPASS_LOCAL_PATTERNS.iter().copied())
            .chain(BYPASS_RU_PATTERNS.iter().copied()),
        ";",
    )
}

/// Bypass list for Chromium-based browsers (`;`-separated).
pub fn chromium_bypass() -> String {
    dedup_joining(
        BYPASS_RU_PATTERNS
            .iter()
            .copied()
            .chain(BYPASS_LOCAL_PATTERNS),
        ";",
    )
}

/// Bypass list for Firefox `network.proxy.no_proxies_on` (comma-separated).
pub fn firefox_bypass() -> String {
    dedup_joining(
        BYPASS_RU_PATTERNS
            .iter()
            .copied()
            .chain(BYPASS_LOCAL_PATTERNS),
        ", ",
    )
}

/// Bypass entries converted for GNOME `org.gnome.system.proxy ignore-hosts`.
///
/// GSettings matches domain suffixes with a leading dot (`.ru`) and IP ranges
/// in CIDR form, unlike the Windows `*.ru` wildcards and `192.168.*` ranges.
/// `<local>` is dropped because `localhost`/`127.0.0.1` are already present.
pub fn gsettings_bypass() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for pattern in BYPASS_LOCAL_PATTERNS
        .iter()
        .chain(BYPASS_RU_PATTERNS.iter())
    {
        let entry = match *pattern {
            "10.*" => "10.0.0.0/8".to_owned(),
            "192.168.*" => "192.168.0.0/16".to_owned(),
            "172.16.*" => "172.16.0.0/12".to_owned(),
            other => match other.strip_prefix('*') {
                // "*.ru" -> ".ru" (suffix match in GSettings ignore-hosts).
                Some(suffix) => suffix.to_owned(),
                None => other.to_owned(),
            },
        };
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wininet_bypass_contains_expected_patterns() {
        let joined = wininet_bypass();
        let list: Vec<&str> = joined.split(';').collect();
        for expected in [
            "<local>",
            "*.ru",
            "*.su",
            "*.xn--p1ai",
            "vk.com",
            "yandex.com",
            "sberbank.com",
            "localhost",
            "192.168.*",
        ] {
            assert!(list.contains(&expected), "missing {expected}");
        }
        assert_eq!(
            list.len(),
            1 + BYPASS_LOCAL_PATTERNS.len() + BYPASS_RU_PATTERNS.len()
        );
    }

    #[test]
    fn browser_bypass_lists_use_expected_separators() {
        let chrome_joined = chromium_bypass();
        let chrome: Vec<&str> = chrome_joined.split(';').collect();
        assert!(chrome.contains(&"*.ru"));
        assert!(chrome.contains(&"localhost"));
        let firefox = firefox_bypass();
        assert!(firefox.contains("*.ru, "));
        assert!(firefox.contains("127.0.0.1"));
    }

    #[test]
    fn gsettings_bypass_uses_gsettings_syntax() {
        let list = gsettings_bypass();
        for expected in [
            "localhost",
            "127.0.0.1",
            "10.0.0.0/8",
            "192.168.0.0/16",
            "172.16.0.0/12",
            ".ru",
            ".su",
            ".xn--p1ai",
            ".рф",
            "vk.com",
            "yandex.com",
        ] {
            assert!(
                list.iter().any(|entry| entry.as_str() == expected),
                "missing {expected}"
            );
        }
        assert!(!list.iter().any(|entry| entry.as_str() == "<local>"));
        assert!(list
            .iter()
            .all(|entry| !entry.contains('*') && !entry.contains(';')));
        let mut unique = list.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), list.len());
    }
}
