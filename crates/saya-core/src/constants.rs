//! Shared constants: defaults, ports, timeouts and environment names.
//!
//! All numeric defaults that are part of the settings or Tor lifecycle live
//! here so that no crate has to repeat "magic" values.

/// Human-readable application name.
pub const APP_NAME: &str = "Saya Client";

/// Stable application identifier used in paths and window titles.
pub const APP_ID: &str = "Saya";

/// Application version from the workspace package metadata.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Environment variable overriding the application data directory.
pub const ENV_SAYA_HOME: &str = "SAYA_HOME";

/// Environment variable enabling opt-in network tests.
pub const ENV_TEST_NETWORK: &str = "SAYA_TEST_NETWORK";

/// Lowest port number accepted for user-configured services.
pub const MIN_USER_PORT: u16 = 1024;

/// Default Tor SOCKS5 port.
pub const DEFAULT_SOCKS_PORT: u16 = 9150;

/// Default Tor HTTP CONNECT (`HTTPTunnelPort`) port.
pub const DEFAULT_HTTP_PORT: u16 = 9080;

/// Default Tor ControlPort.
pub const DEFAULT_CONTROL_PORT: u16 = 9151;

/// Default WireGuard inbound listen address.
pub const DEFAULT_WIREGUARD_LISTEN: &str = "127.0.0.1:51820";

/// Default WireGuard MTU.
pub const DEFAULT_WIREGUARD_MTU: u16 = 1400;

/// Minimum accepted WireGuard MTU.
pub const MIN_WIREGUARD_MTU: u16 = 1280;

/// Maximum accepted WireGuard MTU.
pub const MAX_WIREGUARD_MTU: u16 = 1500;

/// Default Shadowsocks inbound listen address.
pub const DEFAULT_SHADOWSOCKS_LISTEN: &str = "127.0.0.1:8388";

/// Default Shadowsocks AEAD method.
pub const DEFAULT_SHADOWSOCKS_METHOD: &str = "chacha20-ietf-poly1305";

/// Tor ControlPort bootstrap timeouts per transport mode, in seconds.
pub const BOOTSTRAP_TIMEOUT_DIRECT_SECS: u64 = 35;
pub const BOOTSTRAP_TIMEOUT_OBFS4_SECS: u64 = 60;
pub const BOOTSTRAP_TIMEOUT_FRESH_SECS: u64 = 65;
pub const BOOTSTRAP_TIMEOUT_SNOWFLAKE_SECS: u64 = 110;
pub const BOOTSTRAP_TIMEOUT_CUSTOM_SECS: u64 = 75;

/// Tor ControlPort stall timeouts per transport mode, in seconds.
pub const STALL_TIMEOUT_DIRECT_SECS: u64 = 18;
pub const STALL_TIMEOUT_OBFS4_SECS: u64 = 30;
pub const STALL_TIMEOUT_FRESH_SECS: u64 = 30;
pub const STALL_TIMEOUT_SNOWFLAKE_SECS: u64 = 60;
pub const STALL_TIMEOUT_CUSTOM_SECS: u64 = 40;

/// Fresh-bridge cache lifetime (12 hours).
pub const FRESH_BRIDGES_TTL_SECS: u64 = 12 * 60 * 60;

/// Minimum age of the fresh-bridge cache before a background refresh (15 min).
pub const FRESH_BRIDGES_REFRESH_AGE_SECS: u64 = 15 * 60;

/// Auto-recovery window (15 minutes) and maximum attempts (3).
pub const AUTO_RECOVERY_WINDOW_SECS: u64 = 15 * 60;
pub const AUTO_RECOVERY_MAX_ATTEMPTS: u32 = 3;
pub const AUTO_RECOVERY_DELAY_SECS: f64 = 1.5;

/// Russian names for the country codes most often seen as Tor exit nodes.
pub const COUNTRY_RU: &[(&str, &str)] = &[
    ("NL", "Нидерланды"),
    ("DE", "Германия"),
    ("US", "США"),
    ("FR", "Франция"),
    ("GB", "Великобритания"),
    ("SE", "Швеция"),
    ("FI", "Финляндия"),
    ("CH", "Швейцария"),
    ("AT", "Австрия"),
    ("CA", "Канада"),
    ("RO", "Румыния"),
    ("PL", "Польша"),
    ("CZ", "Чехия"),
    ("MD", "Молдова"),
    ("EE", "Эстония"),
    ("LV", "Латвия"),
    ("LT", "Литва"),
    ("UA", "Украина"),
    ("KZ", "Казахстан"),
    ("GE", "Грузия"),
    ("AM", "Армения"),
    ("TR", "Турция"),
    ("JP", "Япония"),
    ("SG", "Сингапур"),
    ("HK", "Гонконг"),
    ("AU", "Австралия"),
    ("BR", "Бразилия"),
    ("IN", "Индия"),
    ("ES", "Испания"),
    ("IT", "Италия"),
    ("NO", "Норвегия"),
    ("DK", "Дания"),
    ("BE", "Бельгия"),
    ("LU", "Люксембург"),
    ("IS", "Исландия"),
    ("IE", "Ирландия"),
    ("PT", "Португалия"),
    ("HU", "Венгрия"),
    ("BG", "Болгария"),
    ("RS", "Сербия"),
    ("IL", "Израиль"),
    ("AE", "ОАЭ"),
    ("KR", "Южная Корея"),
    ("TW", "Тайвань"),
    ("MX", "Мексика"),
    ("AR", "Аргентина"),
    ("CL", "Чили"),
    ("ZA", "ЮАР"),
];

/// Russian country name for an uppercase ISO 3166-1 alpha-2 code.
pub fn country_name(code: &str) -> Option<&'static str> {
    COUNTRY_RU
        .iter()
        .find(|(country_code, _)| *country_code == code)
        .map(|(_, name)| *name)
}
