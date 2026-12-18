//! Parsing and tracking of the Tor `status/bootstrap-phase` reply.
//!
//! The tracker is a pure state machine so that timeout/stall behaviour can be
//! unit-tested without spawning Tor: only `on_reply` and the deadline checks
//! need to be driven with a monotonically increasing clock.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use saya_core::constants::{
    BOOTSTRAP_TIMEOUT_CUSTOM_SECS, BOOTSTRAP_TIMEOUT_DIRECT_SECS, BOOTSTRAP_TIMEOUT_FRESH_SECS,
    BOOTSTRAP_TIMEOUT_OBFS4_SECS, BOOTSTRAP_TIMEOUT_SNOWFLAKE_SECS, STALL_TIMEOUT_CUSTOM_SECS,
    STALL_TIMEOUT_DIRECT_SECS, STALL_TIMEOUT_FRESH_SECS, STALL_TIMEOUT_OBFS4_SECS,
    STALL_TIMEOUT_SNOWFLAKE_SECS,
};

/// Russian labels for known bootstrap phase tags.
pub const TAG_RU: &[(&str, &str)] = &[
    ("starting", "Запуск Tor"),
    ("conn", "Подключение к первому узлу"),
    ("conn_done", "Соединение с узлом установлено"),
    ("handshake", "Защищённое рукопожатие"),
    ("handshake_done", "Рукопожатие завершено"),
    ("onehop_create", "Создание шифрованного канала"),
    ("requesting_status", "Запрос списка узлов Tor"),
    ("loading_status", "Загрузка списка узлов"),
    ("loading_keys", "Проверка ключей сети"),
    ("requesting_descriptors", "Запрос описаний узлов"),
    ("loading_descriptors", "Загрузка описаний узлов"),
    ("enough_dirinfo", "Достаточно данных о сети"),
    ("ap_handshake_done", "Согласование с узлом"),
    ("circuit_create", "Построение защищённой цепи"),
    ("done", "Защищённое соединение установлено"),
];

fn tag_map() -> &'static HashMap<&'static str, &'static str> {
    static MAP: std::sync::OnceLock<HashMap<&'static str, &'static str>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(|| TAG_RU.iter().copied().collect())
}

/// Look up the Russian label for a bootstrap tag.
pub fn friendly_tag(tag: &str) -> Option<&'static str> {
    tag_map().get(tag).copied()
}

/// Bootstrap timeout in seconds for a transport mode (default 75).
pub fn bootstrap_timeout_secs(mode: &str) -> u64 {
    match mode {
        "direct" => BOOTSTRAP_TIMEOUT_DIRECT_SECS,
        "obfs4" => BOOTSTRAP_TIMEOUT_OBFS4_SECS,
        "fresh" => BOOTSTRAP_TIMEOUT_FRESH_SECS,
        "snowflake" => BOOTSTRAP_TIMEOUT_SNOWFLAKE_SECS,
        "custom" => BOOTSTRAP_TIMEOUT_CUSTOM_SECS,
        _ => BOOTSTRAP_TIMEOUT_CUSTOM_SECS,
    }
}

/// Stall timeout in seconds for a transport mode (default 40).
pub fn stall_timeout_secs(mode: &str) -> u64 {
    match mode {
        "direct" => STALL_TIMEOUT_DIRECT_SECS,
        "obfs4" => STALL_TIMEOUT_OBFS4_SECS,
        "fresh" => STALL_TIMEOUT_FRESH_SECS,
        "snowflake" => STALL_TIMEOUT_SNOWFLAKE_SECS,
        "custom" => STALL_TIMEOUT_CUSTOM_SECS,
        _ => STALL_TIMEOUT_CUSTOM_SECS,
    }
}

/// A parsed `PROGRESS`/`TAG`/`SUMMARY` triple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapPhase {
    /// Raw progress percentage (can exceed 100 in unusual replies).
    pub progress: u32,
    /// Bootstrap tag, if present.
    pub tag: String,
    /// Human-readable summary, if present.
    pub summary: String,
}

/// Parse a `status/bootstrap-phase` reply, taking the first `PROGRESS=`.
pub fn parse_bootstrap_phase(reply: &str) -> Option<BootstrapPhase> {
    let progress = find_progress(reply)?;
    let tag = find_tag(reply).unwrap_or_default();
    let summary = find_summary(reply).unwrap_or_default();
    Some(BootstrapPhase {
        progress,
        tag,
        summary,
    })
}

fn find_progress(reply: &str) -> Option<u32> {
    let marker = "PROGRESS=";
    let index = reply.find(marker)? + marker.len();
    let digits: String = reply[index..]
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn find_tag(reply: &str) -> Option<String> {
    let marker = "TAG=";
    let index = reply.find(marker)? + marker.len();
    let tag: String = reply[index..]
        .chars()
        .take_while(|ch| !ch.is_whitespace())
        .collect();
    if tag.is_empty() {
        None
    } else {
        Some(tag)
    }
}

fn find_summary(reply: &str) -> Option<String> {
    let marker = "SUMMARY=\"";
    let index = reply.find(marker)? + marker.len();
    let end = reply[index..].find('"')? + index;
    Some(reply[index..end].to_owned())
}

/// Outcome of feeding a reply to the tracker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tracking {
    /// Nothing new to report.
    Idle,
    /// A new progress value: emit `Progress { percent, detail }`.
    Progress { percent: u8, detail: String },
    /// Bootstrap finished (`PROGRESS>=100`); the caller should verify SOCKS.
    Ready,
}

/// Pure bootstrap state machine for a single Tor attempt.
#[derive(Debug)]
pub struct BootstrapTracker {
    label: String,
    timeout: Duration,
    stall_limit: Duration,
    start: Instant,
    last_progress: i64,
    last_change: Instant,
    last_tag: String,
    last_summary: String,
}

impl BootstrapTracker {
    /// Create a tracker for a mode label (used verbatim in messages).
    pub fn new(label: impl Into<String>, mode: &str, now: Instant) -> Self {
        Self {
            label: label.into(),
            timeout: Duration::from_secs(bootstrap_timeout_secs(mode)),
            stall_limit: Duration::from_secs(stall_timeout_secs(mode)),
            start: now,
            last_progress: -1,
            last_change: now,
            last_tag: String::new(),
            last_summary: String::new(),
        }
    }

    /// The configured bootstrap timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// The configured stall limit.
    pub fn stall_limit(&self) -> Duration {
        self.stall_limit
    }

    /// Last seen tag (possibly empty).
    pub fn last_tag(&self) -> &str {
        &self.last_tag
    }

    /// Last seen progress, or `-1` before any reply.
    pub fn last_progress(&self) -> i64 {
        self.last_progress
    }

    /// Whether the overall bootstrap timeout has elapsed.
    pub fn timed_out(&self, now: Instant) -> bool {
        now.duration_since(self.start) > self.timeout
    }

    /// Whether no progress has been observed for longer than the stall limit.
    pub fn stalled(&self, now: Instant) -> bool {
        now.duration_since(self.last_change) > self.stall_limit
    }

    /// Message for an overall timeout.
    pub fn timeout_warning(&self) -> String {
        format!(
            "{}: превышено время ожидания ({} с).",
            self.label,
            self.timeout.as_secs()
        )
    }

    /// Message for a ControlPort that never answered.
    pub fn controlport_warning(&self) -> String {
        format!("{}: нет прогресса (ControlPort не отвечает).", self.label)
    }

    /// Message for a bootstrap stall with the last known phase.
    pub fn stall_warning(&self) -> String {
        let tag = if self.last_tag.is_empty() {
            "?"
        } else {
            self.last_tag.as_str()
        };
        format!(
            "{}: нет прогресса {} с (этап «{}», {}%).",
            self.label,
            self.stall_limit.as_secs(),
            tag,
            self.last_progress.max(0)
        )
    }

    /// Message for the case when the SOCKS port never opened.
    pub fn socks_warning(&self) -> String {
        format!("{}: SOCKS-порт не открылся после запуска Tor.", self.label)
    }

    /// Feed a ControlPort reply and update the tracker.
    pub fn on_reply(&mut self, now: Instant, reply: &str) -> Tracking {
        let Some(phase) = parse_bootstrap_phase(reply) else {
            return Tracking::Idle;
        };
        if !phase.tag.is_empty() {
            self.last_tag = phase.tag;
        }
        if !phase.summary.is_empty() {
            self.last_summary = phase.summary;
        }
        let progress = phase.progress as i64;
        let mut tracking = Tracking::Idle;
        if progress != self.last_progress {
            self.last_progress = progress;
            self.last_change = now;
            let friendly = friendly_tag(&self.last_tag)
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    if self.last_summary.is_empty() {
                        "Подключение к сети Tor".to_owned()
                    } else {
                        self.last_summary.clone()
                    }
                });
            let percent = progress.clamp(0, 100) as u8;
            tracking = Tracking::Progress {
                percent,
                detail: format!("{}: {} · {}%", self.label, friendly, progress),
            };
        }
        if progress >= 100 {
            return Tracking::Ready;
        }
        tracking
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instant(_seconds: u64) -> Instant {
        Instant::now()
    }

    #[test]
    fn parses_progress_tag_and_summary() {
        let reply = "650 STATUS\r\nstatus/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=45 TAG=conn SUMMARY=\"Connecting\"\r\n650 OK\r\n";
        let phase = parse_bootstrap_phase(reply).unwrap();
        assert_eq!(phase.progress, 45);
        assert_eq!(phase.tag, "conn");
        assert_eq!(phase.summary, "Connecting");
    }

    #[test]
    fn parse_requires_progress() {
        assert!(parse_bootstrap_phase("250 OK").is_none());
        assert!(parse_bootstrap_phase("PROGRESS=abc").is_none());
        let phase = parse_bootstrap_phase("PROGRESS=0").unwrap();
        assert_eq!(phase.progress, 0);
        assert_eq!(phase.tag, "");
        assert_eq!(phase.summary, "");
    }

    #[test]
    fn tag_map_covers_reference_tags() {
        assert_eq!(friendly_tag("starting"), Some("Запуск Tor"));
        assert_eq!(
            friendly_tag("done"),
            Some("Защищённое соединение установлено")
        );
        assert_eq!(friendly_tag("unknown-tag"), None);
    }

    #[test]
    fn timeout_and_stall_values_match_reference() {
        assert_eq!(bootstrap_timeout_secs("direct"), 35);
        assert_eq!(bootstrap_timeout_secs("obfs4"), 60);
        assert_eq!(bootstrap_timeout_secs("fresh"), 65);
        assert_eq!(bootstrap_timeout_secs("snowflake"), 110);
        assert_eq!(bootstrap_timeout_secs("custom"), 75);
        assert_eq!(bootstrap_timeout_secs("nope"), 75);

        assert_eq!(stall_timeout_secs("direct"), 18);
        assert_eq!(stall_timeout_secs("snowflake"), 60);
        assert_eq!(stall_timeout_secs("custom"), 40);
        assert_eq!(stall_timeout_secs("nope"), 40);
        assert!(stall_timeout_secs("fresh") < stall_timeout_secs("snowflake"));
    }

    #[test]
    fn tracker_emits_progress_only_on_change() {
        let now = instant(0);
        let mut tracker = BootstrapTracker::new("obfs4", "obfs4", now);
        let progress = tracker.on_reply(now, "PROGRESS=10 TAG=conn");
        assert_eq!(
            progress,
            Tracking::Progress {
                percent: 10,
                detail: "obfs4: Подключение к первому узлу · 10%".into(),
            }
        );
        let repeated = tracker.on_reply(now, "PROGRESS=10 TAG=conn");
        assert_eq!(repeated, Tracking::Idle);
        let next = tracker.on_reply(now, "PROGRESS=25 TAG=handshake");
        assert!(matches!(next, Tracking::Progress { percent: 25, .. }));
    }

    #[test]
    fn tracker_uses_summary_fallback_and_default() {
        let now = instant(0);
        let mut tracker = BootstrapTracker::new("direct", "direct", now);
        let first = tracker.on_reply(now, "PROGRESS=5 TAG=weird SUMMARY=\"Doing a thing\"");
        assert_eq!(
            first,
            Tracking::Progress {
                percent: 5,
                detail: "direct: Doing a thing · 5%".into(),
            }
        );
        let mut tracker2 = BootstrapTracker::new("direct", "direct", now);
        let second = tracker2.on_reply(now, "PROGRESS=5 TAG=weird");
        assert_eq!(
            second,
            Tracking::Progress {
                percent: 5,
                detail: "direct: Подключение к сети Tor · 5%".into(),
            }
        );
    }

    #[test]
    fn tracker_reports_ready_and_clamps_percent() {
        let now = instant(0);
        let mut tracker = BootstrapTracker::new("obfs4", "obfs4", now);
        let done = tracker.on_reply(now, "PROGRESS=100 TAG=done");
        assert_eq!(done, Tracking::Ready);
        assert_eq!(tracker.last_progress(), 100);

        let mut clamped = BootstrapTracker::new("obfs4", "obfs4", now);
        let big = clamped.on_reply(now, "PROGRESS=250 TAG=done");
        assert_eq!(big, Tracking::Ready);
    }

    #[test]
    fn tracker_timeout_and_stall_use_configured_limits() {
        let start = Instant::now();
        let tracker = BootstrapTracker::new("direct", "direct", start);
        assert!(!tracker.timed_out(start + Duration::from_secs(34)));
        assert!(tracker.timed_out(start + Duration::from_secs(36)));
        assert!(!tracker.stalled(start + Duration::from_secs(17)));
        assert!(tracker.stalled(start + Duration::from_secs(19)));
    }

    #[test]
    fn tracker_warning_messages_match_reference() {
        let start = Instant::now();
        let mut tracker = BootstrapTracker::new("obfs4", "obfs4", start);
        assert_eq!(
            tracker.timeout_warning(),
            "obfs4: превышено время ожидания (60 с)."
        );
        assert_eq!(
            tracker.controlport_warning(),
            "obfs4: нет прогресса (ControlPort не отвечает)."
        );
        assert_eq!(
            tracker.socks_warning(),
            "obfs4: SOCKS-порт не открылся после запуска Tor."
        );
        assert_eq!(
            tracker.stall_warning(),
            "obfs4: нет прогресса 30 с (этап «?», 0%)."
        );
        tracker.on_reply(start, "PROGRESS=42 TAG=handshake");
        assert_eq!(
            tracker.stall_warning(),
            "obfs4: нет прогресса 30 с (этап «handshake», 42%)."
        );
    }

    #[test]
    fn tracker_resets_change_time_on_new_progress() {
        let start = Instant::now();
        let mut tracker = BootstrapTracker::new("obfs4", "obfs4", start);
        let first = tracker.on_reply(start, "PROGRESS=10 TAG=conn");
        assert!(matches!(first, Tracking::Progress { percent: 10, .. }));
        // 25 seconds later progress advances: stall clock resets.
        let later = start + Duration::from_secs(25);
        tracker.on_reply(later, "PROGRESS=20 TAG=conn_done");
        assert!(!tracker.stalled(later + Duration::from_secs(29)));
        assert!(tracker.stalled(later + Duration::from_secs(31)));
    }
}
