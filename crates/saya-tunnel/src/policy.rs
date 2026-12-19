//! Per-application split-tunneling policy engine.
//!
//! Rules come from `settings.json` (`split_tunneling.policy` and
//! `split_tunneling.rules`). Matching is case-insensitive and
//! platform-friendly (both `\` and `/` separators are accepted):
//!
//! * full-path rules are checked first (safer, preferred);
//! * file-name rules are checked only if no path rule matched;
//! * a process without a matching rule — and an unknown process — follows the
//!   policy default (`all-except-listed` → Tor, `only-listed` → Direct).
//!
//! When the owning process cannot be determined the caller passes `None` and
//! gets the default action, so there is never an implicit "direct hole".

use saya_core::{AppRule, MatchKind, RuleAction, SplitPolicy};

/// Information about the process owning a guest flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowProcess {
    /// Process identifier.
    pub pid: u32,
    /// Full path to the executable, when available.
    pub path: Option<String>,
    /// Executable file name; derived from `path` when omitted.
    pub name: Option<String>,
}

impl FlowProcess {
    /// Build process info from a PID and (optionally) its image path.
    pub fn new(pid: u32, path: Option<String>) -> Self {
        let name = path
            .as_deref()
            .and_then(file_name_from_path)
            .map(str::to_owned);
        Self { pid, path, name }
    }

    /// Explicit constructor for tests/lookups that already know the name.
    pub fn with_name(pid: u32, path: Option<String>, name: Option<String>) -> Self {
        let name = name.or_else(|| {
            path.as_deref()
                .and_then(file_name_from_path)
                .map(str::to_owned)
        });
        Self { pid, path, name }
    }

    /// File name used for name matching (derived from `path` if needed).
    pub fn file_name(&self) -> Option<&str> {
        self.name
            .as_deref()
            .or_else(|| self.path.as_deref().and_then(file_name_from_path))
    }

    /// Human-readable identifier for `RuleMatched` events (never a domain).
    pub fn display_label(&self) -> String {
        if let Some(path) = self.path.as_deref() {
            return path.to_owned();
        }
        if let Some(name) = self.file_name() {
            return name.to_owned();
        }
        format!("pid:{}", self.pid)
    }
}

/// A rule that matched a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    /// Rule value as configured by the user.
    pub app: String,
    /// Match kind of the rule (path or name).
    pub match_by: MatchKind,
    /// Action configured by the rule.
    pub action: RuleAction,
}

/// Result of evaluating the policy for one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecision {
    /// Effective routing action.
    pub action: RuleAction,
    /// Rule that produced the action, if any.
    pub matched: Option<RuleMatch>,
    /// Whether the action equals the policy default (no rule matched or the
    /// rule agrees with the default).
    pub is_default: bool,
}

/// Compiled rule with normalized matching keys.
#[derive(Debug, Clone)]
struct CompiledRule {
    app: String,
    normalized: String,
    match_by: MatchKind,
    action: RuleAction,
}

/// Immutable matcher for split-tunneling rules.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    policy: SplitPolicy,
    rules: Vec<CompiledRule>,
}

impl PolicyEngine {
    /// Compile rules from settings. Empty/whitespace applications are ignored.
    pub fn new(policy: SplitPolicy, rules: &[AppRule]) -> Self {
        let compiled = rules
            .iter()
            .filter_map(|rule| {
                let app = rule.app.trim();
                if app.is_empty() {
                    return None;
                }
                let normalized = match rule.match_by {
                    MatchKind::Path => normalize_path(app),
                    MatchKind::Name => normalize_name(app),
                };
                Some(CompiledRule {
                    app: app.to_owned(),
                    normalized,
                    match_by: rule.match_by,
                    action: rule.action,
                })
            })
            .collect();
        Self {
            policy,
            rules: compiled,
        }
    }

    /// Policy used for processes without a matching rule.
    pub fn policy(&self) -> SplitPolicy {
        self.policy
    }

    /// Number of compiled rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Whether at least one rule matches by file name (weaker matching).
    pub fn has_name_rules(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.match_by == MatchKind::Name)
    }

    /// Effective action for a process that could not be attributed.
    pub fn default_action(&self) -> RuleAction {
        self.policy.default_action()
    }

    /// Evaluate the policy for `process` (`None` = unknown owner).
    pub fn decide(&self, process: Option<&FlowProcess>) -> PolicyDecision {
        let default_action = self.default_action();
        let Some(process) = process else {
            return PolicyDecision {
                action: default_action,
                matched: None,
                is_default: true,
            };
        };

        let path_key = process.path.as_deref().map(normalize_path);
        let name_key = process.file_name().map(normalize_name);

        // Full-path rules take priority over file-name rules.
        if let Some(path_key) = path_key.as_deref() {
            for rule in self
                .rules
                .iter()
                .filter(|rule| rule.match_by == MatchKind::Path)
            {
                if rule.normalized == path_key {
                    return decision(rule, default_action);
                }
            }
        }
        if let Some(name_key) = name_key.as_deref() {
            for rule in self
                .rules
                .iter()
                .filter(|rule| rule.match_by == MatchKind::Name)
            {
                if rule.normalized == name_key {
                    return decision(rule, default_action);
                }
            }
        }

        PolicyDecision {
            action: default_action,
            matched: None,
            is_default: true,
        }
    }
}

fn decision(rule: &CompiledRule, default_action: RuleAction) -> PolicyDecision {
    PolicyDecision {
        action: rule.action,
        matched: Some(RuleMatch {
            app: rule.app.clone(),
            match_by: rule.match_by,
            action: rule.action,
        }),
        is_default: rule.action == default_action,
    }
}

/// Extract the executable file name from a Windows or Unix path.
pub fn file_name_from_path(path: &str) -> Option<&str> {
    let trimmed = path.trim().trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return None;
    }
    let name = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed).trim();
    (!name.is_empty()).then_some(name)
}

/// Normalize a path for case-insensitive comparison (`\` separators, no
/// trailing slash, no `\\?\` prefix).
pub fn normalize_path(value: &str) -> String {
    let mut trimmed = value.trim().replace('/', "\\");
    if let Some(rest) = trimmed.strip_prefix("\\\\?\\") {
        trimmed = rest.to_owned();
    }
    while trimmed.ends_with('\\') && trimmed.len() > 1 {
        trimmed.pop();
    }
    trimmed.to_ascii_lowercase()
}

fn normalize_name(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(app: &str, action: RuleAction, match_by: MatchKind) -> AppRule {
        AppRule {
            app: app.to_owned(),
            action,
            match_by,
        }
    }

    fn process(path: &str) -> FlowProcess {
        FlowProcess::new(42, Some(path.to_owned()))
    }

    #[test]
    fn all_except_listed_defaults_to_tor_and_direct_rule_goes_direct() {
        let engine = PolicyEngine::new(
            SplitPolicy::AllExceptListed,
            &[rule(
                r"C:\Program Files\Browser\browser.exe",
                RuleAction::Direct,
                MatchKind::Path,
            )],
        );
        assert_eq!(engine.policy(), SplitPolicy::AllExceptListed);
        assert_eq!(engine.default_action(), RuleAction::Tor);

        let listed = engine.decide(Some(&process(r"C:\Program Files\Browser\browser.exe")));
        assert_eq!(listed.action, RuleAction::Direct);
        assert_eq!(listed.matched.as_ref().unwrap().action, RuleAction::Direct);
        assert!(!listed.is_default);

        let other = engine.decide(Some(&process(r"C:\Windows\System32\curl.exe")));
        assert_eq!(other.action, RuleAction::Tor);
        assert!(other.matched.is_none());
        assert!(other.is_default);
    }

    #[test]
    fn only_listed_defaults_to_direct_and_tor_rule_goes_through_tor() {
        let engine = PolicyEngine::new(
            SplitPolicy::OnlyListed,
            &[rule("work.exe", RuleAction::Tor, MatchKind::Name)],
        );
        assert_eq!(engine.default_action(), RuleAction::Direct);
        let tor = engine.decide(Some(&process(r"C:\Apps\Work\WORK.EXE")));
        assert_eq!(tor.action, RuleAction::Tor);
        assert_eq!(tor.matched.as_ref().unwrap().match_by, MatchKind::Name);
        let other = engine.decide(Some(&process(r"C:\Apps\other.exe")));
        assert_eq!(other.action, RuleAction::Direct);
        assert!(other.matched.is_none());
        assert!(other.is_default);
    }

    #[test]
    fn path_rule_has_priority_over_name_rule_regardless_of_order() {
        let engine = PolicyEngine::new(
            SplitPolicy::AllExceptListed,
            &[
                rule("app.exe", RuleAction::Direct, MatchKind::Name),
                rule(r"C:\Tools\app.exe", RuleAction::Tor, MatchKind::Path),
            ],
        );
        let decision = engine.decide(Some(&process(r"C:\Tools\APP.EXE")));
        assert_eq!(decision.action, RuleAction::Tor);
        assert_eq!(decision.matched.unwrap().match_by, MatchKind::Path);

        // A different directory only matches the name rule.
        let decision = engine.decide(Some(&process(r"C:\Other\app.exe")));
        assert_eq!(decision.action, RuleAction::Direct);
        assert_eq!(decision.matched.unwrap().match_by, MatchKind::Name);
    }

    #[test]
    fn matching_is_case_and_separator_insensitive() {
        let engine = PolicyEngine::new(
            SplitPolicy::AllExceptListed,
            &[rule(
                r"C:\Program Files\My App\Tool.EXE",
                RuleAction::Direct,
                MatchKind::Path,
            )],
        );
        assert_eq!(
            engine
                .decide(Some(&process("c:/program files/my app/tool.exe")))
                .action,
            RuleAction::Direct
        );
        assert_eq!(
            engine
                .decide(Some(&process(r"\\?\C:\PROGRAM FILES\MY APP\TOOL.EXE")))
                .action,
            RuleAction::Direct
        );
    }

    #[test]
    fn unknown_process_falls_back_to_policy_default_never_to_direct_hole() {
        let all = PolicyEngine::new(SplitPolicy::AllExceptListed, &[]);
        let decision = all.decide(None);
        assert_eq!(decision.action, RuleAction::Tor);
        assert!(decision.is_default);
        assert!(decision.matched.is_none());

        let only = PolicyEngine::new(SplitPolicy::OnlyListed, &[]);
        let decision = only.decide(None);
        assert_eq!(decision.action, RuleAction::Direct);
        assert!(decision.is_default);

        // PID known but path/name unavailable -> still default.
        let anonymous = FlowProcess::new(99, None);
        assert_eq!(only.decide(Some(&anonymous)).action, RuleAction::Direct);
        assert_eq!(all.decide(Some(&anonymous)).action, RuleAction::Tor);
    }

    #[test]
    fn name_rules_warning_flag_and_empty_rules_ignored() {
        let engine = PolicyEngine::new(
            SplitPolicy::AllExceptListed,
            &[
                rule("  ", RuleAction::Direct, MatchKind::Name),
                rule("app.exe", RuleAction::Direct, MatchKind::Name),
            ],
        );
        assert_eq!(engine.rule_count(), 1);
        assert!(engine.has_name_rules());
        let path_only = PolicyEngine::new(
            SplitPolicy::AllExceptListed,
            &[rule(r"C:\a.exe", RuleAction::Direct, MatchKind::Path)],
        );
        assert!(!path_only.has_name_rules());
    }

    #[test]
    fn file_name_extraction_handles_windows_and_unix_paths() {
        assert_eq!(file_name_from_path(r"C:\A\B\app.exe"), Some("app.exe"));
        assert_eq!(file_name_from_path("/usr/bin/curl"), Some("curl"));
        assert_eq!(file_name_from_path("app.exe"), Some("app.exe"));
        assert_eq!(file_name_from_path(r"C:\A\B\app.exe\\"), Some("app.exe"));
        assert_eq!(file_name_from_path("  "), None);
        assert_eq!(normalize_path(r"C:\A\B\"), r"c:\a\b");
    }
}
