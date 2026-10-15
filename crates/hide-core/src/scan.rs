//! Finds secrets in text: anything shaped like a known key format, and (when
//! given the vault) the exact secrets stored in it. Findings never contain
//! the secret itself, only a masked preview.

use regex::Regex;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::{
    entry::EntryKind,
    templates::{self, TEMPLATES},
    vault::Vault,
};

/// Vault secrets shorter than this aren't searched for; they'd match too often.
pub const MIN_KNOWN_SECRET_LEN: usize = 8;

/// Lines containing this marker are skipped, e.g. for deliberate test fixtures:
/// `const FAKE = "ghp_…"; // hide:allow`
pub const ALLOW_MARKER: &str = "hide:allow";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum FindingKind {
    /// Shaped like a provider's key; may or may not be one of yours.
    KnownFormat { provider: &'static str },
    /// One of your vault's secrets, verbatim.
    VaultSecret {
        entry: String,
        /// The custom field it came from; absent for the entry's main secret.
        #[serde(skip_serializing_if = "Option::is_none")]
        field: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// 1-based.
    pub line: usize,
    /// 1-based, in characters.
    pub column: usize,
    pub kind: FindingKind,
    /// e.g. `sk-a…(108 chars)`.
    pub preview: String,
}

pub struct Scanner {
    pattern: Regex,
    known: Vec<Known>,
}

/// One exact value to look for, and where it came from.
struct Known {
    value: Zeroizing<String>,
    entry: String,
    field: Option<String>,
}

/// Prefixes that also start ordinary names in code (`re_` for regexes, `rnd_`
/// for random values).
const WORDY_PREFIXES: &[&str] = &["re_", "rnd_"];

/// A `re_parse_the_config_file` style name rather than a key: real keys with
/// these prefixes are random and contain digits.
fn looks_like_identifier(m: &str) -> bool {
    WORDY_PREFIXES
        .iter()
        .find_map(|p| m.strip_prefix(p))
        .is_some_and(|tail| !tail.bytes().any(|b| b.is_ascii_digit()))
}

impl Default for Scanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner {
    /// A scanner for every prefixed format in the template catalog.
    pub fn new() -> Self {
        let mut alternatives: Vec<String> = TEMPLATES
            .iter()
            .flat_map(|t| t.prefixes.iter())
            .map(|p| {
                let tail = match *p {
                    // AWS access key ids are exactly 16 more uppercase characters.
                    "AKIA" | "ASIA" => "[A-Z0-9]{16}",
                    "SG." => r"[A-Za-z0-9_\-.]{20,}",
                    _ => r"[A-Za-z0-9_\-]{20,}",
                };
                format!("{}{tail}", regex::escape(p))
            })
            .collect();
        // Longest first, so `sk-ant-…` isn't matched as plain `sk-…`.
        alternatives.sort_by_key(|a| std::cmp::Reverse(a.len()));
        let pattern = format!(r"(?:^|[^A-Za-z0-9_])({})", alternatives.join("|"));
        Self {
            pattern: Regex::new(&pattern).expect("template prefixes form a valid regex"),
            known: Vec::new(),
        }
    }

    /// Also look for the vault's own passwords, keys, tokens, 2FA secrets and
    /// secret custom fields.
    pub fn with_vault_secrets(mut self, vault: &Vault) -> Self {
        for e in vault.entries() {
            // A note's body is prose, not a value to search for.
            if !matches!(e.kind, EntryKind::Note { .. }) {
                self.remember(e.primary_secret().expose(), &e.title, None);
            }
            // Fields that aren't secret (client IDs, account SIDs) belong in
            // source code, so matching them would only be noise.
            for field in e.fields.iter().filter(|f| f.secret) {
                self.remember(field.value.expose(), &e.title, Some(&field.name));
            }
        }
        self
    }

    fn remember(&mut self, value: &str, entry: &str, field: Option<&str>) {
        if value.chars().count() >= MIN_KNOWN_SECRET_LEN {
            self.known.push(Known {
                value: Zeroizing::new(value.to_owned()),
                entry: entry.to_owned(),
                field: field.map(str::to_owned),
            });
        }
    }

    pub fn scan(&self, text: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if line.contains(ALLOW_MARKER) {
                continue;
            }
            let mut seen: Vec<(usize, usize)> = Vec::new();
            // Exact vault secrets first: they're the most useful to report.
            for known in &self.known {
                let secret = known.value.as_str();
                let mut from = 0;
                while let Some(pos) = line[from..].find(secret) {
                    let start = from + pos;
                    seen.push((start, start + secret.len()));
                    findings.push(Finding {
                        line: index + 1,
                        column: line[..start].chars().count() + 1,
                        kind: FindingKind::VaultSecret {
                            entry: known.entry.clone(),
                            field: known.field.clone(),
                        },
                        preview: mask(secret),
                    });
                    from = start + secret.len();
                }
            }
            for capture in self.pattern.captures_iter(line) {
                let m = capture.get(1).expect("group 1 always participates");
                if seen.iter().any(|&(s, e)| m.start() < e && s < m.end()) {
                    continue;
                }
                if let Some(template) = templates::detect(m.as_str())
                    && !looks_like_identifier(m.as_str())
                {
                    findings.push(Finding {
                        line: index + 1,
                        column: line[..m.start()].chars().count() + 1,
                        kind: FindingKind::KnownFormat {
                            provider: template.id,
                        },
                        preview: mask(m.as_str()),
                    });
                }
            }
        }
        findings.sort_by_key(|f| (f.line, f.column));
        findings
    }
}

/// First four characters and the length, e.g. `ghp_…(40 chars)`.
pub fn mask(secret: &str) -> String {
    let head: String = secret.chars().take(4).collect();
    format!("{head}…({} chars)", secret.chars().count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_known_formats_with_masked_previews() {
        let text = format!(
            "const a = \"{}\";\ntoken: {}\naws_access_key_id = {}\n",
            ["sk-ant-", "api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"].concat(),
            ["ghp_", "0123456789abcdefghijABCDEFGHIJ0123"].concat(),
            ["AKIA", "IOSFODNN7EXAMPLE"].concat(),
        );
        let findings = Scanner::new().scan(&text);
        let providers: Vec<_> = findings
            .iter()
            .map(|f| match &f.kind {
                FindingKind::KnownFormat { provider } => *provider,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(providers, ["anthropic", "github", "aws"]);
        assert_eq!((findings[0].line, findings[0].column), (1, 12));
        assert_eq!(findings[1].preview, "ghp_…(38 chars)");
        assert!(findings.iter().all(|f| !f.preview.contains("AAAAAAAA")));
    }

    #[test]
    fn ignores_prefixes_inside_words_and_short_tails() {
        let text =
            "task-runner-configuration-value-here\nsk-short\nmask-0123456789012345678901234\n";
        assert!(Scanner::new().scan(text).is_empty());
    }

    #[test]
    fn wordy_prefixes_skip_identifiers_but_not_keys() {
        let text = "let re_parse_the_config_file_now = 1;\nrnd_generator_for_the_test_suite\n";
        assert!(Scanner::new().scan(text).is_empty());
        let key = ["re_", "c1tpEyD8_NKFusih9vKVQknRAQfmFcWCv"].concat();
        let findings = Scanner::new().scan(&format!("RESEND_API_KEY={key}\n"));
        assert_eq!(findings.len(), 1);
        assert!(matches!(
            findings[0].kind,
            FindingKind::KnownFormat { provider: "resend" }
        ));
    }

    #[test]
    fn allow_marker_skips_a_line() {
        let key = ["ghp_", "0123456789abcdefghijABCDEFGHIJ0123"].concat();
        let text = format!("a = {key} # {ALLOW_MARKER}\nb = {key}\n");
        let findings = Scanner::new().scan(&text);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 2);
    }

    #[test]
    fn mask_never_reveals_more_than_four_chars() {
        assert_eq!(mask("hunter2hunter2"), "hunt…(14 chars)");
        assert_eq!(mask("ab"), "ab…(2 chars)");
    }
}
