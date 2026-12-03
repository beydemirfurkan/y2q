//! Matches source code against the rules in `rules/*.toml`.
//!
//! A rule is a regular expression tied to an algorithm and what it is used
//! for. Rules look at one line at a time and skip comment lines; they find API
//! calls and identifiers, not data flow.

use std::sync::OnceLock;

use regex::{Regex, RegexSet};
use serde::Deserialize;

use crate::catalog::Quantum;
use crate::model::{Confidence, Occurrence, Urgency, Usage};

const RULE_FILES: &[(&str, &str)] = &[
    ("python", include_str!("../../rules/python.toml")),
    ("javascript", include_str!("../../rules/javascript.toml")),
    ("go", include_str!("../../rules/go.toml")),
    ("java", include_str!("../../rules/java.toml")),
    ("jwt", include_str!("../../rules/jwt.toml")),
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    /// File extensions the rules apply to, without the dot.
    extensions: Vec<String>,
    /// No rule in the file applies to lines this pattern matches.
    #[serde(default)]
    unless: Option<String>,
    rule: Vec<RuleDef>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleDef {
    pub id: String,
    pub pattern: String,
    pub algorithm: String,
    pub usage: Usage,
    pub confidence: Confidence,
    /// Defaults to quantum-vulnerable; set for rules that detect post-quantum use.
    #[serde(default = "vulnerable")]
    pub quantum: Quantum,
    /// The rule does not apply to lines this pattern matches.
    #[serde(default)]
    pub unless: Option<String>,
    /// A line the pattern must match. Checked by the test suite.
    #[cfg_attr(not(test), allow(dead_code))]
    pub example: String,
    /// A similar line the pattern must not match.
    #[serde(default)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub counter_example: Option<String>,
}

fn vulnerable() -> Quantum {
    Quantum::Vulnerable
}

pub(crate) struct Rule {
    pub def: RuleDef,
    pub regex: Regex,
    unless: Option<Regex>,
}

impl Rule {
    pub fn matches(&self, line: &str) -> bool {
        self.regex.is_match(line) && !self.unless.as_ref().is_some_and(|unless| unless.is_match(line))
    }
}

pub(crate) struct Language {
    /// Lines the whole rule file leaves alone, such as declarations.
    unless: Option<Regex>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub name: &'static str,
    extensions: Vec<String>,
    set: RegexSet,
    pub rules: Vec<Rule>,
}

pub(crate) fn languages() -> &'static [Language] {
    static LANGUAGES: OnceLock<Vec<Language>> = OnceLock::new();
    LANGUAGES.get_or_init(|| {
        RULE_FILES
            .iter()
            .map(|(name, source)| {
                let file: RuleFile = toml::from_str(source).unwrap_or_else(|e| panic!("rules/{name}.toml: {e}"));
                let set = RegexSet::new(file.rule.iter().map(|r| &r.pattern))
                    .unwrap_or_else(|e| panic!("rules/{name}.toml: {e}"));
                let rules = file
                    .rule
                    .into_iter()
                    .map(|def| {
                        let regex = Regex::new(&def.pattern).expect("pattern compiled as part of the set");
                        let unless =
                            def.unless.as_ref().map(|u| Regex::new(u).unwrap_or_else(|e| panic!("{}: {e}", def.id)));
                        Rule { def, regex, unless }
                    })
                    .collect();
                let unless =
                    file.unless.as_ref().map(|u| Regex::new(u).unwrap_or_else(|e| panic!("rules/{name}.toml: {e}")));
                Language { unless, name, extensions: file.extensions, set, rules }
            })
            .collect()
    })
}

/// True when some rule file covers this extension.
pub fn applies(extension: &str) -> bool {
    languages().iter().any(|l| l.extensions.iter().any(|e| e == extension))
}

fn post_quantum_kem() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)ml[-_]?kem|kyber|sntrup|frodo").unwrap())
}

pub fn scan(extension: &str, text: &str) -> Vec<Occurrence> {
    let mut found = Vec::new();
    // A classical key exchange next to a post-quantum KEM is usually the
    // classical half of a hybrid, which is the recommended construction.
    let beside_pq_kem = post_quantum_kem().is_match(text);
    for language in languages().iter().filter(|l| l.extensions.iter().any(|e| e == extension)) {
        for (index, line) in text.lines().enumerate() {
            if is_comment(line) || language.unless.as_ref().is_some_and(|unless| unless.is_match(line)) {
                continue;
            }
            for rule_index in language.set.matches(line) {
                let rule = &language.rules[rule_index];
                if !rule.matches(line) {
                    continue;
                }
                let def = &rule.def;
                let hybrid_half =
                    beside_pq_kem && def.usage == Usage::KeyExchange && def.quantum == Quantum::Vulnerable;
                found.push(Occurrence {
                    rule: def.id.clone(),
                    usage: def.usage,
                    algorithm: def.algorithm.clone(),
                    quantum: def.quantum,
                    urgency: if hybrid_half { Urgency::Plan } else { super::urgency(def.usage, def.quantum, false) },
                    confidence: if hybrid_half { Confidence::Low } else { def.confidence },
                    path: String::new(),
                    in_tests: false,
                    line: Some(index as u32 + 1),
                    evidence: super::clip(line.trim()),
                    fix: hybrid_half.then(|| HYBRID_NOTE.to_string()),
                });
            }
        }
    }
    found
}

const HYBRID_NOTE: &str = "This file also uses a post-quantum KEM, so this is probably the classical half of a hybrid. Check that no code path uses it alone.";

fn is_comment(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("//") || line.starts_with('#') || line.starts_with('*') || line.starts_with("/*")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn every_rule_matches_its_example_and_not_its_counter_example() {
        for language in languages() {
            for rule in &language.rules {
                assert!(rule.matches(&rule.def.example), "{}: example does not match", rule.def.id);
                if let Some(counter) = &rule.def.counter_example {
                    assert!(!rule.matches(counter), "{}: counter-example matches", rule.def.id);
                }
            }
        }
    }

    #[test]
    fn rule_ids_are_unique_and_prefixed_with_their_file() {
        let mut seen = HashSet::new();
        for language in languages() {
            for Rule { def: rule, .. } in &language.rules {
                assert!(
                    rule.id.starts_with(&format!("{}.", language.name)),
                    "{} should start with '{}.'",
                    rule.id,
                    language.name
                );
                assert!(seen.insert(rule.id.clone()), "duplicate rule id {}", rule.id);
            }
        }
    }

    #[test]
    fn an_example_line_yields_exactly_one_occurrence() {
        // Overlapping rules would report the same line twice.
        for language in languages() {
            let extension = &language.extensions[0];
            for Rule { def: rule, .. } in &language.rules {
                let hits: Vec<_> = scan(extension, &rule.example).into_iter().map(|o| o.rule).collect();
                assert_eq!(hits, std::slice::from_ref(&rule.id), "example of {} is matched by {hits:?}", rule.id);
            }
        }
    }

    #[test]
    fn comment_lines_are_skipped() {
        assert!(scan("py", "# key = rsa.generate_private_key(65537, 2048)").is_empty());
        assert!(scan("go", "// rsa.GenerateKey(rand.Reader, 2048)").is_empty());
        assert_eq!(scan("go", "key, _ := rsa.GenerateKey(rand.Reader, 2048)").len(), 1);
    }
}
