//! Matches source code against the rules in `rules/*.toml`.
//!
//! A rule is a regular expression tied to an algorithm and what it is used
//! for. Rules look at one line at a time and skip comments, docstrings and
//! block comments; they find API calls and identifiers, not data flow.

use std::sync::OnceLock;

use regex::{Regex, RegexSet};
use serde::Deserialize;

use crate::catalog::{self, Quantum};
use crate::model::{Confidence, Occurrence, Urgency, Usage};

const RULE_FILES: &[(&str, &str)] = &[
    ("python", include_str!("../../rules/python.toml")),
    ("javascript", include_str!("../../rules/javascript.toml")),
    ("go", include_str!("../../rules/go.toml")),
    ("java", include_str!("../../rules/java.toml")),
    ("rust", include_str!("../../rules/rust.toml")),
    ("c", include_str!("../../rules/c.toml")),
    ("csharp", include_str!("../../rules/csharp.toml")),
    ("ruby", include_str!("../../rules/ruby.toml")),
    ("php", include_str!("../../rules/php.toml")),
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
    /// The rule does not apply right below a line of code this pattern
    /// matches, such as the fallback branch of a preprocessor conditional.
    #[serde(default)]
    pub unless_previous: Option<String>,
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
    unless_previous: Option<Regex>,
}

impl Rule {
    pub fn matches(&self, line: &str) -> bool {
        self.regex.is_match(line) && !self.unless.as_ref().is_some_and(|unless| unless.is_match(line))
    }

    /// `matches`, knowing the line of code above, if there is one.
    fn matches_after(&self, previous: Option<&str>, line: &str) -> bool {
        self.matches(line)
            && !self.unless_previous.as_ref().zip(previous).is_some_and(|(unless, previous)| unless.is_match(previous))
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
                        let compile = |u: &String| Regex::new(u).unwrap_or_else(|e| panic!("{}: {e}", def.id));
                        let unless = def.unless.as_ref().map(compile);
                        let unless_previous = def.unless_previous.as_ref().map(compile);
                        Rule { def, regex, unless, unless_previous }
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

pub fn scan(extension: &str, text: &str) -> Vec<Occurrence> {
    let code = code_lines(extension, text);
    // A classical key exchange next to a post-quantum KEM is usually the
    // classical half of a hybrid, which is the recommended construction. Only
    // code counts: a comment that plans a migration is not a hybrid.
    let beside_pq_kem = code.iter().any(|(_, line)| catalog::mentions_post_quantum_kem(line));
    let mut found = Vec::new();
    for language in languages().iter().filter(|l| l.extensions.iter().any(|e| e == extension)) {
        for (position, &(index, line)) in code.iter().enumerate() {
            let previous = position.checked_sub(1).map(|p| code[p].1);
            if language.unless.as_ref().is_some_and(|unless| unless.is_match(line)) {
                continue;
            }
            for rule_index in language.set.matches(line) {
                let rule = &language.rules[rule_index];
                if !rule.matches_after(previous, line) {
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

/// How comments are written in a language.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Comments {
    /// `#` lines and triple-quoted docstrings.
    Python,
    /// `#` lines and `=begin`/`=end` blocks.
    Ruby,
    /// `#` lines only: YAML.
    Hash,
    /// `//` lines and `/* */` blocks.
    CLike,
    /// `//`, `#` and `/* */`.
    Php,
}

fn comments(extension: &str) -> Comments {
    match extension {
        "py" => Comments::Python,
        "rb" => Comments::Ruby,
        "yaml" | "yml" => Comments::Hash,
        "php" => Comments::Php,
        _ => Comments::CLike,
    }
}

const TRIPLE_QUOTES: [&str; 2] = ["\"\"\"", "'''"];

/// The lines that hold code, with their index. Comment lines, docstrings and
/// lines inside block comments or multi-line strings are left out. A block
/// comment counts only when a line starts with it: `/*` inside a string, as in
/// a glob, does not start one.
fn code_lines<'a>(extension: &str, text: &'a str) -> Vec<(usize, &'a str)> {
    let style = comments(extension);
    let mut lines = Vec::new();
    // The delimiter that ends the block the scan is inside, if any.
    let mut inside: Option<&str> = None;
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if let Some(end) = inside {
            let closed = if end == "=end" { trimmed.starts_with(end) } else { line.contains(end) };
            if closed {
                inside = None;
            }
            continue;
        }
        let comment = match style {
            Comments::Python => {
                let unprefixed = trimmed.trim_start_matches(['r', 'R', 'b', 'B', 'u', 'U', 'f', 'F']);
                let mut docstring = false;
                for quotes in TRIPLE_QUOTES {
                    // An odd count leaves a string open after this line.
                    if line.matches(quotes).count() % 2 == 1 {
                        inside = Some(quotes);
                    }
                    docstring |= unprefixed.starts_with(quotes);
                }
                trimmed.starts_with('#') || docstring
            }
            Comments::Ruby => {
                if trimmed.starts_with("=begin") {
                    inside = Some("=end");
                }
                trimmed.starts_with('#') || inside.is_some()
            }
            Comments::Hash => trimmed.starts_with('#'),
            Comments::CLike | Comments::Php => {
                let block = trimmed.starts_with("/*");
                if block && !trimmed[2..].contains("*/") {
                    inside = Some("*/");
                }
                // ` * ...` continues a block comment whose start was missed.
                let continuation = trimmed == "*" || trimmed.starts_with("* ") || trimmed.starts_with("*/");
                let hash = style == Comments::Php && trimmed.starts_with('#') && !trimmed.starts_with("#[");
                trimmed.starts_with("//") || block || continuation || hash
            }
        };
        if !comment {
            lines.push((index, line));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn lines_found(extension: &str, text: &str) -> Vec<Option<u32>> {
        scan(extension, text).iter().map(|o| o.line).collect()
    }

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
            for extension in &language.extensions {
                for Rule { def: rule, .. } in &language.rules {
                    // JWT names are checked in the languages they are written in.
                    if language.name == "jwt" && extension != &language.extensions[0] {
                        continue;
                    }
                    let hits: Vec<_> = scan(extension, &rule.example).into_iter().map(|o| o.rule).collect();
                    assert_eq!(
                        hits,
                        std::slice::from_ref(&rule.id),
                        "example of {} in a .{extension} file is matched by {hits:?}",
                        rule.id
                    );
                }
            }
        }
    }

    #[test]
    fn comment_lines_are_skipped() {
        assert!(scan("py", "# key = rsa.generate_private_key(65537, 2048)").is_empty());
        assert!(scan("go", "// rsa.GenerateKey(rand.Reader, 2048)").is_empty());
        assert_eq!(scan("go", "key, _ := rsa.GenerateKey(rand.Reader, 2048)").len(), 1);
    }

    #[test]
    fn docstrings_and_block_comments_are_skipped() {
        let python = "def make():\n    \"\"\"Example:\n\n    key = rsa.generate_private_key(65537, 2048)\n    \"\"\"\n    return rsa.generate_private_key(65537, 2048)\n";
        assert_eq!(lines_found("py", python), [Some(6)]);
        let one_line = "def make():\n    \"\"\"rsa.generate_private_key(65537, 2048)\"\"\"\n";
        assert!(lines_found("py", one_line).is_empty());
        let go = "/*\nkey, _ := rsa.GenerateKey(rand.Reader, 2048)\n*/\nkey, _ := rsa.GenerateKey(rand.Reader, 2048)\n";
        assert_eq!(lines_found("go", go), [Some(4)]);
        let ruby = "=begin\nkey = OpenSSL::PKey::RSA.generate(2048)\n=end\nkey = OpenSSL::PKey::RSA.generate(2048)\n";
        assert_eq!(lines_found("rb", ruby), [Some(4)]);
    }

    #[test]
    fn a_glob_is_not_a_block_comment() {
        let js = "const files = glob('src/**/*.js');\nconst k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n";
        assert_eq!(lines_found("js", js), [Some(2)]);
    }

    #[test]
    fn c_definitions_are_not_uses() {
        for definition in [
            "int ECDH_compute_key(void *out, size_t out_len, const EC_POINT *pub_key,",
            "EC_KEY *EC_KEY_new_by_curve_name(int nid) {",
            "int DSA_generate_parameters_ex(DSA *dsa, unsigned bits, const uint8_t *seed_in,",
            "int DH_compute_key(unsigned char *out, const BIGNUM *peers_key, DH *dh) {",
        ] {
            assert!(scan("c", definition).is_empty(), "{definition}");
        }
        assert_eq!(scan("c", "  return DH_generate_key(dh);").len(), 1);
        assert_eq!(scan("c", "if (!RSA_sign(EVP_MD_type(rctx->md), tbs, tbslen, sig, &out_len, rsa)) {").len(), 1);
        assert_eq!(scan("c", "EC_KEY *key = EC_KEY_new_by_curve_name(nid);").len(), 1);
    }

    #[test]
    fn c_version_fallbacks_do_not_turn_tls13_off() {
        // From netdata: the TLS 1.2 limit applies only where TLS 1.3 does not exist.
        let fallback = "# if defined(TLS1_3_VERSION)\n    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);\n\
                        # elif defined(TLS1_2_VERSION)\n    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);\n# endif\n";
        assert!(scan("c", fallback).is_empty());
        let old_openssl =
            "#if OPENSSL_VERSION_NUMBER < 0x10101000L\nSSL_set_max_proto_version(s, TLS1_2_VERSION);\n#endif\n";
        assert!(scan("c", old_openssl).is_empty());
        let capped =
            "#if OPENSSL_VERSION_NUMBER >= 0x10100000L\nSSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);\n#endif\n";
        assert_eq!(scan("c", capped).len(), 1);
        assert_eq!(scan("c", "SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);").len(), 1);
    }

    #[test]
    fn javascript_private_fields_are_code() {
        assert_eq!(scan("js", "  #key = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });").len(), 1);
    }

    #[test]
    fn a_comment_about_ml_kem_does_not_make_a_hybrid() {
        let planned = "# TODO: migrate to ML-KEM\nshared = key.exchange(ec.ECDH(), peer)\n";
        assert_eq!(scan("py", planned)[0].urgency, Urgency::Now);
        let hybrid = "from kyber_py.ml_kem import ML_KEM_768\nshared = key.exchange(ec.ECDH(), peer)\n";
        assert_eq!(scan("py", hybrid)[0].urgency, Urgency::Plan);
    }
}
