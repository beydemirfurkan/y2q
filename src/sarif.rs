//! SARIF 2.1.0 output, for GitHub code scanning and other viewers.
//!
//! SARIF carries what the text report counts: occurrences in tests,
//! documentation and examples, and findings that need no action, are left out.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};

use crate::catalog::NIST_DISALLOWED_AFTER;
use crate::model::{Confidence, Finding, Occurrence, Report, Urgency, Usage};
use crate::report::SCORING_URL;

const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const HOMEPAGE: &str = "https://github.com/beydemirfurkan/y2q";

struct Rule {
    summary: String,
    /// The most urgent result the rule produced in this run.
    urgency: Urgency,
    precision: Option<Confidence>,
}

pub fn sarif(report: &Report) -> String {
    let cwd = std::env::current_dir().ok();
    let mut rules: BTreeMap<String, Rule> = BTreeMap::new();
    let mut results: Vec<(String, Value)> = Vec::new();
    let mut note = |id: &str, summary: String, urgency: Urgency, precision: Option<Confidence>| {
        let rule = rules.entry(id.to_string()).or_insert(Rule { summary, urgency, precision });
        rule.urgency = rule.urgency.min(urgency);
    };

    for target in &report.targets {
        if let Some(files) = &target.files {
            let is_dir = Path::new(&target.target).is_dir();
            for occurrence in files.occurrences.iter().filter(|o| !o.in_tests && o.urgency != Urgency::Ok) {
                note(
                    &occurrence.rule,
                    summary(occurrence.usage).to_string(),
                    occurrence.urgency,
                    Some(occurrence.confidence),
                );
                let location = artifact_location(&target.target, is_dir, &occurrence.path, cwd.as_deref());
                results.push((occurrence.rule.clone(), occurrence_result(occurrence, location)));
            }
        }
        for finding in target.findings.iter().filter(|f| f.urgency != Urgency::Ok) {
            note(finding.id, finding.title.clone(), finding.urgency, None);
            results.push((finding.id.to_string(), finding_result(&target.target, finding)));
        }
    }

    let index: BTreeMap<&str, usize> = rules.keys().enumerate().map(|(i, id)| (id.as_str(), i)).collect();
    let results: Vec<Value> = results
        .into_iter()
        .map(|(id, mut result)| {
            result["ruleIndex"] = json!(index[id.as_str()]);
            result
        })
        .collect();
    let rules: Vec<Value> = rules.iter().map(|(id, rule)| rule_entry(id, rule)).collect();

    let document = json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": report.tool.name,
                "semanticVersion": report.tool.version,
                "informationUri": HOMEPAGE,
                "rules": rules,
            }},
            "results": results,
        }],
    });
    serde_json::to_string_pretty(&document).expect("SARIF serializes")
}

fn level(urgency: Urgency) -> &'static str {
    match urgency {
        Urgency::Now => "warning",
        Urgency::Plan => "note",
        Urgency::Ok => "none",
    }
}

/// GitHub turns this into the severity it shows: medium for "act now", low for "plan".
fn security_severity(urgency: Urgency) -> &'static str {
    match urgency {
        Urgency::Now => "5.0",
        Urgency::Plan => "2.0",
        Urgency::Ok => "0.0",
    }
}

fn summary(usage: Usage) -> &'static str {
    match usage {
        Usage::KeyExchange => "Key exchange that a quantum computer can break",
        Usage::Encryption => "Public-key encryption that a quantum computer can break",
        Usage::Signature => "Signature algorithm that a quantum computer can break",
        Usage::KeyGeneration => "Key pair for an algorithm that a quantum computer can break",
        Usage::StoredKey => "Stored key for an algorithm that a quantum computer can break",
        Usage::Certificate => "Certificate with a key or signature that a quantum computer can break",
        Usage::Configuration => "Setting that leaves out post-quantum key exchange",
        Usage::Dependency => "Dependency on a library for quantum-vulnerable cryptography",
    }
}

/// Why the occurrence matters, followed by what to do about it when y2q knows.
fn explain(occurrence: &Occurrence) -> String {
    let secrecy = matches!(occurrence.usage, Usage::KeyExchange | Usage::Encryption | Usage::Configuration);
    let why = match occurrence.urgency {
        Urgency::Now if secrecy => {
            "Data protected this way can be recorded today and decrypted once a large quantum computer exists.".into()
        }
        // Urgent without secrecy at stake means weak today; the fix says so itself.
        Urgency::Now if occurrence.fix.is_some() => String::new(),
        Urgency::Now => "This is weak against today's attackers, with or without quantum computers.".into(),
        _ => format!(
            "A quantum computer would break it, but nothing recorded today is at risk. NIST plans to disallow it after {NIST_DISALLOWED_AFTER}."
        ),
    };
    let parts = [why.as_str(), occurrence.fix.as_deref().unwrap_or("")];
    parts.into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" ")
}

fn rule_entry(id: &str, rule: &Rule) -> Value {
    let help = format!("{}.\n\nHow y2q decides what is urgent: {SCORING_URL}", rule.summary);
    let mut properties = json!({
        "tags": ["security", "cryptography", "post-quantum"],
        "security-severity": security_severity(rule.urgency),
    });
    if let Some(precision) = rule.precision {
        properties["precision"] = json!(match precision {
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
        });
    }
    json!({
        "id": id,
        "shortDescription": { "text": rule.summary },
        "fullDescription": { "text": rule.summary },
        "help": { "text": help },
        "helpUri": SCORING_URL,
        "defaultConfiguration": { "level": level(rule.urgency) },
        "properties": properties,
    })
}

fn occurrence_result(occurrence: &Occurrence, location: Value) -> Value {
    let text = format!("{} ({}). {}", occurrence.algorithm, occurrence.usage.label(), explain(occurrence));
    let mut physical = json!({ "artifactLocation": location });
    if let Some(line) = occurrence.line {
        physical["region"] = json!({ "startLine": line });
    }
    json!({
        "ruleId": occurrence.rule,
        "level": level(occurrence.urgency),
        "message": { "text": text },
        "locations": [{ "physicalLocation": physical }],
        "partialFingerprints": { "y2q/v1": occurrence.fingerprint() },
        "properties": {
            "algorithm": occurrence.algorithm,
            "usage": occurrence.usage,
            "urgency": occurrence.urgency,
            "confidence": occurrence.confidence,
        },
    })
}

/// Endpoint findings have no file to point at, so they carry the endpoint as a
/// logical location. Viewers that need a file, GitHub among them, skip these.
fn finding_result(target: &str, finding: &Finding) -> Value {
    let mut text = format!("{target}: {}. {}", finding.title, finding.detail);
    if let Some(fix) = &finding.fix {
        text.push_str(&format!(" {fix}"));
    }
    json!({
        "ruleId": finding.id,
        "level": level(finding.urgency),
        "message": { "text": text },
        "locations": [{ "logicalLocations": [{ "name": target, "kind": "resource" }] }],
        "partialFingerprints": { "y2q/v1": format!("{target}/{}", finding.id) },
        "properties": { "evidence": finding.evidence, "urgency": finding.urgency },
    })
}

/// Where a file is, relative to the directory y2q ran in when that is possible.
/// Code scanning resolves relative locations against the repository root.
fn artifact_location(target: &str, target_is_dir: bool, path: &str, cwd: Option<&Path>) -> Value {
    let joined = if target_is_dir { Path::new(target).join(path) } else { PathBuf::from(path) };
    // `has_root`, not `is_absolute`: on Windows `\work\repo` has no drive
    // letter, so it is not absolute, yet it is no relative path either.
    let relative = if joined.has_root() {
        cwd.and_then(|cwd| joined.strip_prefix(cwd).ok()).map(Path::to_path_buf)
    } else {
        Some(joined.clone())
    };
    match relative {
        Some(relative) => json!({ "uri": encode(&slashes(&relative)), "uriBaseId": "%SRCROOT%" }),
        None => {
            let absolute = slashes(&joined);
            let absolute = if absolute.starts_with('/') { absolute } else { format!("/{absolute}") };
            json!({ "uri": format!("file://{}", encode(&absolute)) })
        }
    }
}

/// The path with forward slashes and without `.` components.
fn slashes(path: &Path) -> String {
    let parts: Vec<String> = path
        .components()
        .filter_map(|component| match component {
            Component::CurDir => None,
            Component::RootDir => Some(String::new()),
            other => Some(other.as_os_str().to_string_lossy().replace('\\', "/")),
        })
        .collect();
    parts.join("/")
}

fn encode(path: &str) -> String {
    let mut encoded = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/:@+,".contains(&byte) {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations_are_relative_to_the_working_directory() {
        let cwd = Some(Path::new("/work/repo"));
        let uri = |target: &str, is_dir: bool, path: &str| artifact_location(target, is_dir, path, cwd);

        assert_eq!(uri(".", true, "src/kex.py"), json!({ "uri": "src/kex.py", "uriBaseId": "%SRCROOT%" }));
        assert_eq!(uri("./services/api", true, "a b.py")["uri"], "services/api/a%20b.py");
        assert_eq!(uri("/work/repo/services", true, "kex.py")["uri"], "services/kex.py");
        assert_eq!(uri("deploy/site.conf", false, "deploy/site.conf")["uri"], "deploy/site.conf");
        assert_eq!(uri("/etc/ssh", true, "sshd_config"), json!({ "uri": "file:///etc/ssh/sshd_config" }));
    }
}
