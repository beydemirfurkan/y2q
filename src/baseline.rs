//! A baseline records the occurrences a codebase already has, so that CI can
//! fail only when a change adds a new one.
//!
//! Occurrences are matched by rule, path, algorithm and the text of the line,
//! not by line number: moving code around does not invalidate a baseline.
//!
//! When a baseline covers several directories, the directory is part of the
//! match too, so two services with the same `src/kex.py` keep apart. With one
//! directory it is not, so a baseline written for `.` still applies to the
//! same checkout scanned by its absolute path.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::model::{Occurrence, TargetReport, Urgency};

const VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
pub struct Baseline {
    version: u32,
    entries: Vec<Entry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    /// The directory or file that was scanned, as given. Absent in baselines
    /// from before it was recorded.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    target: String,
    path: String,
    rule: String,
    fingerprint: String,
    /// How many occurrences in this file share the fingerprint.
    count: usize,
}

/// A scanned path as the user may spell it: `./src/`, `src` and `src\\` are one target.
fn target_name(target: &str) -> String {
    let name = target.replace('\\', "/");
    let name = name.trim_end_matches('/');
    let name = name.strip_prefix("./").unwrap_or(name);
    if name.is_empty() { ".".into() } else { name.to_string() }
}

/// Only what the report counts goes into a baseline.
fn tracked(occurrence: &Occurrence) -> bool {
    !occurrence.in_tests && occurrence.urgency != Urgency::Ok
}

impl Baseline {
    pub fn from_targets(targets: &[TargetReport]) -> Self {
        let mut counts: BTreeMap<(String, String, String, String), usize> = BTreeMap::new();
        for target in targets {
            let Some(files) = &target.files else { continue };
            for occurrence in files.occurrences.iter().filter(|o| tracked(o)) {
                let key = (
                    target_name(&target.target),
                    occurrence.path.clone(),
                    occurrence.rule.clone(),
                    occurrence.fingerprint(),
                );
                *counts.entry(key).or_default() += 1;
            }
        }
        let entries = counts.into_iter().map(|((target, path, rule, fingerprint), count)| Entry {
            target,
            path,
            rule,
            fingerprint,
            count,
        });
        Baseline { version: VERSION, entries: entries.collect() }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("cannot read baseline {}: {e}", path.display()))?;
        let baseline: Baseline =
            serde_json::from_str(&text).map_err(|e| format!("{} is not a y2q baseline: {e}", path.display()))?;
        if baseline.version != VERSION {
            return Err(format!(
                "{} is a version {} baseline; this y2q reads version {VERSION}",
                path.display(),
                baseline.version
            ));
        }
        Ok(baseline)
    }

    pub fn to_json(&self) -> String {
        let mut json = serde_json::to_string_pretty(self).expect("baseline serializes");
        json.push('\n');
        json
    }

    /// Number of occurrences the baseline holds.
    pub fn size(&self) -> usize {
        self.entries.iter().map(|e| e.count).sum()
    }

    /// Takes the occurrences the baseline already knows out of the reports.
    pub fn apply(&self, targets: &mut [TargetReport]) {
        let recorded: BTreeSet<&str> = self.entries.iter().map(|e| e.target.as_str()).collect();
        let by_target = recorded.len() > 1;
        let scope = |target: &str| if by_target { target_name(target) } else { String::new() };

        let mut left: HashMap<(String, String), usize> = HashMap::new();
        for entry in &self.entries {
            *left.entry((scope(&entry.target), entry.fingerprint.clone())).or_default() += entry.count;
        }
        for target in targets.iter_mut() {
            let scope = scope(&target.target);
            let Some(files) = target.files.as_mut() else { continue };
            let before = files.occurrences.len();
            files.occurrences.retain(|occurrence| {
                if !tracked(occurrence) {
                    return true;
                }
                match left.get_mut(&(scope.clone(), occurrence.fingerprint())) {
                    Some(count) if *count > 0 => {
                        *count -= 1;
                        false
                    }
                    _ => true,
                }
            });
            files.baselined += before - files.occurrences.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Quantum;
    use crate::model::{Confidence, FileFacts, Protocol, Usage};

    fn occurrence(path: &str, line: u32, evidence: &str) -> Occurrence {
        Occurrence {
            rule: "python.cryptography.ecdh".into(),
            usage: Usage::KeyExchange,
            algorithm: "ECDH".into(),
            quantum: Quantum::Vulnerable,
            urgency: Urgency::Now,
            confidence: Confidence::High,
            path: path.into(),
            in_tests: false,
            line: Some(line),
            evidence: evidence.into(),
            fix: None,
        }
    }

    fn scanned(name: &str, occurrences: Vec<Occurrence>) -> TargetReport {
        let mut report = TargetReport::empty(name.into(), Protocol::Files);
        report.files = Some(FileFacts { files_scanned: 1, occurrences, ..Default::default() });
        report
    }

    fn target(occurrences: Vec<Occurrence>) -> Vec<TargetReport> {
        vec![scanned(".", occurrences)]
    }

    fn left(targets: &[TargetReport]) -> Vec<u32> {
        targets[0].files.as_ref().unwrap().occurrences.iter().filter_map(|o| o.line).collect()
    }

    #[test]
    fn known_occurrences_are_removed_and_new_ones_stay() {
        let old = target(vec![occurrence("a.py", 3, "k.exchange(ec.ECDH(), peer)")]);
        let baseline = Baseline::from_targets(&old);
        assert_eq!(baseline.size(), 1);

        // The known line moved and was re-indented; a second use appeared in another file.
        let mut new =
            target(vec![occurrence("a.py", 40, "k.exchange(ec.ECDH(),  peer)"), occurrence("b.py", 3, "x(ec.ECDH())")]);
        baseline.apply(&mut new);
        assert_eq!(left(&new), [3]);
        assert_eq!(new[0].files.as_ref().unwrap().baselined, 1);
    }

    #[test]
    fn a_second_copy_of_a_known_line_is_new() {
        let old = target(vec![occurrence("a.py", 3, "x(ec.ECDH())")]);
        let baseline = Baseline::from_targets(&old);
        let mut new = target(vec![occurrence("a.py", 3, "x(ec.ECDH())"), occurrence("a.py", 9, "x(ec.ECDH())")]);
        baseline.apply(&mut new);
        assert_eq!(left(&new), [9]);
    }

    #[test]
    fn two_directories_with_the_same_file_keep_apart() {
        let line = "x(ec.ECDH())";
        let old = vec![scanned("services/a", vec![occurrence("kex.py", 3, line)]), scanned("services/b", Vec::new())];
        let baseline = Baseline::from_targets(&old);
        // A second baseline target makes the directory part of the match.
        let mut both = Baseline::from_targets(&[scanned("services/c", vec![occurrence("other.py", 1, "y")])]);
        both.entries.extend(baseline.entries);

        let mut new = vec![
            scanned("./services/a/", vec![occurrence("kex.py", 3, line)]),
            scanned("services/b", vec![occurrence("kex.py", 3, line)]),
        ];
        both.apply(&mut new);
        assert!(left(&new).is_empty(), "services/a is known");
        assert_eq!(new[1].files.as_ref().unwrap().occurrences.len(), 1, "services/b is new");
    }

    #[test]
    fn one_directory_matches_however_it_is_spelled() {
        let baseline = Baseline::from_targets(&[scanned(".", vec![occurrence("a.py", 3, "x(ec.ECDH())")])]);
        let mut new = vec![scanned("/work/repo", vec![occurrence("a.py", 3, "x(ec.ECDH())")])];
        baseline.apply(&mut new);
        assert!(left(&new).is_empty());
    }

    #[test]
    fn baselines_without_targets_still_load() {
        let old = r#"{ "version": 1, "entries": [ { "path": "a.py", "rule": "r", "fingerprint": "f", "count": 1 } ] }"#;
        let baseline: Baseline = serde_json::from_str(old).unwrap();
        assert_eq!(baseline.size(), 1);
    }

    #[test]
    fn target_names_ignore_spelling() {
        for spelling in ["./src", "src/", "src", "./src/"] {
            assert_eq!(target_name(spelling), "src");
        }
        assert_eq!(target_name("./"), ".");
        assert_eq!(target_name("."), ".");
    }

    #[test]
    fn survives_a_round_trip_through_json() {
        let baseline = Baseline::from_targets(&target(vec![occurrence("a.py", 3, "x(ec.ECDH())")]));
        let read: Baseline = serde_json::from_str(&baseline.to_json()).unwrap();
        assert_eq!(read.size(), 1);
    }
}
