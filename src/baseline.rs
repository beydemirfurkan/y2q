//! A baseline records the occurrences a codebase already has, so that CI can
//! fail only when a change adds a new one.
//!
//! Occurrences are matched by rule, path, algorithm and the text of the line,
//! not by line number: moving code around does not invalidate a baseline.

use std::collections::{BTreeMap, HashMap};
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
    path: String,
    rule: String,
    fingerprint: String,
    /// How many occurrences in this file share the fingerprint.
    count: usize,
}

/// Only what the report counts goes into a baseline.
fn tracked(occurrence: &Occurrence) -> bool {
    !occurrence.in_tests && occurrence.urgency != Urgency::Ok
}

impl Baseline {
    pub fn from_targets(targets: &[TargetReport]) -> Self {
        let mut counts: BTreeMap<(String, String, String), usize> = BTreeMap::new();
        let occurrences = targets.iter().filter_map(|t| t.files.as_ref()).flat_map(|f| &f.occurrences);
        for occurrence in occurrences.filter(|o| tracked(o)) {
            *counts.entry((occurrence.path.clone(), occurrence.rule.clone(), occurrence.fingerprint())).or_default() +=
                1;
        }
        let entries =
            counts.into_iter().map(|((path, rule, fingerprint), count)| Entry { path, rule, fingerprint, count });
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
        let mut left: HashMap<&str, usize> = HashMap::new();
        for entry in &self.entries {
            *left.entry(entry.fingerprint.as_str()).or_default() += entry.count;
        }
        for files in targets.iter_mut().filter_map(|t| t.files.as_mut()) {
            let before = files.occurrences.len();
            files.occurrences.retain(|occurrence| {
                if !tracked(occurrence) {
                    return true;
                }
                match left.get_mut(occurrence.fingerprint().as_str()) {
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

    fn target(occurrences: Vec<Occurrence>) -> Vec<TargetReport> {
        let mut report = TargetReport::failed(".".into(), Protocol::Files, String::new());
        report.error = None;
        report.files = Some(FileFacts { files_scanned: 1, occurrences, ..Default::default() });
        vec![report]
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
    fn survives_a_round_trip_through_json() {
        let baseline = Baseline::from_targets(&target(vec![occurrence("a.py", 3, "x(ec.ECDH())")]));
        let read: Baseline = serde_json::from_str(&baseline.to_json()).unwrap();
        assert_eq!(read.size(), 1);
    }
}
