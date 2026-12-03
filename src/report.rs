//! Renders a report for people (text) or for other programs (JSON).

use std::fmt::Write;

use anstyle::{AnsiColor, Style};

use crate::model::{Area, FileFacts, Occurrence, Protocol, Report, Score, SshFacts, TargetReport, TlsFacts, Urgency};
use crate::score::{AUTHENTICATION_MAX, KEY_EXCHANGE_MAX, PROTOCOL_MAX};

const WIDTH: usize = 80;
pub(crate) const SCORING_URL: &str = "https://github.com/beydemirfurkan/y2q/blob/main/docs/scoring.md";

const BOLD: Style = Style::new().bold();
const DIM: Style = Style::new().dimmed();
const RED: Style = AnsiColor::Red.on_default();
const YELLOW: Style = AnsiColor::Yellow.on_default();
const GREEN: Style = AnsiColor::Green.on_default();

pub fn json(report: &Report) -> String {
    serde_json::to_string_pretty(report).expect("report serializes")
}

/// How much of each finding the text report spells out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detail {
    /// Only what needs action now. Used when several endpoints share the screen.
    ActNow,
    /// Also what needs planning. The default for a single endpoint.
    Plan,
    /// Everything, including findings that need no action.
    All,
}

impl Detail {
    fn shows(self, urgency: Urgency) -> bool {
        match urgency {
            Urgency::Now => true,
            Urgency::Plan => self != Detail::ActNow,
            Urgency::Ok => self == Detail::All,
        }
    }
}

/// Text with ANSI styling; the caller strips it when output is not a terminal.
pub fn text(report: &Report, verbose: bool) -> String {
    let detail = match (verbose, report.targets.len()) {
        (true, _) => Detail::All,
        (false, 1) => Detail::Plan,
        (false, _) => Detail::ActNow,
    };
    let mut out = String::new();
    for target in &report.targets {
        render_target(&mut out, target, detail);
        out.push('\n');
    }

    let s = &report.summary;
    let endpoints = report.targets.iter().filter(|t| t.protocol != Protocol::Files).count();
    if endpoints > 1 {
        let scanned = report.targets.iter().filter(|t| t.score.is_some()).count();
        let score = s.score.map_or("n/a".to_string(), |v| v.to_string());
        let _ = writeln!(
            out,
            "{BOLD}{endpoints} endpoints{BOLD:#}: {scanned} scanned, mean score {score}, {} with post-quantum key exchange",
            s.pq_key_exchange
        );
    }
    let _ = writeln!(out, "{DIM}How to read this: {SCORING_URL}{DIM:#}");
    out
}

fn render_target(out: &mut String, target: &TargetReport, detail: Detail) {
    let heading = format!("{} ({})", target.target, target.protocol.label());
    if let Some(files) = &target.files {
        render_files(out, &heading, files, detail);
        return;
    }
    let Some(score) = target.score else {
        let reason = target.error.as_deref().unwrap_or("unknown error");
        let _ = writeln!(out, "{BOLD}{heading}{BOLD:#}  {RED}could not scan: {reason}{RED:#}");
        return;
    };

    let total = format!("{}/100", score.total);
    let style = score_style(score.total);
    let _ = writeln!(out, "{BOLD}{heading}{BOLD:#}{}{style}{BOLD}{total}{BOLD:#}{style:#}", gap(&heading, &total, 0));

    for (area, value) in rows(target) {
        let urgency = area_urgency(area, score);
        let label = urgency.label();
        let left = format!("{:<16}{}", area.label(), clip(&value, WIDTH - 2 - 16 - label.len() - 2));
        let style = urgency_style(urgency);
        let _ = writeln!(out, "  {left}{}{style}{label}{style:#}", gap(&left, label, 2));
    }

    let mut findings: Vec<_> = target.findings.iter().filter(|f| detail.shows(f.urgency)).collect();
    findings.sort_by_key(|f| f.urgency);
    for finding in findings {
        let style = urgency_style(finding.urgency);
        let _ = writeln!(out, "\n  {style}{}{style:#}  {BOLD}{}{BOLD:#}", finding.urgency.label(), finding.title);
        paragraph(out, &finding.detail, Style::new());
        if let Some(fix) = &finding.fix {
            paragraph(out, &format!("Fix: {fix}"), Style::new());
        }
        paragraph(out, &format!("Seen: {}", finding.evidence), DIM);
    }
}

/// Occurrences listed per urgency before the rest is summarised.
const LISTED: usize = 20;

fn render_files(out: &mut String, heading: &str, files: &FileFacts, detail: Detail) {
    let scanned = format!("{} file{}", files.files_scanned, if files.files_scanned == 1 { "" } else { "s" });
    let _ = writeln!(out, "{BOLD}{heading}{BOLD:#}{}{DIM}{scanned}{DIM:#}", gap(heading, &scanned, 0));

    let groups = [
        (Urgency::Now, "secrecy at stake: data recorded today can be decrypted later"),
        (Urgency::Plan, "signatures, keys and certificates to migrate by 2035"),
        (Urgency::Ok, "already post-quantum"),
    ];
    if files.occurrences.is_empty() {
        let _ = writeln!(out, "  No public-key cryptography found.");
        return;
    }
    for (urgency, meaning) in groups {
        let style = urgency_style(urgency);
        let _ =
            writeln!(out, "  {style}{:<9}{style:#}{:>5}  {DIM}{meaning}{DIM:#}", urgency.label(), files.count(urgency));
    }

    let in_tests = files.in_tests();
    if in_tests > 0 {
        let _ =
            writeln!(out, "  {DIM}{:<9}{in_tests:>5}  in tests, docs and examples; not counted above{DIM:#}", "also");
    }

    if files.baselined > 0 {
        let _ = writeln!(
            out,
            "  {DIM}{:<9}{:>5}  already in the baseline; not counted above{DIM:#}",
            "known", files.baselined
        );
    }

    let limit = if detail == Detail::All { usize::MAX } else { LISTED };
    for (urgency, _) in groups {
        let occurrences: Vec<&Occurrence> =
            files.occurrences.iter().filter(|o| o.urgency == urgency && !o.in_tests).collect();
        if !occurrences.is_empty() && detail.shows(urgency) {
            let style = urgency_style(urgency);
            list(out, &format!("{style}{}{style:#}", urgency.label()), urgency.label().len(), &occurrences, limit);
        }
    }
    let tests: Vec<&Occurrence> = files.occurrences.iter().filter(|o| o.in_tests).collect();
    if !tests.is_empty() && detail == Detail::All {
        let title = "tests, docs and examples";
        list(out, &format!("{DIM}{title}{DIM:#}"), title.len(), &tests, limit);
    }
}

fn list(out: &mut String, title: &str, title_width: usize, occurrences: &[&Occurrence], limit: usize) {
    let counts = clip(&tally(occurrences), WIDTH - 4 - title_width);
    let _ = writeln!(out, "\n  {title}  {DIM}{counts}{DIM:#}");
    for occurrence in occurrences.iter().take(limit) {
        let location = match occurrence.line {
            Some(line) => format!("{}:{line}", occurrence.path),
            None => occurrence.path.clone(),
        };
        let left = format!("{:<22} {:<15}", clip(&occurrence.algorithm, 22), occurrence.usage.label());
        let _ = writeln!(out, "    {BOLD}{left}{BOLD:#} {}", clip_start(&location, WIDTH - 4 - 39));
        let _ = writeln!(out, "      {DIM}{}{DIM:#}", clip(&occurrence.evidence, WIDTH - 6));
        if let Some(fix) = &occurrence.fix {
            for line in wrap(&format!("Fix: {fix}"), WIDTH - 6) {
                let _ = writeln!(out, "      {line}");
            }
        }
    }
    if occurrences.len() > limit {
        let _ =
            writeln!(out, "    {DIM}... and {} more; use -v or --json to see all{DIM:#}", occurrences.len() - limit);
    }
}

/// "RSA 7, ECDSA 3": how often each algorithm appears, most frequent first.
fn tally(occurrences: &[&Occurrence]) -> String {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for occurrence in occurrences {
        match counts.iter_mut().find(|(name, _)| *name == occurrence.algorithm) {
            Some((_, count)) => *count += 1,
            None => counts.push((&occurrence.algorithm, 1)),
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let shown: Vec<String> = counts.iter().take(6).map(|(name, count)| format!("{name} {count}")).collect();
    let more = if counts.len() > 6 { ", ..." } else { "" };
    format!("{}{more}", shown.join(", "))
}

fn rows(target: &TargetReport) -> Vec<(Area, String)> {
    match (target.protocol, &target.tls, &target.ssh) {
        (Protocol::Tls, Some(tls), _) => tls_rows(tls),
        (Protocol::Ssh, _, Some(ssh)) => ssh_rows(ssh),
        _ => Vec::new(),
    }
}

fn tls_rows(tls: &TlsFacts) -> Vec<(Area, String)> {
    let key_exchange = match &tls.selected_group {
        Some(group) => format!("{} ({})", group.name, group.quantum.label()),
        None => "classical only".to_string(),
    };
    let authentication = tls
        .certificates
        .first()
        .map_or("no certificate seen".to_string(), |leaf| format!("{} key, {}", leaf.key.name, leaf.signature.name));
    let protocol =
        [tls.version.as_deref(), tls.cipher_suite.as_deref()].into_iter().flatten().collect::<Vec<_>>().join(", ");
    vec![(Area::KeyExchange, key_exchange), (Area::Authentication, authentication), (Area::Protocol, protocol)]
}

fn ssh_rows(ssh: &SshFacts) -> Vec<(Area, String)> {
    let best = ssh.kex.iter().find(|k| k.quantum.is_safe()).or(ssh.kex.first());
    let key_exchange = best.map_or("none offered".to_string(), |k| format!("{} ({})", k.name, k.quantum.label()));
    let authentication = ssh.host_keys.iter().map(|k| k.name.as_str()).collect::<Vec<_>>().join(", ");
    vec![
        (Area::KeyExchange, key_exchange),
        (Area::Authentication, authentication),
        (Area::Protocol, ssh.banner.clone()),
    ]
}

fn area_urgency(area: Area, score: Score) -> Urgency {
    let (points, max) = match area {
        Area::KeyExchange => (score.key_exchange, KEY_EXCHANGE_MAX),
        Area::Authentication => (score.authentication, AUTHENTICATION_MAX),
        Area::Protocol => (score.protocol, PROTOCOL_MAX),
    };
    match area {
        _ if points == max => Urgency::Ok,
        Area::Authentication if points > 0 => Urgency::Plan,
        _ => Urgency::Now,
    }
}

fn score_style(total: u8) -> Style {
    match total {
        85.. => GREEN,
        45..85 => YELLOW,
        _ => RED,
    }
}

fn urgency_style(urgency: Urgency) -> Style {
    match urgency {
        Urgency::Now => RED,
        Urgency::Plan => YELLOW,
        Urgency::Ok => GREEN,
    }
}

/// Spaces that push `right` to the right edge; always at least two.
fn gap(left: &str, right: &str, indent: usize) -> String {
    let used = indent + left.chars().count() + right.chars().count();
    " ".repeat(WIDTH.saturating_sub(used).max(2))
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut clipped: String = text.chars().take(max.saturating_sub(3)).collect();
    clipped.push_str("...");
    clipped
}

/// Keeps the end of a long path, which is the part that identifies the file.
fn clip_start(text: &str, max: usize) -> String {
    let len = text.chars().count();
    if len <= max {
        return text.to_string();
    }
    let tail: String = text.chars().skip(len - max.saturating_sub(3)).collect();
    format!("...{tail}")
}

fn paragraph(out: &mut String, text: &str, style: Style) {
    const INDENT: &str = "    ";
    for line in wrap(text, WIDTH - INDENT.len()) {
        let _ = writeln!(out, "{INDENT}{style}{line}{style:#}");
    }
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_on_word_boundaries() {
        assert_eq!(wrap("one two three four", 9), ["one two", "three", "four"]);
        assert_eq!(wrap("averyveryverylongword x", 5), ["averyveryverylongword", "x"]);
        assert!(wrap("", 10).is_empty());
    }

    #[test]
    fn clips_long_values() {
        assert_eq!(clip("short", 10), "short");
        assert_eq!(clip("abcdefghij", 8), "abcde...");
    }

    #[test]
    fn long_paths_keep_their_end() {
        assert_eq!(clip_start("a/b/c.py:12", 20), "a/b/c.py:12");
        assert_eq!(clip_start("very/long/path/to/file.py:12", 14), ".../file.py:12");
    }

    #[test]
    fn right_column_lines_up() {
        assert_eq!(format!("ab{}cd", gap("ab", "cd", 0)).len(), WIDTH);
        assert_eq!(gap(&"x".repeat(100), "cd", 0), "  ");
    }
}
