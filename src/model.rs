//! What a scan produces. These types are the JSON output, so field names are
//! part of the public interface.

use serde::{Deserialize, Serialize};

use crate::catalog::Quantum;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tls,
    Ssh,
    /// A file or directory on disk rather than a network endpoint.
    Files,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Tls => "TLS",
            Protocol::Ssh => "SSH",
            Protocol::Files => "files",
        }
    }
}

/// How soon a finding needs attention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Urgency {
    /// Exposed to harvest-now-decrypt-later, or weak even today.
    Now,
    /// Quantum-vulnerable, but nothing recorded today is at risk.
    Plan,
    /// Nothing to do.
    Ok,
}

impl Urgency {
    pub fn label(self) -> &'static str {
        match self {
            Urgency::Now => "act now",
            Urgency::Plan => "plan",
            Urgency::Ok => "ok",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Area {
    KeyExchange,
    Authentication,
    Protocol,
}

impl Area {
    pub fn label(self) -> &'static str {
        match self {
            Area::KeyExchange => "key exchange",
            Area::Authentication => "authentication",
            Area::Protocol => "protocol",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: &'static str,
    pub area: Area,
    pub urgency: Urgency,
    pub title: String,
    pub detail: String,
    /// What was observed on the wire, so the finding can be checked by hand.
    pub evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Algorithm {
    pub name: String,
    pub quantum: Quantum,
}

#[derive(Debug, Clone, Serialize)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    /// End of validity as an RFC 3339 timestamp.
    pub not_after: String,
    pub key: Algorithm,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_bits: Option<u32>,
    pub signature: Algorithm,
}

impl Certificate {
    /// The day the certificate expires, without the time.
    pub fn expires_on(&self) -> &str {
        self.not_after.split('T').next().unwrap_or(&self.not_after)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TlsFacts {
    pub tls13: bool,
    /// Version and cipher suite of a completed handshake.
    pub version: Option<String>,
    pub cipher_suite: Option<String>,
    /// Key exchange group of a completed handshake in which the client lists
    /// X25519MLKEM768 first, as current browsers do.
    pub selected_group: Option<Algorithm>,
    /// Post-quantum groups the server accepts when offered alone.
    pub pq_groups: Vec<String>,
    /// Leaf first, as sent by the server.
    pub certificates: Vec<Certificate>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SshFacts {
    pub banner: String,
    /// In the server's order of preference.
    pub kex: Vec<Algorithm>,
    pub host_keys: Vec<Algorithm>,
}

/// What a piece of cryptography found on disk is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Usage {
    KeyExchange,
    Encryption,
    Signature,
    KeyGeneration,
    StoredKey,
    Certificate,
    Configuration,
    Dependency,
}

impl Usage {
    pub fn label(self) -> &'static str {
        match self {
            Usage::KeyExchange => "key exchange",
            Usage::Encryption => "encryption",
            Usage::Signature => "signature",
            Usage::KeyGeneration => "key generation",
            Usage::StoredKey => "stored key",
            Usage::Certificate => "certificate",
            Usage::Configuration => "configuration",
            Usage::Dependency => "dependency",
        }
    }
}

/// How sure y2q is that an occurrence is what it looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Parsed from a key, certificate or configuration directive.
    High,
    /// A specific API call or identifier.
    Medium,
    /// A hint, such as a dependency on a library.
    Low,
}

/// One place on disk where an algorithm is used.
#[derive(Debug, Clone, Serialize)]
pub struct Occurrence {
    pub rule: String,
    pub usage: Usage,
    pub algorithm: String,
    pub quantum: Quantum,
    pub urgency: Urgency,
    pub confidence: Confidence,
    /// Relative to the scanned path.
    pub path: String,
    /// Found under a test, documentation or example path. Reported, but left
    /// out of the headline counts.
    pub in_tests: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// The matching line or a description of what was parsed.
    pub evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

impl Occurrence {
    /// Identifies the occurrence across runs. The line number is left out and
    /// whitespace is ignored, so moving or re-indenting code keeps it stable.
    pub fn fingerprint(&self) -> String {
        // FNV-1a: stable across platforms and versions, which a baseline needs.
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        let mut feed = |text: &str| {
            for byte in text.bytes().chain([0]) {
                hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
            }
        };
        feed(&self.rule);
        feed(&self.path);
        feed(&self.algorithm);
        self.evidence.split_whitespace().for_each(&mut feed);
        format!("{hash:016x}")
    }
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FileFacts {
    pub files_scanned: usize,
    /// Files that were not read: larger than the size limit, or unreadable.
    #[serde(skip_serializing_if = "is_zero")]
    pub files_skipped: usize,
    pub occurrences: Vec<Occurrence>,
    /// Occurrences left out because the baseline already records them.
    #[serde(skip_serializing_if = "is_zero")]
    pub baselined: usize,
    /// Occurrences left out because the line, or the one above it, says `y2q:ignore`.
    #[serde(skip_serializing_if = "is_zero")]
    pub suppressed: usize,
    /// Occurrences left out of this report to keep it short.
    #[serde(skip_serializing_if = "is_zero")]
    pub omitted: usize,
}

impl FileFacts {
    /// Occurrences of this urgency outside tests, documentation and examples.
    pub fn count(&self, urgency: Urgency) -> usize {
        self.occurrences.iter().filter(|o| o.urgency == urgency && !o.in_tests).count()
    }

    pub fn in_tests(&self) -> usize {
        self.occurrences.iter().filter(|o| o.in_tests).count()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Score {
    pub total: u8,
    pub key_exchange: u8,
    pub authentication: u8,
    pub protocol: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetReport {
    pub target: String,
    pub protocol: Protocol,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<Score>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsFacts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshFacts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<FileFacts>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
}

impl TargetReport {
    /// A report with nothing in it yet.
    pub fn empty(target: String, protocol: Protocol) -> Self {
        TargetReport {
            target,
            protocol,
            error: None,
            score: None,
            tls: None,
            ssh: None,
            files: None,
            findings: Vec::new(),
        }
    }

    pub fn failed(target: String, protocol: Protocol, error: String) -> Self {
        TargetReport { error: Some(error), ..TargetReport::empty(target, protocol) }
    }

    /// True when sessions recorded today stay safe from a future quantum computer.
    pub fn pq_key_exchange(&self) -> bool {
        self.score.is_some_and(|s| s.key_exchange == crate::score::KEY_EXCHANGE_MAX)
    }
}

/// Totals for the files and directories that were scanned.
#[derive(Debug, Clone, Serialize)]
pub struct Inventory {
    pub files_scanned: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub files_skipped: usize,
    pub act_now: usize,
    pub plan: usize,
    /// Occurrences in tests, documentation and examples; not part of the counts above.
    pub in_tests: usize,
    /// Occurrences the baseline already records; not part of the counts above.
    #[serde(skip_serializing_if = "is_zero")]
    pub baselined: usize,
    /// Occurrences marked `y2q:ignore`; not part of the counts above.
    #[serde(skip_serializing_if = "is_zero")]
    pub suppressed: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub targets: usize,
    /// Targets that could be scanned.
    pub scanned: usize,
    /// Targets that could not be scanned; each carries its `error`.
    #[serde(skip_serializing_if = "is_zero")]
    pub failed: usize,
    /// Mean score of the endpoints that could be scanned.
    pub score: Option<u8>,
    /// Endpoints whose key exchange is already post-quantum.
    pub pq_key_exchange: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory: Option<Inventory>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Tool {
    pub name: &'static str,
    pub version: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: Tool,
    pub summary: Summary,
    pub targets: Vec<TargetReport>,
}

impl Report {
    pub fn new(targets: Vec<TargetReport>) -> Self {
        let scores: Vec<u32> = targets.iter().filter_map(|t| t.score).map(|s| u32::from(s.total)).collect();
        let score =
            (!scores.is_empty()).then(|| ((scores.iter().sum::<u32>() as f64 / scores.len() as f64).round()) as u8);
        let files: Vec<&FileFacts> = targets.iter().filter_map(|t| t.files.as_ref()).collect();
        let inventory = (!files.is_empty()).then(|| Inventory {
            files_scanned: files.iter().map(|f| f.files_scanned).sum(),
            files_skipped: files.iter().map(|f| f.files_skipped).sum(),
            act_now: files.iter().map(|f| f.count(Urgency::Now)).sum(),
            plan: files.iter().map(|f| f.count(Urgency::Plan)).sum(),
            in_tests: files.iter().map(|f| f.in_tests()).sum(),
            baselined: files.iter().map(|f| f.baselined).sum(),
            suppressed: files.iter().map(|f| f.suppressed).sum(),
        });
        let summary = Summary {
            targets: targets.len(),
            scanned: targets.iter().filter(|t| t.error.is_none()).count(),
            failed: targets.iter().filter(|t| t.error.is_some()).count(),
            score,
            pq_key_exchange: targets.iter().filter(|t| t.pq_key_exchange()).count(),
            inventory,
        };
        Report { tool: Tool { name: "y2q", version: env!("CARGO_PKG_VERSION") }, summary, targets }
    }
}
