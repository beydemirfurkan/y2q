//! What a scan produces. These types are the JSON output, so field names are
//! part of the public interface.

use serde::Serialize;

use crate::catalog::Quantum;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tls,
    Ssh,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Tls => "TLS",
            Protocol::Ssh => "SSH",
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
    pub not_after: String,
    pub key: Algorithm,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_bits: Option<u32>,
    pub signature: Algorithm,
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
    pub findings: Vec<Finding>,
}

impl TargetReport {
    pub fn failed(target: String, protocol: Protocol, error: String) -> Self {
        TargetReport { target, protocol, error: Some(error), score: None, tls: None, ssh: None, findings: Vec::new() }
    }

    /// True when sessions recorded today stay safe from a future quantum computer.
    pub fn pq_key_exchange(&self) -> bool {
        self.score.is_some_and(|s| s.key_exchange == crate::score::KEY_EXCHANGE_MAX)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub targets: usize,
    pub scanned: usize,
    /// Mean score of the targets that could be scanned.
    pub score: Option<u8>,
    /// Targets whose key exchange is already post-quantum.
    pub pq_key_exchange: usize,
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
        let summary = Summary {
            targets: targets.len(),
            scanned: scores.len(),
            score,
            pq_key_exchange: targets.iter().filter(|t| t.pq_key_exchange()).count(),
        };
        Report { tool: Tool { name: "y2q", version: env!("CARGO_PKG_VERSION") }, summary, targets }
    }
}
