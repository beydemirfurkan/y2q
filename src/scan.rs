//! Runs the probes for each target and collects what they saw. Judging it is
//! left to `assess`, `score` and `findings`.

use std::time::Duration;

use crate::catalog;
use crate::model::{Algorithm, Protocol, SshFacts, TargetReport, TlsFacts};
use crate::probe;
use crate::target::{Endpoint, Target};
use crate::{findings, pool, score};

/// Scans every target, `jobs` at a time, and returns reports in input order.
pub fn scan_all(targets: &[Target], timeout: Duration, jobs: usize) -> Vec<TargetReport> {
    pool::map(targets, jobs, |target| scan(target, timeout))
}

pub fn scan(target: &Target, timeout: Duration) -> TargetReport {
    match target {
        Target::Path(path) => scan_path(path),
        Target::Endpoint(endpoint) => match endpoint.protocol {
            Protocol::Tls => scan_tls(endpoint, timeout),
            Protocol::Ssh => scan_ssh(endpoint, timeout),
            Protocol::Files => unreachable!("endpoints are TLS or SSH"),
        },
    }
}

fn scan_path(path: &std::path::Path) -> TargetReport {
    let shown = path.display().to_string();
    match crate::files::scan(path) {
        Ok(facts) => TargetReport { files: Some(facts), ..TargetReport::empty(shown, Protocol::Files) },
        Err(e) => TargetReport::failed(shown, Protocol::Files, e.to_string()),
    }
}

fn scan_tls(target: &Endpoint, timeout: Duration) -> TargetReport {
    let handshake = match probe::tls_cert::handshake(&target.host, target.port, timeout) {
        Ok(handshake) => handshake,
        Err(e) => return TargetReport::failed(target.display(), Protocol::Tls, explain(&e)),
    };
    let facts = tls_facts(target, timeout, handshake);
    TargetReport {
        score: Some(score::tls(&facts)),
        findings: findings::tls(&facts),
        tls: Some(facts),
        ..TargetReport::empty(target.display(), Protocol::Tls)
    }
}

fn tls_facts(target: &Endpoint, timeout: Duration, handshake: probe::tls_cert::Handshake) -> TlsFacts {
    let tls13 = handshake.version == "TLS 1.3";
    // The survey only adds detail; a server that dislikes the probe still gets a report.
    let survey = if tls13 {
        probe::tls::survey(&target.host, target.port, timeout).unwrap_or_default()
    } else {
        Default::default()
    };

    // The completed handshake is the stronger evidence; the survey fills in
    // what else the server would accept.
    let selected = handshake.group.or(survey.selected);
    let mut pq_groups: Vec<u16> = survey.pq_supported;
    if let Some(group) = selected.filter(|&id| catalog::tls_group(id).1.is_safe() && !pq_groups.contains(&id)) {
        pq_groups.insert(0, group);
    }

    TlsFacts {
        tls13,
        version: Some(handshake.version),
        cipher_suite: Some(handshake.cipher_suite),
        selected_group: selected.map(|id| {
            let (name, quantum) = catalog::tls_group(id);
            Algorithm { name, quantum }
        }),
        pq_groups: pq_groups.iter().map(|&id| catalog::tls_group(id).0).collect(),
        certificates: handshake.certificates,
    }
}

fn scan_ssh(target: &Endpoint, timeout: Duration) -> TargetReport {
    let seen = match probe::ssh::probe(&target.host, target.port, timeout) {
        Ok(seen) => seen,
        Err(e) => return TargetReport::failed(target.display(), Protocol::Ssh, explain(&e)),
    };
    let facts = SshFacts {
        banner: seen.banner,
        kex: seen
            .kex
            .into_iter()
            .filter_map(|name| catalog::ssh_kex(&name).map(|quantum| Algorithm { name, quantum }))
            .collect(),
        host_keys: seen
            .host_keys
            .into_iter()
            .map(|name| Algorithm { quantum: catalog::ssh_host_key(&name), name })
            .collect(),
    };
    TargetReport {
        score: Some(score::ssh(&facts)),
        findings: findings::ssh(&facts),
        ssh: Some(facts),
        ..TargetReport::empty(target.display(), Protocol::Ssh)
    }
}

fn explain(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut | WouldBlock => "timed out".into(),
        ConnectionRefused => "connection refused".into(),
        UnexpectedEof | ConnectionReset | ConnectionAborted => "connection closed by the server".into(),
        _ if e.to_string().contains("lookup address") => "host name does not resolve".into(),
        _ => e.to_string(),
    }
}
