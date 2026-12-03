//! Runs the probes for one target and turns what they saw into findings.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::catalog::{self, NIST_DEPRECATED_AFTER, NIST_DISALLOWED_AFTER, Quantum};
use crate::model::{Algorithm, Area, Finding, Protocol, SshFacts, TargetReport, TlsFacts, Urgency};
use crate::probe;
use crate::score;
use crate::target::{Endpoint, Target};

const HARVEST: &str = "Someone who records this traffic today could decrypt it once a large quantum computer exists (harvest now, decrypt later).";

/// Scans every target, `jobs` at a time, and returns reports in input order.
pub fn scan_all(targets: &[Target], timeout: Duration, jobs: usize) -> Vec<TargetReport> {
    let next = AtomicUsize::new(0);
    let reports: Vec<Mutex<Option<TargetReport>>> = targets.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..jobs.clamp(1, targets.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(target) = targets.get(i) else { break };
                    *reports[i].lock().unwrap() = Some(scan(target, timeout));
                }
            });
        }
    });
    reports.into_iter().map(|slot| slot.into_inner().unwrap().expect("every target is scanned")).collect()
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
        Ok(facts) => TargetReport {
            target: shown,
            protocol: Protocol::Files,
            error: None,
            score: None,
            tls: None,
            ssh: None,
            files: Some(facts),
            findings: Vec::new(),
        },
        Err(e) => TargetReport::failed(shown, Protocol::Files, e.to_string()),
    }
}

fn scan_tls(target: &Endpoint, timeout: Duration) -> TargetReport {
    let fail = |e: std::io::Error| TargetReport::failed(target.display(), Protocol::Tls, explain(&e));

    let handshake = match probe::tls_cert::handshake(&target.host, target.port, timeout) {
        Ok(handshake) => handshake,
        Err(e) => return fail(e),
    };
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

    let facts = TlsFacts {
        tls13,
        version: Some(handshake.version),
        cipher_suite: Some(handshake.cipher_suite),
        selected_group: selected.map(|id| {
            let (name, quantum) = catalog::tls_group(id);
            Algorithm { name, quantum }
        }),
        pq_groups: pq_groups.iter().map(|&id| catalog::tls_group(id).0).collect(),
        certificates: handshake.certificates,
    };
    TargetReport {
        target: target.display(),
        protocol: Protocol::Tls,
        error: None,
        score: Some(score::tls(&facts)),
        findings: tls_findings(&facts),
        tls: Some(facts),
        ssh: None,
        files: None,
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
        target: target.display(),
        protocol: Protocol::Ssh,
        error: None,
        score: Some(score::ssh(&facts)),
        findings: ssh_findings(&facts),
        tls: None,
        ssh: Some(facts),
        files: None,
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

fn tls_findings(facts: &TlsFacts) -> Vec<Finding> {
    let mut findings = Vec::new();
    let version = facts.version.as_deref().unwrap_or("an older TLS version");

    match &facts.selected_group {
        _ if !facts.tls13 => findings.push(Finding {
            id: "tls.protocol.no-tls13",
            area: Area::Protocol,
            urgency: Urgency::Now,
            title: "TLS 1.3 is not available".into(),
            detail: format!("Post-quantum key exchange is only defined for TLS 1.3, so sessions use classical key exchange. {HARVEST}"),
            evidence: format!("handshake completed with {version}"),
            fix: Some("Enable TLS 1.3, then a hybrid group such as X25519MLKEM768.".into()),
        }),
        Some(group) if group.quantum.is_safe() => findings.push(Finding {
            id: "tls.kex.post-quantum",
            area: Area::KeyExchange,
            urgency: Urgency::Ok,
            title: "Key exchange is post-quantum".into(),
            detail: format!(
                "The server selects {} when a client lists it first, as current browsers do. Traffic recorded today stays protected against a future quantum computer.",
                group.name
            ),
            evidence: format!("handshake completed with {}", group.name),
            fix: None,
        }),
        Some(group) if !facts.pq_groups.is_empty() => findings.push(Finding {
            id: "tls.kex.not-preferred",
            area: Area::KeyExchange,
            urgency: Urgency::Now,
            title: "Post-quantum key exchange is available but not preferred".into(),
            detail: format!(
                "The server accepts {} but picks {} even when the client lists the post-quantum group first.",
                facts.pq_groups.join(", "),
                group.name
            ),
            evidence: format!("handshake completed with {}; accepted when offered alone: {}", group.name, facts.pq_groups.join(", ")),
            fix: Some("Move the hybrid group to the front of the server's group list (nginx: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`).".into()),
        }),
        group => {
            let name = group.as_ref().map_or("a classical group", |g| g.name.as_str());
            findings.push(Finding {
                id: "tls.kex.classical",
                area: Area::KeyExchange,
                urgency: Urgency::Now,
                title: "Key exchange is not post-quantum".into(),
                detail: format!("Sessions use {name}. {HARVEST}"),
                evidence: format!("handshake completed with {name}; no post-quantum group accepted"),
                fix: Some(
                    "Enable the hybrid group X25519MLKEM768. OpenSSL 3.5 and newer offer it by default, so check that the \
                     server's group list does not leave it out (nginx: remove `ssl_ecdh_curve`, or set \
                     `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`). If a CDN or load balancer terminates TLS, \
                     enable it there."
                        .into(),
                ),
            });
        }
    }

    if let Some(leaf) = facts.certificates.first() {
        let evidence = format!(
            "leaf certificate '{}': key {}, signed with {}, expires {}",
            leaf.subject,
            leaf.key.name,
            leaf.signature.name,
            leaf.expires_on()
        );
        if leaf.key.quantum.is_safe() && leaf.signature.quantum.is_safe() {
            findings.push(Finding {
                id: "tls.cert.post-quantum",
                area: Area::Authentication,
                urgency: Urgency::Ok,
                title: format!("Certificate uses {}", leaf.key.name),
                detail: "The server authenticates with a post-quantum signature.".into(),
                evidence,
                fix: None,
            });
        } else if score::tls_certificate_is_weak(facts) {
            findings.push(Finding {
                id: "tls.cert.weak",
                area: Area::Authentication,
                urgency: Urgency::Now,
                title: "Certificate is weak by today's standards".into(),
                detail: "The key is shorter than 2048 bits or the signature uses MD5 or SHA-1. This is a problem with or without quantum computers.".into(),
                evidence,
                fix: Some("Reissue the certificate with an RSA key of at least 2048 bits or an ECDSA P-256 key, signed with SHA-256 or better.".into()),
            });
        } else if leaf.key.quantum == Quantum::Vulnerable || leaf.signature.quantum == Quantum::Vulnerable {
            findings.push(Finding {
                id: "tls.cert.classical",
                area: Area::Authentication,
                urgency: Urgency::Plan,
                title: format!("Certificate uses {}", leaf.key.name),
                detail: format!(
                    "A quantum computer could forge RSA and elliptic-curve signatures, but only at the time of an attack: nothing recorded today is affected. NIST IR 8547 deprecates these algorithms after {NIST_DEPRECATED_AFTER} and disallows them after {NIST_DISALLOWED_AFTER}."
                ),
                evidence,
                fix: Some("No change needed yet. Follow your certificate authority's post-quantum roadmap and automate renewal so switching is a configuration change.".into()),
            });
        }
    }
    findings
}

fn ssh_findings(facts: &SshFacts) -> Vec<Finding> {
    let mut findings = Vec::new();
    let names = |algorithms: &[&Algorithm]| algorithms.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", ");

    if !facts.banner.starts_with("SSH-2.0-") {
        findings.push(Finding {
            id: "ssh.protocol.legacy",
            area: Area::Protocol,
            urgency: Urgency::Now,
            title: "Server still accepts SSH protocol 1".into(),
            detail: "Protocol 1 has been broken for years and has no post-quantum key exchange.".into(),
            evidence: format!("banner: {}", facts.banner),
            fix: Some("Disable protocol 1 or upgrade the SSH server.".into()),
        });
    }

    let safe: Vec<&Algorithm> = facts.kex.iter().filter(|k| k.quantum.is_safe()).collect();
    if safe.is_empty() {
        let offered: Vec<&Algorithm> = facts.kex.iter().take(3).collect();
        findings.push(Finding {
            id: "ssh.kex.classical",
            area: Area::KeyExchange,
            urgency: Urgency::Now,
            title: "Key exchange is not post-quantum".into(),
            detail: format!("The server offers only classical key exchange. {HARVEST}"),
            evidence: format!("{}; offered: {}{}", facts.banner, names(&offered), if facts.kex.len() > 3 { ", ..." } else { "" }),
            fix: Some(
                "Upgrade to OpenSSH 9.9 or newer for mlkem768x25519-sha256 (the default from 10.0). OpenSSH 9.0 and newer \
                 already offer sntrup761x25519-sha512. If sshd_config sets KexAlgorithms, add the post-quantum methods to it."
                    .into(),
            ),
        });
    } else {
        findings.push(Finding {
            id: "ssh.kex.post-quantum",
            area: Area::KeyExchange,
            urgency: Urgency::Ok,
            title: "Key exchange is post-quantum".into(),
            detail: "The server offers hybrid post-quantum key exchange. OpenSSH clients from 9.0 on choose it by default; older clients fall back to a classical method.".into(),
            evidence: format!("offered: {}", names(&safe)),
            fix: None,
        });
    }

    let all: Vec<&Algorithm> = facts.host_keys.iter().collect();
    let evidence = format!("host key algorithms: {}", names(&all));
    if facts.host_keys.iter().any(|k| k.quantum.is_safe()) {
        findings.push(Finding {
            id: "ssh.hostkey.post-quantum",
            area: Area::Authentication,
            urgency: Urgency::Ok,
            title: "Host key is post-quantum".into(),
            detail: "The server can authenticate with a post-quantum signature.".into(),
            evidence,
            fix: None,
        });
    } else if score::ssh_host_keys_are_weak(facts) {
        findings.push(Finding {
            id: "ssh.hostkey.weak",
            area: Area::Authentication,
            urgency: Urgency::Now,
            title: "Host keys are weak by today's standards".into(),
            detail: "The server offers nothing better than SHA-1 RSA or DSA signatures. This is a problem with or without quantum computers.".into(),
            evidence,
            fix: Some("Generate an Ed25519 host key (`ssh-keygen -t ed25519`) and upgrade the SSH server.".into()),
        });
    } else {
        findings.push(Finding {
            id: "ssh.hostkey.classical",
            area: Area::Authentication,
            urgency: Urgency::Plan,
            title: "Host keys are classical".into(),
            detail: format!(
                "Host key signatures prove the server's identity at connection time; recorded sessions are not affected. NIST IR 8547 deprecates these algorithms after {NIST_DEPRECATED_AFTER} and disallows them after {NIST_DISALLOWED_AFTER}."
            ),
            evidence,
            fix: Some("No change needed yet. Post-quantum host keys are not widely deployed; revisit when your SSH server supports them.".into()),
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alg(name: &str, quantum: Quantum) -> Algorithm {
        Algorithm { name: name.into(), quantum }
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.id).collect()
    }

    #[test]
    fn tls_without_tls13_reports_the_protocol_first() {
        let facts = TlsFacts { version: Some("TLS 1.2".into()), ..Default::default() };
        assert_eq!(ids(&tls_findings(&facts)), ["tls.protocol.no-tls13"]);
    }

    #[test]
    fn tls_kex_findings_follow_the_selected_group() {
        let mut facts =
            TlsFacts { tls13: true, selected_group: Some(alg("x25519", Quantum::Vulnerable)), ..Default::default() };
        assert_eq!(ids(&tls_findings(&facts)), ["tls.kex.classical"]);
        facts.pq_groups = vec!["X25519MLKEM768".into()];
        assert_eq!(ids(&tls_findings(&facts)), ["tls.kex.not-preferred"]);
        facts.selected_group = Some(alg("X25519MLKEM768", Quantum::Hybrid));
        assert_eq!(ids(&tls_findings(&facts)), ["tls.kex.post-quantum"]);
    }

    #[test]
    fn ssh_findings_cover_kex_and_host_keys() {
        let facts = SshFacts {
            banner: "SSH-2.0-OpenSSH_8.2".into(),
            kex: vec![alg("curve25519-sha256", Quantum::Vulnerable)],
            host_keys: vec![alg("ssh-ed25519", Quantum::Vulnerable)],
        };
        assert_eq!(ids(&ssh_findings(&facts)), ["ssh.kex.classical", "ssh.hostkey.classical"]);
    }
}
