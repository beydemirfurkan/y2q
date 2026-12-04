//! Turns the verdicts in `assess` into findings a person can act on: what was
//! seen, why it matters, and what to change.

use crate::assess::{self, Authentication, KeyExchange};
use crate::catalog::{NIST_DEPRECATED_AFTER, NIST_DISALLOWED_AFTER};
use crate::model::{Algorithm, Area, Finding, SshFacts, TlsFacts, Urgency};

const HARVEST: &str = "Someone who records this traffic today could decrypt it once a large quantum computer exists (harvest now, decrypt later).";

pub fn tls(facts: &TlsFacts) -> Vec<Finding> {
    let mut findings = Vec::new();
    let version = facts.version.as_deref().unwrap_or("an older TLS version");
    let group_name = facts.selected_group.as_ref().map_or("a classical group", |g| g.name.as_str());

    findings.push(match assess::tls_key_exchange(facts) {
        KeyExchange::NoTls13 => {
            // RFC 8996 retired TLS 1.0 and 1.1 outright.
            let retired = matches!(version, "SSL 3.0" | "TLS 1.0" | "TLS 1.1");
            let mut detail = format!(
                "Post-quantum key exchange is only defined for TLS 1.3, so sessions use {group_name}. {HARVEST}"
            );
            if retired {
                detail.push_str(&format!(" {version} is also deprecated (RFC 8996) and weak against today's attackers."));
            }
            Finding {
                id: "tls.protocol.no-tls13",
                area: Area::Protocol,
                urgency: Urgency::Now,
                title: "TLS 1.3 is not available".into(),
                detail,
                evidence: format!("handshake completed with {version}"),
                fix: Some("Enable TLS 1.3, then a hybrid group such as X25519MLKEM768.".into()),
            }
        }
        KeyExchange::PostQuantum => Finding {
            id: "tls.kex.post-quantum",
            area: Area::KeyExchange,
            urgency: Urgency::Ok,
            title: "Key exchange is post-quantum".into(),
            detail: format!(
                "The server selects {group_name} when a client lists it first, as current browsers do. Traffic recorded today stays protected against a future quantum computer."
            ),
            evidence: format!("handshake completed with {group_name}"),
            fix: None,
        },
        KeyExchange::Available => Finding {
            id: "tls.kex.not-preferred",
            area: Area::KeyExchange,
            urgency: Urgency::Now,
            title: "Post-quantum key exchange is available but not preferred".into(),
            detail: format!(
                "The server accepts {} but picks {group_name} even when the client lists the post-quantum group first.",
                facts.pq_groups.join(", ")
            ),
            evidence: format!(
                "handshake completed with {group_name}; accepted when offered alone: {}",
                facts.pq_groups.join(", ")
            ),
            fix: Some("Move the hybrid group to the front of the server's group list (nginx: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`).".into()),
        },
        KeyExchange::Classical => Finding {
            id: "tls.kex.classical",
            area: Area::KeyExchange,
            urgency: Urgency::Now,
            title: "Key exchange is not post-quantum".into(),
            detail: format!("Sessions use {group_name}. {HARVEST}"),
            evidence: format!("handshake completed with {group_name}; no post-quantum group accepted"),
            fix: Some(
                "Enable the hybrid group X25519MLKEM768. OpenSSL 3.5 and newer offer it by default, so check that the \
                 server's group list does not leave it out (nginx: remove `ssl_ecdh_curve`, or set \
                 `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`). If a CDN or load balancer terminates TLS, \
                 enable it there."
                    .into(),
            ),
        },
    });

    if let Some(leaf) = facts.certificates.first() {
        let evidence = format!(
            "leaf certificate '{}': key {}, signed with {}, expires {}",
            leaf.subject,
            leaf.key.name,
            leaf.signature.name,
            leaf.expires_on()
        );
        match assess::tls_authentication(facts) {
            Authentication::PostQuantum => findings.push(Finding {
                id: "tls.cert.post-quantum",
                area: Area::Authentication,
                urgency: Urgency::Ok,
                title: format!("Certificate uses {}", leaf.key.name),
                detail: "The server authenticates with a post-quantum signature.".into(),
                evidence,
                fix: None,
            }),
            Authentication::Weak => findings.push(Finding {
                id: "tls.cert.weak",
                area: Area::Authentication,
                urgency: Urgency::Now,
                title: "Certificate is weak by today's standards".into(),
                detail: "The key is shorter than 2048 bits or the signature uses MD5 or SHA-1. This is a problem with or without quantum computers.".into(),
                evidence,
                fix: Some("Reissue the certificate with an RSA key of at least 2048 bits or an ECDSA P-256 key, signed with SHA-256 or better.".into()),
            }),
            Authentication::Classical => findings.push(Finding {
                id: "tls.cert.classical",
                area: Area::Authentication,
                urgency: Urgency::Plan,
                title: format!("Certificate uses {}", leaf.key.name),
                detail: format!(
                    "A quantum computer could forge RSA and elliptic-curve signatures, but only at the time of an attack: nothing recorded today is affected. NIST IR 8547 deprecates these algorithms after {NIST_DEPRECATED_AFTER} and disallows them after {NIST_DISALLOWED_AFTER}."
                ),
                evidence,
                fix: Some("No change needed yet. Follow your certificate authority's post-quantum roadmap and automate renewal so switching is a configuration change.".into()),
            }),
            Authentication::Missing | Authentication::Unknown => {}
        }
    }
    findings
}

pub fn ssh(facts: &SshFacts) -> Vec<Finding> {
    let mut findings = Vec::new();
    let names = |algorithms: &[&Algorithm]| algorithms.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", ");

    if !assess::ssh_protocol_is_current(facts) {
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
    match assess::ssh_key_exchange(facts) {
        KeyExchange::PostQuantum => findings.push(Finding {
            id: "ssh.kex.post-quantum",
            area: Area::KeyExchange,
            urgency: Urgency::Ok,
            title: "Key exchange is post-quantum".into(),
            detail: "The server offers hybrid post-quantum key exchange. OpenSSH clients from 9.0 on choose it by default; older clients fall back to a classical method.".into(),
            evidence: format!("offered: {}", names(&safe)),
            fix: None,
        }),
        _ => {
            let offered: Vec<&Algorithm> = facts.kex.iter().take(3).collect();
            findings.push(Finding {
                id: "ssh.kex.classical",
                area: Area::KeyExchange,
                urgency: Urgency::Now,
                title: "Key exchange is not post-quantum".into(),
                detail: format!("The server offers only classical key exchange. {HARVEST}"),
                evidence: format!(
                    "{}; offered: {}{}",
                    facts.banner,
                    names(&offered),
                    if facts.kex.len() > 3 { ", ..." } else { "" }
                ),
                fix: Some(
                    "Upgrade to OpenSSH 9.9 or newer for mlkem768x25519-sha256 (the default from 10.0). OpenSSH 9.0 and newer \
                     already offer sntrup761x25519-sha512. If sshd_config sets KexAlgorithms, add the post-quantum methods to it."
                        .into(),
                ),
            });
        }
    }

    let all: Vec<&Algorithm> = facts.host_keys.iter().collect();
    let evidence = format!("host key algorithms: {}", names(&all));
    findings.push(match assess::ssh_authentication(facts) {
        Authentication::PostQuantum => Finding {
            id: "ssh.hostkey.post-quantum",
            area: Area::Authentication,
            urgency: Urgency::Ok,
            title: "Host key is post-quantum".into(),
            detail: "The server can authenticate with a post-quantum signature.".into(),
            evidence,
            fix: None,
        },
        Authentication::Weak | Authentication::Missing => Finding {
            id: "ssh.hostkey.weak",
            area: Area::Authentication,
            urgency: Urgency::Now,
            title: "Host keys are weak by today's standards".into(),
            detail: "The server offers nothing better than SHA-1 RSA or DSA signatures. This is a problem with or without quantum computers.".into(),
            evidence,
            fix: Some("Generate an Ed25519 host key (`ssh-keygen -t ed25519`) and upgrade the SSH server.".into()),
        },
        Authentication::Classical | Authentication::Unknown => Finding {
            id: "ssh.hostkey.classical",
            area: Area::Authentication,
            urgency: Urgency::Plan,
            title: "Host keys are classical".into(),
            detail: format!(
                "Host key signatures prove the server's identity at connection time; recorded sessions are not affected. NIST IR 8547 deprecates these algorithms after {NIST_DEPRECATED_AFTER} and disallows them after {NIST_DISALLOWED_AFTER}."
            ),
            evidence,
            fix: Some("No change needed yet. Post-quantum host keys are not widely deployed; revisit when your SSH server supports them.".into()),
        },
    });
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Quantum;

    fn alg(name: &str, quantum: Quantum) -> Algorithm {
        Algorithm { name: name.into(), quantum }
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.id).collect()
    }

    #[test]
    fn tls_without_tls13_reports_the_protocol_first() {
        let facts = TlsFacts { version: Some("TLS 1.2".into()), ..Default::default() };
        assert_eq!(ids(&tls(&facts)), ["tls.protocol.no-tls13"]);
    }

    #[test]
    fn retired_tls_versions_say_so() {
        let facts = TlsFacts {
            version: Some("TLS 1.0".into()),
            selected_group: Some(alg("RSA key transport", Quantum::Vulnerable)),
            ..Default::default()
        };
        let findings = tls(&facts);
        assert!(findings[0].detail.contains("RFC 8996"), "{}", findings[0].detail);
        assert!(findings[0].detail.contains("RSA key transport"));
    }

    #[test]
    fn tls_kex_findings_follow_the_selected_group() {
        let mut facts =
            TlsFacts { tls13: true, selected_group: Some(alg("x25519", Quantum::Vulnerable)), ..Default::default() };
        assert_eq!(ids(&tls(&facts)), ["tls.kex.classical"]);
        facts.pq_groups = vec!["X25519MLKEM768".into()];
        assert_eq!(ids(&tls(&facts)), ["tls.kex.not-preferred"]);
        facts.selected_group = Some(alg("X25519MLKEM768", Quantum::Hybrid));
        assert_eq!(ids(&tls(&facts)), ["tls.kex.post-quantum"]);
    }

    #[test]
    fn ssh_findings_cover_kex_and_host_keys() {
        let facts = SshFacts {
            banner: "SSH-2.0-OpenSSH_8.2".into(),
            kex: vec![alg("curve25519-sha256", Quantum::Vulnerable)],
            host_keys: vec![alg("ssh-ed25519", Quantum::Vulnerable)],
        };
        assert_eq!(ids(&ssh(&facts)), ["ssh.kex.classical", "ssh.hostkey.classical"]);
    }
}
