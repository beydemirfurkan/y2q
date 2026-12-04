//! Runs the probes for each target and collects what they saw. Judging it is
//! left to `assess`, `score` and `findings`.

use std::time::Duration;

use crate::catalog;
use crate::model::{Algorithm, Protocol, SshFacts, TargetReport, TlsFacts};
use crate::probe::{self, Dial};
use crate::target::{Endpoint, Target};
use crate::{findings, pool, score, x509};

/// Scans every target, `jobs` at a time, and returns reports in input order.
pub fn scan_all(targets: &[Target], timeout: Duration, jobs: usize) -> Vec<TargetReport> {
    pool::map(targets, jobs, |target| scan(target, timeout))
}

pub fn scan(target: &Target, timeout: Duration) -> TargetReport {
    match target {
        Target::Path(path) => scan_path(path),
        Target::Endpoint(endpoint) => {
            let dial = Dial {
                server_name: endpoint.server_name.as_deref(),
                starttls: endpoint.starttls,
                ..Dial::new(&endpoint.host, endpoint.port, timeout)
            };
            match endpoint.protocol {
                Protocol::Tls => scan_tls(endpoint, &dial),
                Protocol::Ssh => scan_ssh(endpoint, &dial),
                Protocol::Files => unreachable!("endpoints are TLS or SSH"),
            }
        }
    }
}

fn scan_path(path: &std::path::Path) -> TargetReport {
    let shown = path.display().to_string();
    match crate::files::scan(path) {
        Ok(facts) => TargetReport { files: Some(facts), ..TargetReport::empty(shown, Protocol::Files) },
        Err(e) => TargetReport::failed(shown, Protocol::Files, e.to_string()),
    }
}

fn scan_tls(target: &Endpoint, dial: &Dial) -> TargetReport {
    let facts = match probe::tls_cert::handshake(dial) {
        Ok(handshake) => modern_tls(dial, handshake),
        // rustls speaks only TLS 1.2 with modern suites and TLS 1.3. An older
        // server still deserves a report, not an error.
        Err(e) => match legacy_tls(dial) {
            Some(facts) => facts,
            None => return TargetReport::failed(target.display(), Protocol::Tls, explain(&e)),
        },
    };
    TargetReport {
        score: Some(score::tls(&facts)),
        findings: findings::tls(&facts),
        tls: Some(facts),
        ..TargetReport::empty(target.display(), Protocol::Tls)
    }
}

fn modern_tls(dial: &Dial, handshake: probe::tls_cert::Handshake) -> TlsFacts {
    let tls13 = handshake.version == "TLS 1.3";
    // The survey only adds detail; a server that dislikes the probe still gets a report.
    let survey = if tls13 { probe::tls::survey(dial).unwrap_or_default() } else { Default::default() };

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

/// Facts from a hand-read TLS 1.2-or-older handshake, when the server does
/// not speak TLS 1.3 at all. `None` when it does, or when it cannot be read
/// either: the original error then says more.
fn legacy_tls(dial: &Dial) -> Option<TlsFacts> {
    use probe::tls::{BROWSER_ORDER, GroupAnswer};
    // Only a group selection proves TLS 1.3. Old servers answer a TLS 1.3
    // ClientHello with all kinds of alerts, not just protocol_version.
    if matches!(probe::tls::offer(dial, &BROWSER_ORDER), Ok(GroupAnswer::Selected(_))) {
        return None;
    }
    let handshake = probe::tls_legacy::handshake(dial).ok()?;
    let (name, quantum) = catalog::legacy_tls_key_exchange(&handshake.cipher_suite, handshake.group);
    Some(TlsFacts {
        tls13: false,
        version: Some(handshake.version),
        selected_group: Some(Algorithm { name, quantum }),
        cipher_suite: Some(handshake.cipher_suite),
        pq_groups: Vec::new(),
        certificates: handshake.certificates.iter().filter_map(|der| x509::certificate(der)).collect(),
    })
}

fn scan_ssh(target: &Endpoint, dial: &Dial) -> TargetReport {
    let seen = match probe::ssh::probe(dial) {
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

/// The reason a connection failed, in the same words on every system. The
/// system's own message is in its language: Windows says "No such host is
/// known" in English and something else in Turkish.
fn explain(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    // WSAHOST_NOT_FOUND, WSATRY_AGAIN and WSANO_DATA from Windows Sockets.
    let windows_lookup = cfg!(windows) && matches!(e.raw_os_error(), Some(11001 | 11002 | 11004));
    match e.kind() {
        TimedOut | WouldBlock => "timed out".into(),
        ConnectionRefused => "connection refused".into(),
        UnexpectedEof | ConnectionReset | ConnectionAborted => "connection closed by the server".into(),
        _ if windows_lookup || e.to_string().contains("lookup address") => "host name does not resolve".into(),
        _ => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn failures_read_the_same_everywhere() {
        assert_eq!(explain(&Error::from(ErrorKind::TimedOut)), "timed out");
        assert_eq!(explain(&Error::from(ErrorKind::ConnectionReset)), "connection closed by the server");
        let unix = Error::other("failed to lookup address information: Name or service not known");
        assert_eq!(explain(&unix), "host name does not resolve");
    }

    #[cfg(windows)]
    #[test]
    fn windows_lookup_errors_do_not_depend_on_the_language() {
        for code in [11001, 11004] {
            assert_eq!(explain(&Error::from_raw_os_error(code)), "host name does not resolve");
        }
    }
}
