//! The readiness score. The formula is documented in docs/scoring.md; keep the
//! two in step.
//!
//! Key exchange carries most of the weight because it is the only part exposed
//! to harvest-now-decrypt-later: traffic recorded today can be decrypted once a
//! quantum computer exists. Signatures can only be attacked at connection time.

use crate::model::{Score, SshFacts, TlsFacts};

pub const KEY_EXCHANGE_MAX: u8 = 70;
pub const AUTHENTICATION_MAX: u8 = 20;
pub const PROTOCOL_MAX: u8 = 10;

/// Post-quantum key exchange works but the server does not pick it by itself.
const KEY_EXCHANGE_AVAILABLE: u8 = 45;
/// Classical signatures that are sound against today's attackers.
const AUTHENTICATION_CLASSICAL: u8 = 10;

const MIN_RSA_BITS: u32 = 2048;

pub fn tls(facts: &TlsFacts) -> Score {
    let key_exchange = if facts.selected_group.as_ref().is_some_and(|g| g.quantum.is_safe()) {
        KEY_EXCHANGE_MAX
    } else if !facts.pq_groups.is_empty() {
        KEY_EXCHANGE_AVAILABLE
    } else {
        0
    };
    let authentication = match facts.certificates.first() {
        None => 0,
        Some(leaf) if leaf.key.quantum.is_safe() && leaf.signature.quantum.is_safe() => AUTHENTICATION_MAX,
        Some(_) if tls_certificate_is_weak(facts) => 0,
        Some(_) => AUTHENTICATION_CLASSICAL,
    };
    let protocol = if facts.tls13 { PROTOCOL_MAX } else { 0 };
    total(key_exchange, authentication, protocol)
}

/// Weak against today's attackers: a short RSA key or an MD5/SHA-1 signature on the leaf.
pub fn tls_certificate_is_weak(facts: &TlsFacts) -> bool {
    facts.certificates.first().is_some_and(|leaf| {
        leaf.key_bits.is_some_and(|bits| bits < MIN_RSA_BITS)
            || crate::catalog::is_legacy_signature(&leaf.signature.name)
    })
}

pub fn ssh(facts: &SshFacts) -> Score {
    let key_exchange = if facts.kex.iter().any(|k| k.quantum.is_safe()) { KEY_EXCHANGE_MAX } else { 0 };
    let authentication = if facts.host_keys.iter().any(|k| k.quantum.is_safe()) {
        AUTHENTICATION_MAX
    } else if ssh_host_keys_are_weak(facts) {
        0
    } else {
        AUTHENTICATION_CLASSICAL
    };
    let protocol = if facts.banner.starts_with("SSH-2.0-") { PROTOCOL_MAX } else { 0 };
    total(key_exchange, authentication, protocol)
}

/// Weak against today's attackers: nothing better than SHA-1 RSA or DSA on offer.
pub fn ssh_host_keys_are_weak(facts: &SshFacts) -> bool {
    !facts.host_keys.iter().any(|k| {
        let n = k.name.as_str();
        n.contains("ed25519") || n.contains("ed448") || n.starts_with("ecdsa-sha2-") || n.starts_with("rsa-sha2-")
    })
}

fn total(key_exchange: u8, authentication: u8, protocol: u8) -> Score {
    Score { total: key_exchange + authentication + protocol, key_exchange, authentication, protocol }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Quantum;
    use crate::model::{Algorithm, Certificate};

    fn alg(name: &str, quantum: Quantum) -> Algorithm {
        Algorithm { name: name.into(), quantum }
    }

    fn cert(key: &str, bits: Option<u32>, signature: &str) -> Certificate {
        Certificate {
            subject: "example.com".into(),
            issuer: "CA".into(),
            not_after: "2027-01-01T00:00:00Z".into(),
            key: alg(key, Quantum::Vulnerable),
            key_bits: bits,
            signature: alg(signature, Quantum::Vulnerable),
        }
    }

    #[test]
    fn tls_with_hybrid_key_exchange_scores_90() {
        let facts = TlsFacts {
            tls13: true,
            selected_group: Some(alg("X25519MLKEM768", Quantum::Hybrid)),
            pq_groups: vec!["X25519MLKEM768".into()],
            certificates: vec![cert("ECDSA P-256", None, "ecdsa-with-SHA384")],
            ..Default::default()
        };
        assert_eq!(tls(&facts).total, 90);
    }

    #[test]
    fn classical_tls13_scores_20_and_tls12_scores_10() {
        let mut facts = TlsFacts {
            tls13: true,
            selected_group: Some(alg("x25519", Quantum::Vulnerable)),
            certificates: vec![cert("RSA-2048", Some(2048), "sha256WithRSAEncryption")],
            ..Default::default()
        };
        assert_eq!(tls(&facts).total, 20);
        facts.tls13 = false;
        facts.selected_group = None;
        assert_eq!(tls(&facts).total, 10);
    }

    #[test]
    fn available_but_not_selected_scores_between() {
        let facts = TlsFacts {
            tls13: true,
            selected_group: Some(alg("x25519", Quantum::Vulnerable)),
            pq_groups: vec!["X25519MLKEM768".into()],
            certificates: vec![cert("RSA-2048", Some(2048), "sha256WithRSAEncryption")],
            ..Default::default()
        };
        assert_eq!(tls(&facts).key_exchange, 45);
    }

    #[test]
    fn weak_certificate_loses_authentication_points() {
        let facts = TlsFacts {
            certificates: vec![cert("RSA-1024", Some(1024), "sha1WithRSAEncryption")],
            ..Default::default()
        };
        assert_eq!(tls(&facts).authentication, 0);
    }

    #[test]
    fn ssh_scores() {
        let modern = SshFacts {
            banner: "SSH-2.0-OpenSSH_10.0".into(),
            kex: vec![alg("mlkem768x25519-sha256", Quantum::Hybrid), alg("curve25519-sha256", Quantum::Vulnerable)],
            host_keys: vec![alg("ssh-ed25519", Quantum::Vulnerable)],
        };
        assert_eq!(ssh(&modern).total, 90);
        let old = SshFacts {
            banner: "SSH-2.0-OpenSSH_7.4".into(),
            kex: vec![alg("curve25519-sha256", Quantum::Vulnerable)],
            host_keys: vec![alg("ssh-rsa", Quantum::Vulnerable), alg("ssh-dss", Quantum::Vulnerable)],
        };
        assert_eq!(ssh(&old).total, 10);
    }
}
