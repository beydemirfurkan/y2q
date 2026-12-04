//! Judges what a probe saw, once. The score and the findings both read these
//! verdicts, so they cannot disagree about an endpoint.

use crate::catalog::{self, Quantum};
use crate::model::{SshFacts, TlsFacts};

/// Where an endpoint stands on harvest-now-decrypt-later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExchange {
    /// The server picks a post-quantum or hybrid method when a client offers one.
    PostQuantum,
    /// The server accepts a post-quantum group but prefers a classical one.
    Available,
    /// Only classical methods.
    Classical,
    /// TLS 1.2 or older, where no post-quantum group is defined.
    NoTls13,
}

/// How the server proves its identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authentication {
    /// Nothing was seen to judge.
    Missing,
    PostQuantum,
    /// Weak against today's attackers, quantum computer or not.
    Weak,
    /// Classical and sound today.
    Classical,
    /// Algorithms y2q does not know; given the benefit of the doubt.
    Unknown,
}

pub fn tls_key_exchange(facts: &TlsFacts) -> KeyExchange {
    if !facts.tls13 {
        KeyExchange::NoTls13
    } else if facts.selected_group.as_ref().is_some_and(|g| g.quantum.is_safe()) {
        KeyExchange::PostQuantum
    } else if !facts.pq_groups.is_empty() {
        KeyExchange::Available
    } else {
        KeyExchange::Classical
    }
}

pub fn tls_authentication(facts: &TlsFacts) -> Authentication {
    let Some(leaf) = facts.certificates.first() else { return Authentication::Missing };
    if leaf.key.quantum.both(leaf.signature.quantum).is_safe() {
        Authentication::PostQuantum
    } else if leaf.key_bits.is_some_and(catalog::is_short_rsa) || catalog::is_legacy_signature(&leaf.signature.name) {
        Authentication::Weak
    } else if leaf.key.quantum == Quantum::Vulnerable || leaf.signature.quantum == Quantum::Vulnerable {
        Authentication::Classical
    } else {
        Authentication::Unknown
    }
}

pub fn ssh_key_exchange(facts: &SshFacts) -> KeyExchange {
    if facts.kex.iter().any(|k| k.quantum.is_safe()) { KeyExchange::PostQuantum } else { KeyExchange::Classical }
}

pub fn ssh_authentication(facts: &SshFacts) -> Authentication {
    if facts.host_keys.iter().any(|k| k.quantum.is_safe()) {
        Authentication::PostQuantum
    } else if !facts.host_keys.iter().any(|k| catalog::ssh_host_key_is_sound(&k.name)) {
        Authentication::Weak
    } else {
        Authentication::Classical
    }
}

/// SSH protocol 2 only; a `SSH-1.99-` banner still accepts protocol 1.
pub fn ssh_protocol_is_current(facts: &SshFacts) -> bool {
    facts.banner.starts_with("SSH-2.0-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Algorithm, Certificate};

    fn alg(name: &str, quantum: Quantum) -> Algorithm {
        Algorithm { name: name.into(), quantum }
    }

    fn leaf(key: Algorithm, bits: Option<u32>, signature: Algorithm) -> Certificate {
        Certificate {
            subject: "example.com".into(),
            issuer: "CA".into(),
            not_after: "2027-01-01T00:00:00Z".into(),
            key,
            key_bits: bits,
            signature,
        }
    }

    #[test]
    fn tls_key_exchange_states() {
        let mut facts = TlsFacts { tls13: false, ..Default::default() };
        assert_eq!(tls_key_exchange(&facts), KeyExchange::NoTls13);
        facts.tls13 = true;
        facts.selected_group = Some(alg("x25519", Quantum::Vulnerable));
        assert_eq!(tls_key_exchange(&facts), KeyExchange::Classical);
        facts.pq_groups = vec!["X25519MLKEM768".into()];
        assert_eq!(tls_key_exchange(&facts), KeyExchange::Available);
        facts.selected_group = Some(alg("X25519MLKEM768", Quantum::Hybrid));
        assert_eq!(tls_key_exchange(&facts), KeyExchange::PostQuantum);
    }

    #[test]
    fn tls_authentication_states() {
        let rsa = |bits| alg(&format!("RSA-{bits}"), Quantum::Vulnerable);
        let sha256 = alg("sha256WithRSAEncryption", Quantum::Vulnerable);
        let cert = |c| TlsFacts { certificates: vec![c], ..Default::default() };
        assert_eq!(tls_authentication(&TlsFacts::default()), Authentication::Missing);
        assert_eq!(tls_authentication(&cert(leaf(rsa(2048), Some(2048), sha256.clone()))), Authentication::Classical);
        assert_eq!(tls_authentication(&cert(leaf(rsa(1024), Some(1024), sha256))), Authentication::Weak);
        let sha1 = alg("sha1WithRSAEncryption", Quantum::Vulnerable);
        assert_eq!(tls_authentication(&cert(leaf(rsa(2048), Some(2048), sha1))), Authentication::Weak);
        let mldsa = alg("ML-DSA-65", Quantum::PostQuantum);
        assert_eq!(tls_authentication(&cert(leaf(mldsa.clone(), None, mldsa))), Authentication::PostQuantum);
        let odd = alg("OID 1.2.3", Quantum::Unknown);
        assert_eq!(tls_authentication(&cert(leaf(odd.clone(), None, odd))), Authentication::Unknown);
    }

    #[test]
    fn ssh_states() {
        let facts = SshFacts {
            banner: "SSH-1.99-OpenSSH_3.9".into(),
            kex: vec![alg("diffie-hellman-group1-sha1", Quantum::Vulnerable)],
            host_keys: vec![alg("ssh-rsa", Quantum::Vulnerable), alg("ssh-dss", Quantum::Vulnerable)],
        };
        assert_eq!(ssh_key_exchange(&facts), KeyExchange::Classical);
        assert_eq!(ssh_authentication(&facts), Authentication::Weak);
        assert!(!ssh_protocol_is_current(&facts));
    }
}
