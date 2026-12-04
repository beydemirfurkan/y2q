//! Single source of truth for how each algorithm stands against a quantum computer.
//!
//! Everything else in y2q asks this module; no other file decides whether an
//! algorithm is quantum-vulnerable.

use serde::{Deserialize, Serialize};

/// NIST IR 8547 (final, October 2026): quantum-vulnerable public-key algorithms
/// are deprecated after this year...
pub const NIST_DEPRECATED_AFTER: u16 = 2030;
/// ...and disallowed after this one.
pub const NIST_DISALLOWED_AFTER: u16 = 2035;

/// Shorter RSA keys are weak against today's attackers, quantum computer or not.
pub const MIN_RSA_BITS: u32 = 2048;

/// True for an RSA modulus that is too short even without a quantum computer.
pub fn is_short_rsa(bits: u32) -> bool {
    bits < MIN_RSA_BITS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Quantum {
    /// A post-quantum algorithm on its own (ML-KEM, ML-DSA, SLH-DSA).
    PostQuantum,
    /// A post-quantum algorithm combined with a classical one. Safe as long as
    /// either half holds.
    Hybrid,
    /// Broken by Shor's algorithm on a large quantum computer (RSA, DH, ECC).
    Vulnerable,
    /// Not in the catalog. Reported, never guessed.
    Unknown,
}

impl Quantum {
    pub fn is_safe(self) -> bool {
        matches!(self, Quantum::PostQuantum | Quantum::Hybrid)
    }

    pub fn label(self) -> &'static str {
        match self {
            Quantum::PostQuantum => "post-quantum",
            Quantum::Hybrid => "hybrid post-quantum",
            Quantum::Vulnerable => "classical",
            Quantum::Unknown => "unknown",
        }
    }

    /// The standing of something that needs both parts to hold, such as a
    /// certificate's key and the signature on it: the weaker part wins, and
    /// an unknown part is never guessed to be vulnerable.
    pub fn both(self, other: Quantum) -> Quantum {
        use Quantum::*;
        match (self, other) {
            (Vulnerable, _) | (_, Vulnerable) => Vulnerable,
            (Unknown, _) | (_, Unknown) => Unknown,
            (Hybrid, _) | (_, Hybrid) => Hybrid,
            (PostQuantum, PostQuantum) => PostQuantum,
        }
    }
}

/// True when a name or a line of code mentions a post-quantum KEM: ML-KEM,
/// Kyber, NTRU Prime or FrodoKEM, in any of the spellings libraries use.
pub fn mentions_post_quantum_kem(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["mlkem", "ml-kem", "ml_kem", "kyber", "sntrup", "ntruprime", "frodo"].iter().any(|k| lower.contains(k))
}

/// SSH key exchange lists carry protocol markers next to the algorithms.
pub fn is_ssh_marker(name: &str) -> bool {
    name.starts_with("ext-info-") || name.starts_with("kex-strict-")
}

pub struct TlsGroup {
    pub id: u16,
    pub name: &'static str,
    pub quantum: Quantum,
}

pub const X25519MLKEM768: u16 = 0x11EC;
pub const X25519: u16 = 0x001D;
pub const SECP256R1: u16 = 0x0017;
pub const SECP384R1: u16 = 0x0018;

/// TLS named groups (IANA "TLS Supported Groups").
pub const TLS_GROUPS: &[TlsGroup] = &[
    TlsGroup { id: X25519MLKEM768, name: "X25519MLKEM768", quantum: Quantum::Hybrid },
    TlsGroup { id: 0x11EB, name: "SecP256r1MLKEM768", quantum: Quantum::Hybrid },
    TlsGroup { id: 0x11ED, name: "SecP384r1MLKEM1024", quantum: Quantum::Hybrid },
    TlsGroup { id: 0x0200, name: "MLKEM512", quantum: Quantum::PostQuantum },
    TlsGroup { id: 0x0201, name: "MLKEM768", quantum: Quantum::PostQuantum },
    TlsGroup { id: 0x0202, name: "MLKEM1024", quantum: Quantum::PostQuantum },
    TlsGroup { id: 0x6399, name: "X25519Kyber768Draft00", quantum: Quantum::Hybrid },
    TlsGroup { id: X25519, name: "x25519", quantum: Quantum::Vulnerable },
    TlsGroup { id: SECP256R1, name: "secp256r1", quantum: Quantum::Vulnerable },
    TlsGroup { id: SECP384R1, name: "secp384r1", quantum: Quantum::Vulnerable },
    TlsGroup { id: 0x0019, name: "secp521r1", quantum: Quantum::Vulnerable },
    TlsGroup { id: 0x001E, name: "x448", quantum: Quantum::Vulnerable },
    TlsGroup { id: 0x0100, name: "ffdhe2048", quantum: Quantum::Vulnerable },
    TlsGroup { id: 0x0101, name: "ffdhe3072", quantum: Quantum::Vulnerable },
];

/// Standardised post-quantum groups worth probing one by one. The Kyber draft
/// group is left out: it was withdrawn in favour of X25519MLKEM768.
pub const TLS_PQ_PROBES: &[u16] = &[X25519MLKEM768, 0x11EB, 0x11ED, 0x0201, 0x0202];

pub fn tls_group(id: u16) -> (String, Quantum) {
    match TLS_GROUPS.iter().find(|g| g.id == id) {
        Some(g) => (g.name.to_string(), g.quantum),
        None => (format!("group 0x{id:04X}"), Quantum::Unknown),
    }
}

/// Key exchange of a TLS 1.2 or older handshake, from the cipher suite name
/// (`TLS_ECDHE_RSA_WITH_...`) and the group the server named, if any. All of
/// them are classical: post-quantum groups exist only in TLS 1.3.
pub fn legacy_tls_key_exchange(suite: &str, group: Option<u16>) -> (String, Quantum) {
    match group {
        Some(id) => tls_group(id),
        None if suite.starts_with("TLS_RSA_") => ("RSA key transport".into(), Quantum::Vulnerable),
        None if suite.starts_with("TLS_DHE_") => ("finite-field Diffie-Hellman".into(), Quantum::Vulnerable),
        None if suite.starts_with("TLS_ECDHE_") => ("elliptic-curve Diffie-Hellman".into(), Quantum::Vulnerable),
        None => ("unknown key exchange".into(), Quantum::Unknown),
    }
}

/// Classifies an SSH key exchange method name. Returns `None` for entries that
/// are protocol markers rather than algorithms.
pub fn ssh_kex(name: &str) -> Option<Quantum> {
    if is_ssh_marker(name) {
        return None;
    }
    let n = name.to_ascii_lowercase();
    // Every post-quantum SSH key exchange deployed so far is a hybrid.
    if mentions_post_quantum_kem(&n) {
        return Some(Quantum::Hybrid);
    }
    if ["curve25519", "curve448", "ecdh-", "diffie-hellman", "rsa1024", "rsa2048"].iter().any(|k| n.starts_with(k)) {
        return Some(Quantum::Vulnerable);
    }
    Some(Quantum::Unknown)
}

/// Classifies an SSH host key (signature) algorithm name.
pub fn ssh_host_key(name: &str) -> Quantum {
    let n = name.to_ascii_lowercase();
    if ["mldsa", "ml-dsa", "slh-dsa", "slhdsa", "sphincs", "falcon", "dilithium"].iter().any(|k| n.contains(k)) {
        return Quantum::PostQuantum;
    }
    if ["ssh-rsa", "rsa-sha2-", "ssh-ed25519", "ssh-ed448", "ecdsa-sha2-", "ssh-dss", "sk-"]
        .iter()
        .any(|k| n.starts_with(k))
    {
        return Quantum::Vulnerable;
    }
    Quantum::Unknown
}

/// True for SSH host key algorithms that are sound against today's
/// attackers: EdDSA, ECDSA and RSA with SHA-2. `ssh-rsa` (SHA-1) and
/// `ssh-dss` are not.
pub fn ssh_host_key_is_sound(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ssh_host_key(&n).is_safe()
        || n.contains("ed25519")
        || n.contains("ed448")
        || n.starts_with("ecdsa-sha2-")
        || n.starts_with("rsa-sha2-")
}

/// X.509 signature algorithm, by dotted OID.
pub fn signature_oid(oid: &str) -> (String, Quantum) {
    let (name, quantum) = match oid {
        "1.2.840.113549.1.1.4" => ("md5WithRSAEncryption", Quantum::Vulnerable),
        "1.2.840.113549.1.1.5" => ("sha1WithRSAEncryption", Quantum::Vulnerable),
        "1.2.840.113549.1.1.10" => ("RSASSA-PSS", Quantum::Vulnerable),
        "1.2.840.113549.1.1.11" => ("sha256WithRSAEncryption", Quantum::Vulnerable),
        "1.2.840.113549.1.1.12" => ("sha384WithRSAEncryption", Quantum::Vulnerable),
        "1.2.840.113549.1.1.13" => ("sha512WithRSAEncryption", Quantum::Vulnerable),
        "1.2.840.10045.4.1" => ("ecdsa-with-SHA1", Quantum::Vulnerable),
        "1.2.840.10045.4.3.2" => ("ecdsa-with-SHA256", Quantum::Vulnerable),
        "1.2.840.10045.4.3.3" => ("ecdsa-with-SHA384", Quantum::Vulnerable),
        "1.2.840.10045.4.3.4" => ("ecdsa-with-SHA512", Quantum::Vulnerable),
        "1.3.101.112" => ("Ed25519", Quantum::Vulnerable),
        "1.3.101.113" => ("Ed448", Quantum::Vulnerable),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44", Quantum::PostQuantum),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65", Quantum::PostQuantum),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87", Quantum::PostQuantum),
        _ => return slh_dsa(oid).unwrap_or_else(|| (format!("OID {oid}"), Quantum::Unknown)),
    };
    (name.to_string(), quantum)
}

/// SLH-DSA occupies 2.16.840.1.101.3.4.3.20 through .31.
fn slh_dsa(oid: &str) -> Option<(String, Quantum)> {
    let arc: u32 = oid.strip_prefix("2.16.840.1.101.3.4.3.")?.parse().ok()?;
    (20..=31).contains(&arc).then(|| ("SLH-DSA".to_string(), Quantum::PostQuantum))
}

/// Named elliptic curve, by dotted OID.
pub fn curve_oid(oid: &str) -> &'static str {
    match oid {
        "1.2.840.10045.3.1.7" => "P-256",
        "1.3.132.0.34" => "P-384",
        "1.3.132.0.35" => "P-521",
        "1.3.132.0.10" => "secp256k1",
        _ => "unknown curve",
    }
}

/// Public key algorithm, by dotted OID, with the curve OID for elliptic-curve
/// keys and the modulus size for RSA when they are known.
pub fn key_oid(oid: &str, curve: Option<&str>, rsa_bits: Option<u32>) -> (String, Option<u32>, Quantum) {
    match oid {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            (rsa_bits.map_or("RSA".to_string(), |b| format!("RSA-{b}")), rsa_bits, Quantum::Vulnerable)
        }
        "1.2.840.10045.2.1" => {
            (format!("ECDSA {}", curve.map_or("unknown curve", curve_oid)), None, Quantum::Vulnerable)
        }
        "1.2.840.10040.4.1" => ("DSA".to_string(), None, Quantum::Vulnerable),
        "1.3.101.110" => ("X25519".to_string(), None, Quantum::Vulnerable),
        "1.3.101.111" => ("X448".to_string(), None, Quantum::Vulnerable),
        // Signature OIDs double as key OIDs for EdDSA, ML-DSA and SLH-DSA.
        other => {
            let (name, quantum) = signature_oid(other);
            (name, None, quantum)
        }
    }
}

/// True for signature algorithms that are weak against today's attackers,
/// quantum computer or not.
pub fn is_legacy_signature(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("md5") || n.contains("sha1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_tls_groups() {
        assert_eq!(tls_group(0x11EC), ("X25519MLKEM768".into(), Quantum::Hybrid));
        assert_eq!(tls_group(0x001D).1, Quantum::Vulnerable);
        assert_eq!(tls_group(0xFFFF).1, Quantum::Unknown);
    }

    #[test]
    fn classifies_ssh_kex() {
        assert_eq!(ssh_kex("mlkem768x25519-sha256"), Some(Quantum::Hybrid));
        assert_eq!(ssh_kex("sntrup761x25519-sha512@openssh.com"), Some(Quantum::Hybrid));
        assert_eq!(ssh_kex("curve25519-sha256"), Some(Quantum::Vulnerable));
        assert_eq!(ssh_kex("diffie-hellman-group14-sha256"), Some(Quantum::Vulnerable));
        assert_eq!(ssh_kex("kex-strict-s-v00@openssh.com"), None);
        assert_eq!(ssh_kex("ext-info-s"), None);
    }

    #[test]
    fn classifies_ssh_host_keys() {
        assert_eq!(ssh_host_key("ssh-ed25519"), Quantum::Vulnerable);
        assert_eq!(ssh_host_key("rsa-sha2-512"), Quantum::Vulnerable);
        assert_eq!(ssh_host_key("ssh-mldsa65"), Quantum::PostQuantum);
        assert_eq!(ssh_host_key("made-up"), Quantum::Unknown);
    }

    #[test]
    fn the_weaker_part_decides() {
        use Quantum::*;
        assert_eq!(PostQuantum.both(Vulnerable), Vulnerable);
        assert_eq!(PostQuantum.both(Unknown), Unknown);
        assert_eq!(Unknown.both(Vulnerable), Vulnerable);
        assert_eq!(Hybrid.both(PostQuantum), Hybrid);
        assert_eq!(PostQuantum.both(PostQuantum), PostQuantum);
    }

    #[test]
    fn legacy_key_exchange_follows_the_suite() {
        assert_eq!(legacy_tls_key_exchange("TLS_RSA_WITH_AES_128_CBC_SHA", None).0, "RSA key transport");
        assert_eq!(legacy_tls_key_exchange("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", Some(0x17)).0, "secp256r1");
        assert_eq!(legacy_tls_key_exchange("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", None).1, Quantum::Vulnerable);
    }

    #[test]
    fn ssh_host_keys_sound_today() {
        assert!(ssh_host_key_is_sound("rsa-sha2-512"));
        assert!(ssh_host_key_is_sound("sk-ssh-ed25519@openssh.com"));
        assert!(!ssh_host_key_is_sound("ssh-rsa"));
        assert!(!ssh_host_key_is_sound("ssh-dss"));
    }

    #[test]
    fn recognises_post_quantum_kem_names() {
        for name in ["X25519MLKEM768", "ML_KEM_768", "ml-kem-1024", "sntrup761x25519-sha512", "Kyber768"] {
            assert!(mentions_post_quantum_kem(name), "{name}");
        }
        assert!(!mentions_post_quantum_kem("curve25519-sha256"));
    }

    #[test]
    fn classifies_signature_oids() {
        assert_eq!(signature_oid("1.2.840.113549.1.1.11").1, Quantum::Vulnerable);
        assert_eq!(signature_oid("2.16.840.1.101.3.4.3.18"), ("ML-DSA-65".into(), Quantum::PostQuantum));
        assert_eq!(signature_oid("2.16.840.1.101.3.4.3.25").1, Quantum::PostQuantum);
        assert_eq!(signature_oid("1.2.3").1, Quantum::Unknown);
    }
}
