//! Finds keys and certificates in text: PEM blocks and OpenSSH public key lines.

use std::sync::OnceLock;

use data_encoding::BASE64;
use regex::Regex;

use crate::catalog::{self, Quantum};
use crate::model::{Confidence, Occurrence, Usage};
use crate::x509;

const WEAK_FIX: &str = "Replace this key: it is weak against today's attackers, with or without quantum computers.";

fn pem_begin() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"-----BEGIN ([A-Z0-9 ]+)-----").unwrap())
}

fn ssh_public_key() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?m)^[\s"'-]*((?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp\d+|sk-[a-z0-9@.-]+)) (AAAA[0-9A-Za-z+/]{20,}={0,2})"#)
            .unwrap()
    })
}

pub fn scan(text: &str) -> Vec<Occurrence> {
    let mut found = Vec::new();
    if text.contains("-----BEGIN ") {
        for begin in pem_begin().captures_iter(text) {
            let label = &begin[1];
            let start = begin.get(0).unwrap();
            let end_marker = format!("-----END {label}-----");
            let Some(end) = text[start.end()..].find(&end_marker) else { continue };
            let body = &text[start.end()..start.end() + end];
            if let Some(key) = pem_block(label, body) {
                found.push(key.into_occurrence(line_of(text, start.start())));
            }
        }
    }
    if text.contains(" AAAA") {
        for m in ssh_public_key().captures_iter(text) {
            let kind = &m[1];
            let bits = BASE64.decode(m[2].as_bytes()).ok().and_then(|blob| ssh_blob(&blob)).and_then(|(_, bits)| bits);
            let key = Key {
                rule: "key.ssh-public",
                usage: Usage::StoredKey,
                algorithm: ssh_key_name(kind, bits),
                quantum: catalog::ssh_host_key(kind),
                bits,
                weak: kind == "ssh-dss",
                retired: false,
                what: "SSH public key".to_string(),
            };
            found.push(key.into_occurrence(line_of(text, m.get(1).unwrap().start())));
        }
    }
    found
}

/// A DER-encoded certificate, as found in `.der`, `.cer` and `.crt` files.
pub fn der_certificate(der: &[u8]) -> Option<Occurrence> {
    certificate(der).map(|key| key.into_occurrence(None))
}

struct Key {
    rule: &'static str,
    usage: Usage,
    algorithm: String,
    quantum: Quantum,
    bits: Option<u32>,
    weak: bool,
    /// No longer usable, as an expired certificate is: never urgent.
    retired: bool,
    what: String,
}

impl Key {
    fn into_occurrence(self, line: Option<u32>) -> Occurrence {
        let weak = !self.retired && (self.weak || self.bits.is_some_and(catalog::is_short_rsa));
        Occurrence {
            rule: self.rule.to_string(),
            usage: self.usage,
            urgency: super::urgency(self.usage, self.quantum, weak),
            algorithm: self.algorithm,
            quantum: self.quantum,
            confidence: Confidence::High,
            path: String::new(),
            in_tests: false,
            line,
            evidence: self.what,
            fix: weak.then(|| WEAK_FIX.to_string()),
        }
    }
}

fn line_of(text: &str, offset: usize) -> Option<u32> {
    Some(text[..offset].bytes().filter(|&b| b == b'\n').count() as u32 + 1)
}

fn pem_block(label: &str, body: &str) -> Option<Key> {
    // Legacy encrypted PEM keeps the label but hides the key behind headers.
    let encrypted = body.contains("Proc-Type:");
    let der = decode_pem_body(body).filter(|der| !der.is_empty());
    // Source code that names a PEM label, as parsers and their tests do, has no key in between.
    if der.is_none() && !encrypted {
        return None;
    }
    let stored = |rule, (algorithm, bits, quantum): (String, Option<u32>, Quantum), what: &str| Key {
        rule,
        usage: Usage::StoredKey,
        weak: algorithm == "DSA",
        retired: false,
        algorithm,
        quantum,
        bits,
        what: what.to_string(),
    };
    match label {
        "CERTIFICATE" | "TRUSTED CERTIFICATE" => certificate(&der?),
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => request(&der?),
        // The algorithm is inside the encrypted part; only the container shows.
        "ENCRYPTED PRIVATE KEY" => {
            der?;
            Some(Key {
                rule: "key.pkcs8-encrypted",
                usage: Usage::StoredKey,
                algorithm: "unknown (encrypted)".into(),
                quantum: Quantum::Unknown,
                bits: None,
                weak: false,
                retired: false,
                what: "password-protected private key (PKCS#8); its algorithm needs the password to read".into(),
            })
        }
        "RSA PRIVATE KEY" => {
            let bits = if encrypted { None } else { der.as_deref().and_then(pkcs1_private_bits) };
            Some(stored("key.rsa-private", catalog::key_oid("1.2.840.113549.1.1.1", None, bits), "RSA private key"))
        }
        "RSA PUBLIC KEY" => {
            let bits = der.as_deref().and_then(pkcs1_public_bits);
            Some(stored("key.rsa-public", catalog::key_oid("1.2.840.113549.1.1.1", None, bits), "RSA public key"))
        }
        "EC PRIVATE KEY" => {
            let curve = if encrypted { None } else { der.as_deref().and_then(sec1_curve) };
            Some(stored(
                "key.ec-private",
                catalog::key_oid("1.2.840.10045.2.1", curve.as_deref(), None),
                "elliptic-curve private key",
            ))
        }
        "DSA PRIVATE KEY" => {
            Some(stored("key.dsa-private", ("DSA".into(), None, Quantum::Vulnerable), "DSA private key"))
        }
        "PRIVATE KEY" => Some(stored("key.pkcs8-private", pkcs8_key(&der?)?, "private key (PKCS#8)")),
        "PUBLIC KEY" => Some(stored("key.public", x509::public_key(&der?)?, "public key")),
        "OPENSSH PRIVATE KEY" => {
            let (kind, bits) = openssh_private(&der?)?;
            Some(Key {
                rule: "key.openssh-private",
                usage: Usage::StoredKey,
                algorithm: ssh_key_name(&kind, bits),
                quantum: catalog::ssh_host_key(&kind),
                bits,
                weak: kind == "ssh-dss",
                retired: false,
                what: "OpenSSH private key".to_string(),
            })
        }
        _ => None,
    }
}

fn certificate(der: &[u8]) -> Option<Key> {
    let cert = x509::certificate(der)?;
    let expired = cert.not_after < crate::timestamp::now();
    Some(Key {
        rule: "certificate.x509",
        usage: Usage::Certificate,
        // A SHA-1 signature is weak today where someone checks it. On a
        // self-signed certificate, such as an Android signing key, nobody does.
        weak: catalog::is_legacy_signature(&cert.signature.name) && !x509::is_self_signed(der),
        retired: expired,
        what: format!(
            "certificate '{}' signed with {}, {} {}",
            cert.subject,
            cert.signature.name,
            if expired { "expired" } else { "expires" },
            cert.expires_on()
        ),
        algorithm: cert.key.name,
        // A certificate is only as post-quantum as both its key and the signature on it.
        quantum: cert.key.quantum.both(cert.signature.quantum),
        bits: cert.key_bits,
    })
}

fn request(der: &[u8]) -> Option<Key> {
    let csr = x509::certification_request(der)?;
    Some(Key {
        rule: "certificate.request",
        usage: Usage::Certificate,
        weak: catalog::is_legacy_signature(&csr.signature.name),
        retired: false,
        what: format!("certificate signing request for '{}', signed with {}", csr.subject, csr.signature.name),
        algorithm: csr.key.name,
        quantum: csr.key.quantum.both(csr.signature.quantum),
        bits: csr.key_bits,
    })
}

/// Java keystores keep their certificates in the clear, so the algorithm of
/// every entry can be read. PKCS#12 files encrypt theirs; only their presence
/// is reported.
pub fn keystore(extension: &str, bytes: &[u8]) -> Vec<Occurrence> {
    if bytes.starts_with(&JKS_MAGIC) || bytes.starts_with(&JCEKS_MAGIC) {
        return jks_certificates(bytes)
            .unwrap_or_default()
            .iter()
            .filter_map(|der| certificate(der))
            .map(|mut key| {
                key.rule = "keystore.java";
                key.what = format!("{} (Java keystore entry)", key.what);
                key.into_occurrence(None)
            })
            .collect();
    }
    if matches!(extension, "p12" | "pfx") {
        let key = Key {
            rule: "keystore.pkcs12",
            usage: Usage::StoredKey,
            algorithm: "unknown (PKCS#12)".into(),
            quantum: Quantum::Unknown,
            bits: None,
            weak: false,
            retired: false,
            what: "PKCS#12 keystore; its keys need the password to read".into(),
        };
        return vec![key.into_occurrence(None)];
    }
    Vec::new()
}

const JKS_MAGIC: [u8; 4] = [0xFE, 0xED, 0xFE, 0xED];
const JCEKS_MAGIC: [u8; 4] = [0xCE, 0xCE, 0xCE, 0xCE];

/// The DER certificates in a JKS or JCEKS keystore, in file order. Stops at
/// an entry it cannot read, such as a JCEKS secret key.
fn jks_certificates(bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut rest = bytes.get(4..)?;
    let take = |rest: &mut &[u8], n: usize| -> Option<Vec<u8>> {
        let (head, tail) = (rest.get(..n)?, rest.get(n..)?);
        *rest = tail;
        Some(head.to_vec())
    };
    let u32_at = |rest: &mut &[u8]| take(rest, 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let utf = |rest: &mut &[u8]| {
        let len = take(rest, 2).map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))?;
        take(rest, len)
    };
    let version = u32_at(&mut rest)?;
    let count = u32_at(&mut rest)?;
    let mut certificates = Vec::new();
    let mut cert = |rest: &mut &[u8]| -> Option<()> {
        if version == 2 {
            utf(rest)?; // certificate type, "X.509"
        }
        let len = u32_at(rest)?;
        certificates.push(take(rest, len)?);
        Some(())
    };
    for _ in 0..count.min(10_000) {
        let tag = u32_at(&mut rest)?;
        utf(&mut rest)?; // alias
        take(&mut rest, 8)?; // creation time
        match tag {
            1 => {
                let len = u32_at(&mut rest)?;
                take(&mut rest, len)?; // the encrypted private key
                let chain = u32_at(&mut rest)?;
                for _ in 0..chain.min(64) {
                    if cert(&mut rest).is_none() {
                        break;
                    }
                }
            }
            2 => {
                if cert(&mut rest).is_none() {
                    break;
                }
            }
            _ => break,
        }
    }
    Some(certificates)
}

fn decode_pem_body(body: &str) -> Option<Vec<u8>> {
    let b64: String =
        body.lines().filter(|l| !l.contains(':')).flat_map(|l| l.chars()).filter(|c| !c.is_whitespace()).collect();
    BASE64.decode(b64.as_bytes()).ok()
}

fn ssh_key_name(kind: &str, bits: Option<u32>) -> String {
    let security_key = if kind.starts_with("sk-") { " (security key)" } else { "" };
    let base = match kind.trim_start_matches("sk-") {
        "ssh-rsa" => bits.map_or("RSA".to_string(), |b| format!("RSA-{b}")),
        "ssh-dss" => "DSA".to_string(),
        k if k.starts_with("ssh-ed25519") => "Ed25519".to_string(),
        k if k.starts_with("ecdsa-sha2-nistp") => {
            format!("ECDSA P-{}", k.trim_start_matches("ecdsa-sha2-nistp").split('@').next().unwrap_or(""))
        }
        other => other.to_string(),
    };
    format!("{base}{security_key}")
}

/// One DER element: tag, contents, and whatever follows it.
fn tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = buf.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7F);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        (rest[..n].iter().fold(0usize, |acc, &b| acc << 8 | usize::from(b)), &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

fn expect(buf: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (found, value, rest) = tlv(buf)?;
    (found == tag).then_some((value, rest))
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;

fn integer_bits(value: &[u8]) -> u32 {
    let value = &value[value.iter().take_while(|&&b| b == 0).count()..];
    value.first().map_or(0, |first| value.len() as u32 * 8 - first.leading_zeros())
}

fn oid_string(value: &[u8]) -> Option<String> {
    let (&first, rest) = value.split_first()?;
    let mut parts = vec![u64::from(first / 40), u64::from(first % 40)];
    let mut acc = 0u64;
    for &b in rest {
        acc = acc << 7 | u64::from(b & 0x7F);
        if b & 0x80 == 0 {
            parts.push(acc);
            acc = 0;
        }
    }
    Some(parts.iter().map(u64::to_string).collect::<Vec<_>>().join("."))
}

/// RSAPrivateKey ::= SEQUENCE { version, modulus, ... }
fn pkcs1_private_bits(der: &[u8]) -> Option<u32> {
    let (seq, _) = expect(der, SEQUENCE)?;
    let (_version, rest) = expect(seq, INTEGER)?;
    let (modulus, _) = expect(rest, INTEGER)?;
    Some(integer_bits(modulus))
}

/// RSAPublicKey ::= SEQUENCE { modulus, publicExponent }
fn pkcs1_public_bits(der: &[u8]) -> Option<u32> {
    let (seq, _) = expect(der, SEQUENCE)?;
    let (modulus, _) = expect(seq, INTEGER)?;
    Some(integer_bits(modulus))
}

/// ECPrivateKey ::= SEQUENCE { version, privateKey, [0] parameters OPTIONAL, ... }
fn sec1_curve(der: &[u8]) -> Option<String> {
    let (seq, _) = expect(der, SEQUENCE)?;
    let (_version, rest) = expect(seq, INTEGER)?;
    let (_private, mut rest) = expect(rest, OCTET_STRING)?;
    while let Some((tag, value, next)) = tlv(rest) {
        if tag == 0xA0 {
            return oid_string(expect(value, OID)?.0);
        }
        rest = next;
    }
    None
}

/// PrivateKeyInfo ::= SEQUENCE { version, AlgorithmIdentifier, privateKey OCTET STRING }
fn pkcs8_key(der: &[u8]) -> Option<(String, Option<u32>, Quantum)> {
    let (seq, _) = expect(der, SEQUENCE)?;
    let (_version, rest) = expect(seq, INTEGER)?;
    let (algorithm, rest) = expect(rest, SEQUENCE)?;
    let (oid, parameters) = expect(algorithm, OID)?;
    let oid = oid_string(oid)?;
    let curve = expect(parameters, OID).and_then(|(curve, _)| oid_string(curve));
    let rsa_bits = expect(rest, OCTET_STRING).and_then(|(inner, _)| pkcs1_private_bits(inner));
    Some(catalog::key_oid(&oid, curve.as_deref(), rsa_bits))
}

/// Reads an SSH wire-format string: a 4-byte length and that many bytes.
fn ssh_string(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = u32::from_be_bytes(buf.get(..4)?.try_into().ok()?) as usize;
    let rest = &buf[4..];
    (rest.len() >= len).then(|| rest.split_at(len))
}

/// Key type and, for RSA, modulus size from an SSH public key blob.
fn ssh_blob(blob: &[u8]) -> Option<(String, Option<u32>)> {
    let (kind, rest) = ssh_string(blob)?;
    let kind = std::str::from_utf8(kind).ok()?.to_string();
    let bits = (kind == "ssh-rsa")
        .then(|| {
            let (_exponent, rest) = ssh_string(rest)?;
            let (modulus, _) = ssh_string(rest)?;
            Some(integer_bits(modulus))
        })
        .flatten();
    Some((kind, bits))
}

/// The public half is stored unencrypted even in a passphrase-protected key.
fn openssh_private(data: &[u8]) -> Option<(String, Option<u32>)> {
    let rest = data.strip_prefix(b"openssh-key-v1\0")?;
    let (_cipher, rest) = ssh_string(rest)?;
    let (_kdf, rest) = ssh_string(rest)?;
    let (_kdf_options, rest) = ssh_string(rest)?;
    let (public, _) = ssh_string(rest.get(4..)?)?; // skip the key count
    ssh_blob(public)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Urgency;

    const RSA_2048_PUBLIC_SSH: &str = include_str!("../../tests/fixtures/sample/keys/id_rsa.pub");

    /// ecdsa-with-SHA1, valid until 2126: one self-signed, one issued by it.
    const SHA1_SELF_SIGNED: &str = "-----BEGIN CERTIFICATE-----
MIIBcjCCARqgAwIBAgIUdkWeakKkuewntnXMj3p49BmyCZYwCQYHKoZIzj0EATAP
MQ0wCwYDVQQDDARTZWxmMCAXDTI2MTIwNDA3NDgyMloYDzIxMjYxMTEwMDc0ODIy
WjAPMQ0wCwYDVQQDDARTZWxmMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERY4Y
pSLHfmzaXigjo04ZZx7gMzn0trBS3KWtk9VSzScZwhvYPBis1++b07fmoxPelGC9
9mNcJknZ3Am7Lz9O2KNTMFEwHQYDVR0OBBYEFKV4tSIvUR82c576A6iTAXmQS7Eg
MB8GA1UdIwQYMBaAFKV4tSIvUR82c576A6iTAXmQS7EgMA8GA1UdEwEB/wQFMAMB
Af8wCQYHKoZIzj0EAQNHADBEAiAQqiZbp5Q9RBwHgh6eeCqAjv+ybRUCY9A3qmcy
ezwMngIgTAsP6L0Ft9JDqfiD60M3hGc2Cqhf0TEz3vCBagQkgkY=
-----END CERTIFICATE-----
";
    const SHA1_ISSUED: &str = "-----BEGIN CERTIFICATE-----
MIIBTjCB9qADAgECAgECMAkGByqGSM49BAEwDzENMAsGA1UEAwwEU2VsZjAgFw0y
NjEyMDQwNzQ4MjJaGA8yMTI2MTExMDA3NDgyMlowDzENMAsGA1UEAwwETGVhZjBZ
MBMGByqGSM49AgEGCCqGSM49AwEHA0IABHUvW0ELLNgvUaNMJ0ni+EJEDxWbdu01
IBxTR+756T7I148acCi+hoHuKGqMDxQvj9YfvGyOIG3nK44x+FEa8GyjQjBAMB0G
A1UdDgQWBBR290m8BtPqQZdxXnA9se4T/LwKDDAfBgNVHSMEGDAWgBSleLUiL1Ef
NnOe+gOokwF5kEuxIDAJBgcqhkjOPQQBA0gAMEUCIDOX/GWoWvZypPUagMC5xpEx
FfjBRdURJ9dvNcJhiLP1AiEA5EUSKCpPuzXEN5uU8anr3d1aaQDwqqX3On/HaCHM
cAY=
-----END CERTIFICATE-----
";

    #[test]
    fn sha1_is_weak_only_where_the_signature_is_checked() {
        let issued = scan(SHA1_ISSUED);
        assert_eq!(issued.len(), 1);
        assert_eq!(issued[0].urgency, Urgency::Now);
        let own = scan(SHA1_SELF_SIGNED);
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].urgency, Urgency::Plan);
        assert!(own[0].fix.is_none());
    }

    #[test]
    fn decodes_oids() {
        assert_eq!(
            oid_string(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]).as_deref(),
            Some("1.2.840.10045.3.1.7")
        );
        assert_eq!(oid_string(&[0x2B, 0x65, 0x70]).as_deref(), Some("1.3.101.112"));
    }

    #[test]
    fn counts_integer_bits() {
        assert_eq!(integer_bits(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(integer_bits(&[0x01, 0x00]), 9);
        assert_eq!(integer_bits(&[]), 0);
    }

    #[test]
    fn reads_der_lengths() {
        assert_eq!(tlv(&[0x02, 0x01, 0x05, 0xFF]), Some((0x02, &[0x05][..], &[0xFF][..])));
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend_from_slice(&[0; 128]);
        assert_eq!(tlv(&long).map(|(tag, value, _)| (tag, value.len())), Some((0x04, 128)));
        assert_eq!(tlv(&[0x02, 0x05, 0x01]), None);
    }

    #[test]
    fn finds_ssh_public_keys() {
        let found = scan(&format!(
            "# keys\n{}\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n",
            RSA_2048_PUBLIC_SSH.trim()
        ));
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].algorithm, "RSA-2048");
        assert_eq!(found[0].line, Some(2));
        assert_eq!(found[0].urgency, Urgency::Plan);
        assert_eq!(found[1].algorithm, "Ed25519");
    }

    #[test]
    fn names_ssh_key_types() {
        assert_eq!(ssh_key_name("ecdsa-sha2-nistp384", None), "ECDSA P-384");
        assert_eq!(ssh_key_name("sk-ssh-ed25519@openssh.com", None), "Ed25519 (security key)");
        assert_eq!(ssh_key_name("ssh-rsa", Some(4096)), "RSA-4096");
    }

    #[test]
    fn reads_java_keystores() {
        let der = include_bytes!("../../tests/fixtures/sample/keys/cert-rsa.der");
        let mut jks = JKS_MAGIC.to_vec();
        jks.extend_from_slice(&2u32.to_be_bytes()); // version
        jks.extend_from_slice(&1u32.to_be_bytes()); // one entry
        jks.extend_from_slice(&2u32.to_be_bytes()); // trusted certificate
        jks.extend_from_slice(&[0, 2, b'c', b'a']); // alias
        jks.extend_from_slice(&[0; 8]); // date
        jks.extend_from_slice(&[0, 5]);
        jks.extend_from_slice(b"X.509");
        jks.extend_from_slice(&(der.len() as u32).to_be_bytes());
        jks.extend_from_slice(der);
        jks.extend_from_slice(&[0; 20]); // integrity digest
        let found = keystore("jks", &jks);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].rule.as_str(), found[0].algorithm.as_str()), ("keystore.java", "RSA-2048"));

        // Any truncation yields what could be read, never a panic.
        for end in 0..jks.len() {
            let _ = keystore("jks", &jks[..end]);
        }
        assert_eq!(keystore("p12", b"\x30\x82\x00")[0].quantum, Quantum::Unknown);
        assert!(keystore("bin", b"\x00\x01").is_empty());
    }

    #[test]
    fn an_unknown_signature_is_not_called_vulnerable() {
        assert_eq!(Quantum::PostQuantum.both(Quantum::Unknown), Quantum::Unknown);
    }

    #[test]
    fn ignores_text_without_keys() {
        assert!(scan("-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----\n").is_empty());
        assert!(scan("ssh-rsa is an algorithm name, not a key").is_empty());
    }

    #[test]
    fn hostile_keys_never_panic() {
        let der = include_bytes!("../../tests/fixtures/sample/keys/cert-rsa.der");
        for case in crate::testing::mutations(der) {
            let _ = der_certificate(&case);
            let _ = pkcs8_key(&case);
            let _ = sec1_curve(&case);
            let _ = openssh_private(&case);
            let _ = ssh_blob(&case);
        }
        let pem = include_str!("../../tests/fixtures/sample/keys/id_rsa");
        for case in crate::testing::mutations(pem.as_bytes()) {
            let _ = scan(&String::from_utf8_lossy(&case));
        }
    }
}
