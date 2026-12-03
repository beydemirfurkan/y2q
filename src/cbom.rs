//! Cryptographic bill of materials in CycloneDX 1.6 JSON.
//!
//! The CBOM lists assets: algorithms with the places they occur, and for
//! endpoints the protocol, certificates and public keys. Server settings and
//! dependencies are not assets and stay in the JSON and SARIF output. Like
//! SARIF, it leaves out what is found in tests, documentation and examples.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Value, json};

use crate::catalog::Quantum;
use crate::model::{Algorithm, Occurrence, Report, SshFacts, TlsFacts, Usage};
use crate::timestamp;

const REPOSITORY: &str = "https://github.com/beydemirfurkan/y2q";

/// What an algorithm is doing where it was found. Names alone do not always
/// say: RSA encrypts in one place and signs in another.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    KeyExchange,
    Encryption,
    Signature,
    Key,
}

struct AlgorithmAsset {
    name: String,
    primitive: &'static str,
    quantum: Quantum,
    occurrences: Vec<Value>,
}

#[derive(Default)]
struct Builder {
    /// Keyed by bom-ref, so one algorithm is one component however often it occurs.
    algorithms: BTreeMap<String, AlgorithmAsset>,
    others: Vec<Value>,
}

pub fn cbom(report: &Report) -> String {
    let mut builder = Builder::default();
    for target in &report.targets {
        if let Some(files) = &target.files {
            for occurrence in files.occurrences.iter().filter(|o| !o.in_tests) {
                builder.occurrence(occurrence);
            }
        }
        if let Some(tls) = &target.tls {
            builder.tls(&target.target, tls);
        }
        if let Some(ssh) = &target.ssh {
            builder.ssh(&target.target, ssh);
        }
    }

    let mut components: Vec<Value> = builder.algorithms.iter().map(|(reference, a)| a.component(reference)).collect();
    components.extend(builder.others);

    let document = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", uuid()),
        "version": 1,
        "metadata": {
            "timestamp": timestamp::now(),
            "tools": { "components": [{
                "type": "application",
                "name": report.tool.name,
                "version": report.tool.version,
                "externalReferences": [{ "type": "vcs", "url": REPOSITORY }],
            }]},
        },
        "components": components,
    });
    serde_json::to_string_pretty(&document).expect("CBOM serializes")
}

impl Builder {
    /// Records the algorithm and returns its bom-ref.
    fn algorithm(&mut self, name: &str, role: Role, quantum: Quantum, occurrence: Value) -> String {
        let primitive = primitive(name, role, quantum);
        let reference = format!("crypto/algorithm/{}/{primitive}", slug(name));
        let asset = self.algorithms.entry(reference.clone()).or_insert_with(|| AlgorithmAsset {
            name: name.to_string(),
            primitive,
            quantum,
            occurrences: Vec::new(),
        });
        if !asset.occurrences.contains(&occurrence) {
            asset.occurrences.push(occurrence);
        }
        reference
    }

    fn occurrence(&mut self, occurrence: &Occurrence) {
        let role = match occurrence.usage {
            Usage::KeyExchange => Role::KeyExchange,
            Usage::Encryption => Role::Encryption,
            Usage::Signature => Role::Signature,
            Usage::KeyGeneration | Usage::StoredKey | Usage::Certificate => Role::Key,
            Usage::Configuration | Usage::Dependency => return,
        };
        let mut place = json!({ "location": occurrence.path, "additionalContext": occurrence.evidence });
        if let Some(line) = occurrence.line {
            place["line"] = json!(line);
        }
        self.algorithm(&occurrence.algorithm, role, occurrence.quantum, place);
    }

    fn tls(&mut self, target: &str, tls: &TlsFacts) {
        let place = json!({ "location": target });
        let mut references = Vec::new();
        if let Some(group) = &tls.selected_group {
            references.push(self.algorithm(&group.name, Role::KeyExchange, group.quantum, place.clone()));
        }
        for (index, certificate) in tls.certificates.iter().enumerate() {
            let key = self.algorithm(&certificate.key.name, Role::Key, certificate.key.quantum, place.clone());
            let signature = self.algorithm(
                &certificate.signature.name,
                Role::Signature,
                certificate.signature.quantum,
                place.clone(),
            );
            let key_reference = format!("crypto/key/{target}/{index}");
            let mut material = json!({ "type": "public-key", "algorithmRef": key });
            if let Some(bits) = certificate.key_bits {
                material["size"] = json!(bits);
            }
            self.others.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": key_reference,
                "name": format!("public key of {}", certificate.subject),
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": material,
                },
            }));
            self.others.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("crypto/certificate/{target}/{index}"),
                "name": certificate.subject,
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": certificate.subject,
                        "issuerName": certificate.issuer,
                        "notValidAfter": certificate.not_after,
                        "signatureAlgorithmRef": signature,
                        "subjectPublicKeyRef": key_reference,
                        "certificateFormat": "X.509",
                    },
                },
                "evidence": { "occurrences": [place.clone()] },
            }));
            references.extend([key, signature]);
        }

        let version = tls.version.as_deref().unwrap_or("TLS");
        let mut properties = json!({ "type": "tls", "cryptoRefArray": unique(references) });
        if let Some(number) = version.strip_prefix("TLS ") {
            properties["version"] = json!(number);
        }
        if let Some(suite) = &tls.cipher_suite {
            properties["cipherSuites"] = json!([{ "name": suite }]);
        }
        self.protocol(target, version, properties);
    }

    fn ssh(&mut self, target: &str, ssh: &SshFacts) {
        let place = json!({ "location": target });
        let mut references = Vec::new();
        let mut add = |builder: &mut Builder, algorithms: &[Algorithm], role: Role| {
            // Extension markers travel in the same list but are not algorithms.
            for algorithm in algorithms.iter().filter(|a| !is_ssh_marker(&a.name)) {
                references.push(builder.algorithm(&algorithm.name, role, algorithm.quantum, place.clone()));
            }
        };
        add(self, &ssh.kex, Role::KeyExchange);
        add(self, &ssh.host_keys, Role::Signature);

        let mut properties = json!({ "type": "ssh", "cryptoRefArray": unique(references) });
        // "SSH-2.0-OpenSSH_9.9" carries the protocol version between the dashes.
        if let Some(version) = ssh.banner.split('-').nth(1) {
            properties["version"] = json!(version);
        }
        self.protocol(target, "SSH", properties);
    }

    fn protocol(&mut self, target: &str, name: &str, properties: Value) {
        self.others.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("crypto/protocol/{target}"),
            "name": name,
            "cryptoProperties": { "assetType": "protocol", "protocolProperties": properties },
            "evidence": { "occurrences": [{ "location": target }] },
        }));
    }
}

impl AlgorithmAsset {
    fn component(&self, reference: &str) -> Value {
        let mut properties = json!({ "primitive": self.primitive });
        if let Some(parameters) = parameter_set(&self.name) {
            properties["parameterSetIdentifier"] = json!(parameters);
        }
        if let Some(curve) = curve(&self.name) {
            properties["curve"] = json!(curve);
        }
        let functions: &[&str] = match self.primitive {
            "signature" => &["sign", "verify"],
            "kem" => &["encapsulate", "decapsulate"],
            "pke" => &["encrypt", "decrypt"],
            _ => &[],
        };
        if !functions.is_empty() {
            properties["cryptoFunctions"] = json!(functions);
        }
        if let Some(level) = nist_level(&self.name, self.quantum) {
            properties["nistQuantumSecurityLevel"] = json!(level);
        }
        json!({
            "type": "cryptographic-asset",
            "bom-ref": reference,
            "name": self.name,
            "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": properties },
            "evidence": { "occurrences": self.occurrences },
            "properties": [{ "name": "y2q:quantum", "value": self.quantum.label() }],
        })
    }
}

fn is_ssh_marker(name: &str) -> bool {
    name.starts_with("ext-info-") || name.starts_with("kex-strict-")
}

fn unique(mut references: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    references.retain(|reference| seen.insert(reference.clone()));
    references
}

fn slug(name: &str) -> String {
    let mapped: String =
        name.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    mapped.split('-').filter(|part| !part.is_empty()).collect::<Vec<_>>().join("-")
}

/// The CycloneDX primitive: what kind of operation the algorithm performs.
fn primitive(name: &str, role: Role, quantum: Quantum) -> &'static str {
    let lower = name.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| lower.contains(word));
    if has(&["mlkem", "ml-kem", "kyber", "sntrup", "frodo"]) {
        "kem"
    } else if has(&["ml-dsa", "mldsa", "slh-dsa", "falcon", "ecdsa", "eddsa", "ed25519", "ed448"])
        || lower.starts_with("dsa")
        || lower == "ssh-dss"
    {
        "signature"
    } else if has(&["ecdh", "x25519", "x448", "diffie-hellman"]) {
        "key-agree"
    } else if lower.contains("rsa") {
        if role == Role::Signature { "signature" } else { "pke" }
    } else {
        match role {
            Role::KeyExchange if quantum.is_safe() => "kem",
            Role::KeyExchange => "key-agree",
            Role::Encryption => "pke",
            Role::Signature => "signature",
            Role::Key => "unknown",
        }
    }
}

/// Key size or parameter set, when the name states one: RSA-2048, ML-KEM-768.
fn parameter_set(name: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?i)(?:rsa-|dsa-|ml-?kem-?|ml-?dsa-?|sntrup|ffdhe)(\d{2,5})").unwrap());
    re.captures(name).map(|captures| captures[1].to_string())
}

/// NIST curve names in the form CycloneDX recommends (neuromancer.sk/std).
fn curve(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    ["256", "384", "521"].into_iter().find_map(|bits| {
        let named = [format!("p-{bits}"), format!("nistp{bits}"), format!("secp{bits}r1"), format!("prime{bits}v1")];
        named.iter().any(|n| lower.contains(n)).then(|| format!("nist/P-{bits}"))
    })
}

/// NIST's post-quantum security category: 0 for algorithms a quantum computer
/// breaks, 1 to 5 for ML-KEM and ML-DSA parameter sets, absent when unknown.
fn nist_level(name: &str, quantum: Quantum) -> Option<u8> {
    match quantum {
        Quantum::Vulnerable => return Some(0),
        Quantum::Unknown => return None,
        Quantum::PostQuantum | Quantum::Hybrid => {}
    }
    let lower = name.to_ascii_lowercase();
    let parameters = parameter_set(name)?;
    let levels: &[(&str, u8)] = if lower.contains("kem") {
        &[("512", 1), ("768", 3), ("1024", 5)]
    } else if lower.contains("dsa") && !lower.contains("slh") {
        &[("44", 2), ("65", 3), ("87", 5)]
    } else {
        &[]
    };
    levels.iter().find(|(set, _)| *set == parameters).map(|(_, level)| *level)
}

/// A random (version 4) UUID for the BOM serial number.
fn uuid() -> String {
    let mut bytes = [0u8; 16];
    // A serial number of zeros is still a valid one if the system has no randomness.
    let _ = getrandom::fill(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitives() {
        let vulnerable = Quantum::Vulnerable;
        assert_eq!(primitive("X25519MLKEM768", Role::KeyExchange, Quantum::Hybrid), "kem");
        assert_eq!(primitive("mlkem768x25519-sha256", Role::KeyExchange, Quantum::Hybrid), "kem");
        assert_eq!(primitive("hybrid key exchange", Role::KeyExchange, Quantum::Hybrid), "kem");
        assert_eq!(primitive("curve25519-sha256", Role::KeyExchange, vulnerable), "key-agree");
        assert_eq!(primitive("ECDH", Role::KeyExchange, vulnerable), "key-agree");
        assert_eq!(primitive("RSA-OAEP", Role::Encryption, vulnerable), "pke");
        assert_eq!(primitive("RSA-2048", Role::Key, vulnerable), "pke");
        assert_eq!(primitive("rsa-sha2-512", Role::Signature, vulnerable), "signature");
        assert_eq!(primitive("ECDSA P-256", Role::Key, vulnerable), "signature");
        assert_eq!(primitive("ML-DSA-65", Role::Key, Quantum::PostQuantum), "signature");
        assert_eq!(primitive("ECC", Role::Key, vulnerable), "unknown");
    }

    #[test]
    fn parameters_curves_and_levels() {
        assert_eq!(parameter_set("RSA-2048").as_deref(), Some("2048"));
        assert_eq!(parameter_set("SecP384r1MLKEM1024").as_deref(), Some("1024"));
        assert_eq!(parameter_set("rsa-sha2-512"), None);
        assert_eq!(parameter_set("ECDSA P-256"), None);
        assert_eq!(curve("ECDSA P-256").as_deref(), Some("nist/P-256"));
        assert_eq!(curve("ecdsa-sha2-nistp384").as_deref(), Some("nist/P-384"));
        assert_eq!(curve("Ed25519"), None);
        assert_eq!(nist_level("RSA-2048", Quantum::Vulnerable), Some(0));
        assert_eq!(nist_level("X25519MLKEM768", Quantum::Hybrid), Some(3));
        assert_eq!(nist_level("ML-DSA-87", Quantum::PostQuantum), Some(5));
        assert_eq!(nist_level("sntrup761x25519-sha512", Quantum::Hybrid), None);
        assert_eq!(nist_level("ML-KEM", Quantum::PostQuantum), None);
    }

    #[test]
    fn serial_numbers_are_version_4_uuids() {
        let id = uuid();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
        assert!(matches!(&id[19..20], "8" | "9" | "a" | "b"));
    }
}
