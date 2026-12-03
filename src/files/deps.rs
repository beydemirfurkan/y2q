//! Reads dependency manifests for libraries that exist to do one kind of
//! public-key cryptography. General-purpose crypto libraries are left out:
//! depending on them says nothing about which algorithms are used.

use crate::catalog::Quantum;
use crate::model::{Confidence, Occurrence, Usage};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ecosystem {
    Npm,
    PyPi,
    Go,
    Cargo,
}

struct Known {
    ecosystem: Ecosystem,
    name: &'static str,
    algorithm: &'static str,
    quantum: Quantum,
}

const fn classical(ecosystem: Ecosystem, name: &'static str, algorithm: &'static str) -> Known {
    Known { ecosystem, name, algorithm, quantum: Quantum::Vulnerable }
}

const fn post_quantum(ecosystem: Ecosystem, name: &'static str, algorithm: &'static str) -> Known {
    Known { ecosystem, name, algorithm, quantum: Quantum::PostQuantum }
}

const KNOWN: &[Known] = &[
    classical(Ecosystem::Npm, "node-rsa", "RSA"),
    classical(Ecosystem::Npm, "jsrsasign", "RSA/ECDSA"),
    classical(Ecosystem::Npm, "elliptic", "ECC"),
    classical(Ecosystem::Npm, "secp256k1", "ECDSA secp256k1"),
    classical(Ecosystem::Npm, "@noble/secp256k1", "ECDSA secp256k1"),
    classical(Ecosystem::Npm, "@noble/curves", "ECC"),
    classical(Ecosystem::Npm, "@noble/ed25519", "Ed25519"),
    classical(Ecosystem::Npm, "tweetnacl", "X25519/Ed25519"),
    classical(Ecosystem::Npm, "eccrypto", "ECIES"),
    classical(Ecosystem::Npm, "ursa", "RSA"),
    post_quantum(Ecosystem::Npm, "@noble/post-quantum", "ML-KEM/ML-DSA"),
    post_quantum(Ecosystem::Npm, "mlkem", "ML-KEM"),
    classical(Ecosystem::PyPi, "rsa", "RSA"),
    classical(Ecosystem::PyPi, "ecdsa", "ECDSA"),
    classical(Ecosystem::PyPi, "pynacl", "X25519/Ed25519"),
    classical(Ecosystem::PyPi, "ed25519", "Ed25519"),
    classical(Ecosystem::PyPi, "coincurve", "ECDSA secp256k1"),
    post_quantum(Ecosystem::PyPi, "liboqs-python", "ML-KEM/ML-DSA"),
    post_quantum(Ecosystem::PyPi, "pqcrypto", "ML-KEM/ML-DSA"),
    post_quantum(Ecosystem::PyPi, "kyber-py", "ML-KEM"),
    classical(Ecosystem::Go, "github.com/btcsuite/btcd/btcec/v2", "ECDSA secp256k1"),
    classical(Ecosystem::Go, "github.com/decred/dcrd/dcrec/secp256k1/v4", "ECDSA secp256k1"),
    classical(Ecosystem::Go, "filippo.io/edwards25519", "Ed25519"),
    post_quantum(Ecosystem::Go, "github.com/cloudflare/circl", "ML-KEM/ML-DSA"),
    post_quantum(Ecosystem::Go, "github.com/open-quantum-safe/liboqs-go", "ML-KEM/ML-DSA"),
    classical(Ecosystem::Cargo, "rsa", "RSA"),
    classical(Ecosystem::Cargo, "p256", "ECC P-256"),
    classical(Ecosystem::Cargo, "p384", "ECC P-384"),
    classical(Ecosystem::Cargo, "k256", "ECC secp256k1"),
    classical(Ecosystem::Cargo, "ecdsa", "ECDSA"),
    classical(Ecosystem::Cargo, "ed25519-dalek", "Ed25519"),
    classical(Ecosystem::Cargo, "x25519-dalek", "X25519"),
    post_quantum(Ecosystem::Cargo, "ml-kem", "ML-KEM"),
    post_quantum(Ecosystem::Cargo, "ml-dsa", "ML-DSA"),
    post_quantum(Ecosystem::Cargo, "pqcrypto", "ML-KEM/ML-DSA"),
    post_quantum(Ecosystem::Cargo, "oqs", "ML-KEM/ML-DSA"),
];

/// True when the file name is a manifest this module reads.
pub fn applies(file_name: &str) -> bool {
    ecosystem(file_name).is_some()
}

fn ecosystem(file_name: &str) -> Option<Ecosystem> {
    match file_name {
        "package.json" => Some(Ecosystem::Npm),
        "pyproject.toml" | "Pipfile" => Some(Ecosystem::PyPi),
        "go.mod" => Some(Ecosystem::Go),
        "Cargo.toml" => Some(Ecosystem::Cargo),
        name if name.starts_with("requirements") && name.ends_with(".txt") => Some(Ecosystem::PyPi),
        _ => None,
    }
}

pub fn scan(file_name: &str, text: &str) -> Vec<Occurrence> {
    let Some(ecosystem) = ecosystem(file_name) else { return Vec::new() };
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let Some(name) = dependency_name(ecosystem, file_name, line) else { continue };
        let Some(known) = KNOWN.iter().find(|k| k.ecosystem == ecosystem && k.name == name) else { continue };
        found.push(Occurrence {
            rule: "dependency".to_string(),
            usage: Usage::Dependency,
            algorithm: known.algorithm.to_string(),
            quantum: known.quantum,
            urgency: super::urgency(Usage::Dependency, known.quantum, false),
            confidence: Confidence::Low,
            path: String::new(),
            in_tests: false,
            line: Some(index as u32 + 1),
            evidence: format!("depends on {}", known.name),
            fix: None,
        });
    }
    found
}

/// The package a manifest line declares, normalised for lookup.
///
/// Manifests are read line by line. That is enough for the one-dependency-
/// per-line layout every package manager writes, and it keeps line numbers.
fn dependency_name(ecosystem: Ecosystem, file_name: &str, line: &str) -> Option<String> {
    let line = line.trim();
    match ecosystem {
        // "name": "^1.0.0",
        Ecosystem::Npm => {
            let (name, rest) = line.strip_prefix('"')?.split_once('"')?;
            let version = rest.trim_start().strip_prefix(':')?.trim_start();
            version.starts_with('"').then(|| name.to_string())
        }
        // require lines: `module/path v1.2.3`, optionally after `require`.
        Ecosystem::Go => {
            let mut words = line.trim_start_matches("require").split_whitespace();
            let (module, version) = (words.next()?, words.next()?);
            version.starts_with('v').then(|| module.to_string())
        }
        // name = "1" or name = { version = "1" }
        Ecosystem::Cargo => {
            let (name, _) = line.split_once('=')?;
            let name = name.trim().trim_matches('"');
            (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .then(|| name.to_string())
        }
        Ecosystem::PyPi => {
            // pyproject lists requirements as quoted strings; poetry and Pipfile use `name = "..."`.
            let line = if file_name.ends_with(".txt") { line } else { line.trim_start_matches(['"', '\'']) };
            let end =
                line.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))).unwrap_or(line.len());
            let (name, rest) = line.split_at(end);
            let rest = rest.trim_start();
            let declared = rest.is_empty() || rest.starts_with(['=', '<', '>', '~', '!', '[', ';', '"', '\'', ',']);
            (!name.is_empty() && declared).then(|| name.to_ascii_lowercase().replace(['_', '.'], "-"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Urgency;

    fn algorithms(file: &str, text: &str) -> Vec<String> {
        scan(file, text).into_iter().map(|o| o.algorithm).collect()
    }

    #[test]
    fn package_json() {
        let text = "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"node-rsa\": \"^1.1.1\",\n    \"react\": \"^19.0.0\",\n    \"@noble/post-quantum\": \"0.4.0\"\n  }\n}\n";
        let found = scan("package.json", text);
        assert_eq!(found.iter().map(|o| o.algorithm.as_str()).collect::<Vec<_>>(), ["RSA", "ML-KEM/ML-DSA"]);
        assert_eq!(found[0].line, Some(4));
        assert_eq!(found[0].urgency, Urgency::Plan);
        assert_eq!(found[1].urgency, Urgency::Ok);
    }

    #[test]
    fn python_manifests() {
        assert_eq!(
            algorithms("requirements.txt", "requests==2.32\nrsa>=4.9\nPyNaCl\n# ecdsa\n"),
            ["RSA", "X25519/Ed25519"]
        );
        assert_eq!(algorithms("requirements-dev.txt", "ecdsa[gmpy2]==0.19\n"), ["ECDSA"]);
        assert_eq!(
            algorithms("pyproject.toml", "dependencies = [\n  \"ecdsa>=0.19\",\n  \"rsa-tools\",\n]\n"),
            ["ECDSA"]
        );
    }

    #[test]
    fn go_and_cargo_manifests() {
        assert_eq!(
            algorithms("go.mod", "require (\n\tgithub.com/cloudflare/circl v1.6.1\n\tgolang.org/x/crypto v0.40.0\n)\n"),
            ["ML-KEM/ML-DSA"]
        );
        assert_eq!(
            algorithms(
                "Cargo.toml",
                "[dependencies]\nrsa = \"0.9\"\nserde = \"1\"\nx25519-dalek = { version = \"2\" }\n"
            ),
            ["RSA", "X25519"]
        );
    }

    #[test]
    fn other_files_are_ignored() {
        assert!(!applies("package-lock.json"));
        assert!(scan("README.md", "rsa").is_empty());
    }
}
