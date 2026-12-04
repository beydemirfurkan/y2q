//! Reads dependency manifests for libraries that exist to do one kind of
//! public-key cryptography. General-purpose crypto libraries are left out:
//! depending on them says nothing about which algorithms are used.

use std::collections::HashSet;

use crate::catalog::Quantum;
use crate::model::{Confidence, Occurrence, Usage};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ecosystem {
    Npm,
    PyPi,
    Go,
    Cargo,
    /// Maven and Gradle, by `group:artifact`.
    Maven,
    NuGet,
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
    classical(Ecosystem::Maven, "net.i2p.crypto:eddsa", "Ed25519"),
    classical(Ecosystem::Maven, "org.whispersystems:curve25519-java", "X25519/Ed25519"),
    classical(Ecosystem::Maven, "org.web3j:crypto", "ECDSA secp256k1"),
    classical(Ecosystem::Maven, "fr.acinq.secp256k1:secp256k1-kmp-jvm", "ECDSA secp256k1"),
    post_quantum(Ecosystem::Maven, "org.openquantumsafe:liboqs-java", "ML-KEM/ML-DSA"),
    classical(Ecosystem::NuGet, "NSec.Cryptography", "X25519/Ed25519"),
    classical(Ecosystem::NuGet, "Chaos.NaCl.Standard", "X25519/Ed25519"),
    classical(Ecosystem::NuGet, "NBitcoin.Secp256k1", "ECDSA secp256k1"),
    classical(Ecosystem::NuGet, "Secp256k1.Net", "ECDSA secp256k1"),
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
        "pom.xml" | "build.gradle" | "build.gradle.kts" => Some(Ecosystem::Maven),
        "packages.config" | "Directory.Packages.props" => Some(Ecosystem::NuGet),
        name if name.ends_with(".csproj") || name.ends_with(".fsproj") || name.ends_with(".vbproj") => {
            Some(Ecosystem::NuGet)
        }
        name if name.starts_with("requirements") && name.ends_with(".txt") => Some(Ecosystem::PyPi),
        _ => None,
    }
}

pub fn scan(file_name: &str, text: &str) -> Vec<Occurrence> {
    let Some(ecosystem) = ecosystem(file_name) else { return Vec::new() };
    let mut found = Vec::new();
    for (line, name) in declared(ecosystem, file_name, text) {
        let Some(known) = KNOWN.iter().find(|k| k.ecosystem == ecosystem && k.name.eq_ignore_ascii_case(&name)) else {
            continue;
        };
        found.push(Occurrence {
            rule: "dependency".to_string(),
            usage: Usage::Dependency,
            algorithm: known.algorithm.to_string(),
            quantum: known.quantum,
            urgency: super::urgency(Usage::Dependency, known.quantum, false),
            confidence: Confidence::Low,
            path: String::new(),
            in_tests: false,
            line: Some(line),
            evidence: format!("depends on {}", known.name),
            fix: None,
        });
    }
    found
}

/// The packages a manifest declares, with the line each is on. Manifests are
/// read line by line, which is enough for the one-dependency-per-line layout
/// every package manager writes and keeps line numbers; only the sections
/// that list dependencies are read.
fn declared(ecosystem: Ecosystem, file_name: &str, text: &str) -> Vec<(u32, String)> {
    let lines = text.lines().enumerate().map(|(i, line)| (i as u32 + 1, line.trim()));
    match ecosystem {
        Ecosystem::Npm => npm(text),
        Ecosystem::Go => go(lines),
        Ecosystem::Cargo => cargo(lines),
        Ecosystem::PyPi if file_name.ends_with(".txt") => {
            lines.filter_map(|(n, line)| requirement(line).map(|name| (n, name))).collect()
        }
        Ecosystem::PyPi => python_toml(lines),
        Ecosystem::Maven => maven(lines),
        Ecosystem::NuGet => lines.filter_map(|(n, line)| nuget(line).map(|name| (n, name))).collect(),
    }
}

/// package.json: names under the dependency objects, found by parsing; then
/// the line where each is declared.
fn npm(text: &str) -> Vec<(u32, String)> {
    let Ok(manifest) = serde_json::from_str::<serde_json::Value>(text) else { return Vec::new() };
    let mut names = HashSet::new();
    for section in ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"] {
        if let Some(map) = manifest.get(section).and_then(|v| v.as_object()) {
            names.extend(map.keys().cloned());
        }
    }
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let Some((name, rest)) = line.trim().strip_prefix('"').and_then(|l| l.split_once('"')) else { continue };
        let value = rest.trim_start().strip_prefix(':').map(str::trim_start);
        if value.is_some_and(|v| v.starts_with('"')) && names.remove(name) {
            found.push((index as u32 + 1, name.to_string()));
        }
    }
    found
}

/// go.mod: `require module v1.2.3` lines and the lines of `require ( ... )` blocks.
fn go<'a>(lines: impl Iterator<Item = (u32, &'a str)>) -> Vec<(u32, String)> {
    let mut found = Vec::new();
    let mut in_require = false;
    for (n, line) in lines {
        let line = line.split("//").next().unwrap_or("").trim();
        if in_require {
            if line == ")" {
                in_require = false;
                continue;
            }
        } else if line == "require (" {
            in_require = true;
            continue;
        }
        let entry = if in_require { Some(line) } else { line.strip_prefix("require ") };
        let mut words = entry.unwrap_or("").split_whitespace();
        if let (Some(module), Some(version)) = (words.next(), words.next())
            && version.starts_with('v')
        {
            found.push((n, module.to_string()));
        }
    }
    found
}

/// The `[section]` a TOML header line opens, without brackets.
fn toml_header(line: &str) -> Option<&str> {
    let inner = line.strip_prefix('[')?.split(']').next()?;
    Some(inner.trim_matches(['[', ' ']))
}

/// `name = ...` at the start of a TOML line.
fn toml_key(line: &str) -> Option<&str> {
    let (key, _) = line.split_once('=')?;
    let key = key.trim().trim_matches('"');
    (!key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
        .then_some(key)
}

/// Cargo.toml: keys of `[dependencies]`, `[dev-dependencies]`,
/// `[build-dependencies]`, `[workspace.dependencies]` and their
/// `[target.'cfg(...)'.*]` forms, and `[dependencies.name]` headers.
fn cargo<'a>(lines: impl Iterator<Item = (u32, &'a str)>) -> Vec<(u32, String)> {
    let is_table = |section: &str| {
        let last = section.rsplit('.').next().unwrap_or(section);
        matches!(last, "dependencies" | "dev-dependencies" | "build-dependencies")
    };
    let mut found = Vec::new();
    let mut listing = false;
    for (n, line) in lines {
        if let Some(section) = toml_header(line) {
            listing = is_table(section);
            // `[dependencies.rsa]` declares one dependency in a table of its own.
            if let Some((parent, name)) = section.rsplit_once('.')
                && is_table(parent)
            {
                found.push((n, name.trim_matches('"').to_string()));
            }
            continue;
        }
        if listing && let Some(name) = toml_key(line) {
            found.push((n, name.to_string()));
        }
    }
    found
}

/// pyproject.toml and Pipfile: PEP 621 `dependencies` and optional
/// dependency arrays, `[dependency-groups]`, and the name tables of Poetry and
/// Pipenv.
fn python_toml<'a>(lines: impl Iterator<Item = (u32, &'a str)>) -> Vec<(u32, String)> {
    let named_table = |section: &str| {
        matches!(section, "packages" | "dev-packages" | "tool.poetry.dependencies" | "tool.poetry.dev-dependencies")
            || (section.starts_with("tool.poetry.group.") && section.ends_with(".dependencies"))
    };
    let mut found = Vec::new();
    let mut section = String::new();
    let mut in_array = false;
    for (n, line) in lines {
        if in_array {
            let (strings, closed) = quoted(line);
            found.extend(strings.iter().filter_map(|s| requirement(s)).map(|name| (n, name)));
            in_array = !closed;
            continue;
        }
        if let Some(header) = toml_header(line) {
            section = header.to_string();
            continue;
        }
        let Some(key) = toml_key(line) else { continue };
        let value = line.split_once('=').map_or("", |(_, v)| v.trim_start());
        let array = match section.as_str() {
            "project" => key == "dependencies",
            "project.optional-dependencies" | "dependency-groups" => true,
            _ => false,
        };
        if array && value.starts_with('[') {
            let (strings, closed) = quoted(value);
            found.extend(strings.iter().filter_map(|s| requirement(s)).map(|name| (n, name)));
            in_array = !closed;
        } else if named_table(&section) && key != "python" {
            found.push((n, normalise(key)));
        }
    }
    found
}

/// The quoted strings on a line of a TOML array, and whether the array closes
/// on it. A `]` inside quotes, as in `ecdsa[gmpy2]`, does not close it.
fn quoted(line: &str) -> (Vec<String>, bool) {
    let mut strings = Vec::new();
    let mut current: Option<(char, String)> = None;
    let mut closed = false;
    for c in line.chars() {
        match &mut current {
            Some((quote, text)) if c == *quote => {
                strings.push(std::mem::take(text));
                current = None;
            }
            Some((_, text)) => text.push(c),
            None if c == '"' || c == '\'' => current = Some((c, String::new())),
            None if c == ']' => closed = true,
            None if c == '#' => break,
            None => {}
        }
    }
    (strings, closed)
}

/// The project a requirement line or string names: `rsa>=4.9`, `ecdsa[gmpy2]`.
fn requirement(line: &str) -> Option<String> {
    let line = line.trim();
    let end = line.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))).unwrap_or(line.len());
    let (name, rest) = line.split_at(end);
    let rest = rest.trim_start();
    let declared = rest.is_empty() || rest.starts_with(['=', '<', '>', '~', '!', '[', ';', '@', '(']);
    (!name.is_empty() && declared).then(|| normalise(name))
}

/// PEP 503 normalisation: case and separators do not matter.
fn normalise(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}

/// pom.xml `<groupId>`/`<artifactId>` pairs and Gradle `group:artifact:version` strings.
fn maven<'a>(lines: impl Iterator<Item = (u32, &'a str)>) -> Vec<(u32, String)> {
    let tag = |line: &str, name: &str| {
        let open = format!("<{name}>");
        let close = format!("</{name}>");
        let start = line.find(&open)? + open.len();
        let end = line[start..].find(&close)? + start;
        Some(line[start..end].trim().to_string())
    };
    let mut found = Vec::new();
    let mut group: Option<String> = None;
    for (n, line) in lines {
        if let Some(g) = tag(line, "groupId") {
            group = Some(g);
        }
        if let (Some(g), Some(artifact)) = (&group, tag(line, "artifactId")) {
            found.push((n, format!("{g}:{artifact}")));
            group = None;
            continue;
        }
        // Gradle: implementation("group:artifact:1.0") or implementation 'group:artifact:1.0'
        let (strings, _) = quoted(line);
        for coordinate in strings {
            let parts: Vec<&str> = coordinate.split(':').collect();
            if parts.len() >= 2 && parts[..2].iter().all(|p| !p.is_empty() && !p.contains(' ')) {
                found.push((n, format!("{}:{}", parts[0], parts[1])));
            }
        }
    }
    found
}

/// `<PackageReference Include="Name" ...>`, `<PackageVersion Include=...>` and
/// packages.config `<package id="Name" ...>`.
fn nuget(line: &str) -> Option<String> {
    let attribute = if line.contains("<PackageReference") || line.contains("<PackageVersion") {
        "Include=\""
    } else if line.contains("<package ") {
        "id=\""
    } else {
        return None;
    };
    let start = line.find(attribute)? + attribute.len();
    let end = line[start..].find('"')? + start;
    Some(line[start..end].to_string())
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
    fn package_json_outside_dependencies_is_not_a_dependency() {
        let text = "{\n  \"scripts\": {\n    \"elliptic\": \"node gen.js\"\n  }\n}\n";
        assert!(scan("package.json", text).is_empty());
    }

    #[test]
    fn python_manifests() {
        assert_eq!(
            algorithms("requirements.txt", "requests==2.32\nrsa>=4.9\nPyNaCl\n# ecdsa\n"),
            ["RSA", "X25519/Ed25519"]
        );
        assert_eq!(algorithms("requirements-dev.txt", "ecdsa[gmpy2]==0.19\n"), ["ECDSA"]);
        assert_eq!(
            algorithms(
                "pyproject.toml",
                "[project]\ndependencies = [\n  \"ecdsa[gmpy2]>=0.19\",\n  \"rsa-tools\",\n]\n"
            ),
            ["ECDSA"]
        );
        assert_eq!(algorithms("pyproject.toml", "[project]\ndependencies = [\"rsa>=4\", \"httpx\"]\n"), ["RSA"]);
        assert_eq!(
            algorithms("pyproject.toml", "[tool.poetry.dependencies]\npython = \"^3.12\"\nPyNaCl = \"^1.5\"\n"),
            ["X25519/Ed25519"]
        );
        assert_eq!(
            algorithms("Pipfile", "[packages]\necdsa = \"*\"\n\n[requires]\npython_version = \"3.12\"\n"),
            ["ECDSA"]
        );
    }

    #[test]
    fn python_settings_are_not_dependencies() {
        // A tool setting or an extra named after a library is not a dependency on it.
        let text = "[tool.ruff]\nrsa = true\n\n[project.optional-dependencies]\nsigning = [\"requests\"]\n";
        assert!(scan("pyproject.toml", text).is_empty());
    }

    #[test]
    fn go_and_cargo_manifests() {
        assert_eq!(
            algorithms("go.mod", "require (\n\tgithub.com/cloudflare/circl v1.6.1\n\tgolang.org/x/crypto v0.40.0\n)\n"),
            ["ML-KEM/ML-DSA"]
        );
        assert_eq!(algorithms("go.mod", "require filippo.io/edwards25519 v1.1.0 // indirect\n"), ["Ed25519"]);
        assert!(algorithms("go.mod", "replace (\n\tfilippo.io/edwards25519 v1.1.0 => ../ed\n)\n").is_empty());
        assert_eq!(
            algorithms(
                "Cargo.toml",
                "[dependencies]\nrsa = \"0.9\"\nserde = \"1\"\nx25519-dalek = { version = \"2\" }\n"
            ),
            ["RSA", "X25519"]
        );
    }

    #[test]
    fn cargo_reads_only_dependency_tables() {
        let text = "[package]\nname = \"x\"\n\n[features]\necdsa = []\nrsa = [\"dep:rsa\"]\n\n[target.'cfg(unix)'.dependencies]\np256 = \"0.13\"\n\n[dependencies.ed25519-dalek]\nversion = \"2\"\n";
        let found = scan("Cargo.toml", text);
        let got: Vec<_> = found.iter().map(|o| (o.line, o.algorithm.as_str())).collect();
        assert_eq!(got, [(Some(9), "ECC P-256"), (Some(11), "Ed25519")]);
    }

    #[test]
    fn maven_gradle_and_nuget() {
        let pom =
            "<dependency>\n  <groupId>net.i2p.crypto</groupId>\n  <artifactId>eddsa</artifactId>\n</dependency>\n";
        assert_eq!(scan("pom.xml", pom)[0].line, Some(3));
        assert_eq!(
            algorithms("build.gradle.kts", "implementation(\"org.web3j:crypto:4.12.0\")\n"),
            ["ECDSA secp256k1"]
        );
        assert_eq!(
            algorithms("App.csproj", "<PackageReference Include=\"NSec.Cryptography\" Version=\"24.4.0\" />\n"),
            ["X25519/Ed25519"]
        );
        assert_eq!(
            algorithms("packages.config", "<package id=\"Secp256k1.Net\" version=\"1.0\" />\n"),
            ["ECDSA secp256k1"]
        );
    }

    #[test]
    fn other_files_are_ignored() {
        assert!(!applies("package-lock.json"));
        assert!(scan("README.md", "rsa").is_empty());
    }
}
