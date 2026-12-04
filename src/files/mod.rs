//! Takes inventory of the cryptography in a file or directory: keys and
//! certificates, server configuration, source code and dependency manifests.

mod code;
mod config;
mod deps;
mod keys;

use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use ignore::WalkBuilder;

use crate::catalog::Quantum;
use crate::model::{FileFacts, Occurrence, Urgency, Usage};

/// Larger files are generated or binary far more often than they are source.
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_EVIDENCE_CHARS: usize = 140;
/// Written on a line, or on the line above it, to leave that line out.
const IGNORE_MARKER: &str = "y2q:ignore";

/// Directories that hold other people's code or build output. Version control
/// ignore files are honoured as well.
const SKIPPED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "vendor",
    "third_party",
    "third-party",
    "thirdparty",
    "3rdparty",
    "deps",
    "flow-typed",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".tox",
    ".gradle",
    ".terraform",
    "Pods",
];
const DER_EXTENSIONS: &[&str] = &["der", "cer", "crt"];
/// Words that mark a directory as holding tests, documentation or examples
/// rather than code that runs in production: `integration-tests`, `javaRestTest`.
const TEST_DIR_WORDS: &[&str] = &[
    "test",
    "tests",
    "testing",
    "testdata",
    "testutil",
    "testutils",
    "fixture",
    "fixtures",
    "mock",
    "mocks",
    "e2e",
    "example",
    "examples",
    "sample",
    "samples",
    "demo",
    "demos",
    "benchmark",
    "benchmarks",
    "bench",
    "fuzz",
    "fuzzing",
];
/// Names that mean the same only as the whole directory name: `openapi-spec` is not a test.
const TEST_DIR_NAMES: &[&str] = &["spec", "specs", "doc", "docs", "documentation"];
/// Words that mark a single file the same way: `test-server.key`, `KeyTest.java`, `config.example.yaml`.
const TEST_FILE_WORDS: &[&str] = &[
    "test",
    "tests",
    "mock",
    "mocks",
    "example",
    "examples",
    "sample",
    "samples",
    "demo",
    "fixture",
    "fixtures",
    "benchmark",
    "bench",
];

/// What became of one file.
enum Outcome {
    /// Read; the occurrences found and how many `y2q:ignore` left out.
    Read { occurrences: Vec<Occurrence>, suppressed: usize },
    /// A binary file y2q has nothing to say about: an image, an archive.
    Binary,
    /// Too large, or could not be read.
    Skipped,
}

pub fn scan(root: &Path) -> io::Result<FileFacts> {
    std::fs::metadata(root)?;
    let mut walk_errors = 0;
    let paths: Vec<PathBuf> = WalkBuilder::new(root)
        .hidden(false)
        // The same directory must give the same inventory on every machine.
        .git_global(false)
        .filter_entry(|entry| {
            !(entry.file_type().is_some_and(|t| t.is_dir())
                && entry.file_name().to_str().is_some_and(|name| SKIPPED_DIRS.contains(&name)))
        })
        .build()
        .filter_map(|entry| entry.inspect_err(|_| walk_errors += 1).ok())
        .filter(|entry| entry.file_type().is_some_and(|t| t.is_file()))
        .map(|entry| entry.into_path())
        .collect();

    let workers = std::thread::available_parallelism().map_or(4, |n| n.get());
    let outcomes = crate::pool::map(&paths, workers, |path| {
        let relative = path.strip_prefix(root).ok().filter(|p| !p.as_os_str().is_empty()).unwrap_or(path);
        scan_file(path, relative)
    });

    let mut facts = FileFacts { files_skipped: walk_errors, ..FileFacts::default() };
    for (path, outcome) in paths.iter().zip(outcomes) {
        match outcome {
            Outcome::Read { mut occurrences, suppressed } => {
                facts.files_scanned += 1;
                facts.suppressed += suppressed;
                let shown = display_path(root, path);
                let in_tests = is_test_path(path.strip_prefix(root).unwrap_or(path));
                for occurrence in &mut occurrences {
                    occurrence.path = shown.clone();
                    occurrence.in_tests = in_tests;
                }
                facts.occurrences.append(&mut occurrences);
            }
            Outcome::Binary => {}
            Outcome::Skipped => facts.files_skipped += 1,
        }
    }
    facts
        .occurrences
        .sort_by(|a, b| (a.in_tests, a.urgency, &a.path, a.line).cmp(&(b.in_tests, b.urgency, &b.path, b.line)));
    Ok(facts)
}

/// `relative` is the path below the scanned root, which is what decides
/// whether a file looks like server configuration.
fn scan_file(path: &Path, relative: &Path) -> Outcome {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else { return Outcome::Skipped };
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();

    let Ok(mut file) = std::fs::File::open(path) else { return Outcome::Skipped };
    if !file.metadata().is_ok_and(|m| m.len() <= MAX_FILE_BYTES) {
        return Outcome::Skipped;
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return Outcome::Skipped;
    }

    let text = match decode(&bytes) {
        Some(text) => text,
        None => {
            let found = if DER_EXTENSIONS.contains(&extension.as_str()) {
                keys::der_certificate(&bytes).into_iter().collect()
            } else {
                keys::keystore(&extension, &bytes)
            };
            return if found.is_empty() {
                Outcome::Binary
            } else {
                Outcome::Read { occurrences: found, suppressed: 0 }
            };
        }
    };

    let mut found = keys::scan(&text);
    if config::applies(relative) {
        found.extend(config::scan(&text));
    }
    // Type declaration files describe an API; they do not use it.
    if code::applies(&extension) && !name.ends_with(".d.ts") {
        found.extend(code::scan(&extension, &text));
    }
    if deps::applies(name) {
        found.extend(deps::scan(name, &text));
    }
    let (occurrences, suppressed) = drop_ignored(found, &text);
    Outcome::Read { occurrences, suppressed }
}

/// The file as text: UTF-8, or UTF-16 with a byte order mark, as Windows
/// tools write configuration. `None` for binary files.
fn decode(bytes: &[u8]) -> Option<String> {
    let utf16 = |chunk: &[u8], little: bool| {
        let pair = [chunk[0], chunk[1]];
        if little { u16::from_le_bytes(pair) } else { u16::from_be_bytes(pair) }
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] | [0xFE, 0xFF, rest @ ..] => {
            let little = bytes[0] == 0xFF;
            let units: Vec<u16> = rest.chunks_exact(2).map(|c| utf16(c, little)).collect();
            Some(String::from_utf16_lossy(&units))
        }
        _ if bytes.iter().take(4096).any(|&b| b == 0) => None,
        _ => Some(String::from_utf8_lossy(bytes).into_owned()),
    }
}

/// Leaves out occurrences on a line that says `y2q:ignore`, or right below one.
fn drop_ignored(occurrences: Vec<Occurrence>, text: &str) -> (Vec<Occurrence>, usize) {
    if !text.contains(IGNORE_MARKER) {
        return (occurrences, 0);
    }
    let marked: Vec<u32> =
        text.lines().enumerate().filter(|(_, line)| line.contains(IGNORE_MARKER)).map(|(i, _)| i as u32 + 1).collect();
    let before = occurrences.len();
    let kept: Vec<Occurrence> = occurrences
        .into_iter()
        .filter(|o| !o.line.is_some_and(|line| marked.contains(&line) || marked.contains(&line.saturating_sub(1))))
        .collect();
    let suppressed = before - kept.len();
    (kept, suppressed)
}

/// Where the occurrence is, below the scanned root and with forward slashes.
/// A file scanned on its own keeps the path it was given, without `./`.
fn display_path(root: &Path, path: &Path) -> String {
    let relative = path.strip_prefix(root).ok().filter(|p| !p.as_os_str().is_empty()).unwrap_or(path);
    let parts: Vec<String> = relative
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.join("/").replace('\\', "/")
}

/// True for paths that hold tests, documentation or examples. `relative` is
/// the path below the scanned root, so scanning a test directory on purpose
/// still counts what is in it.
fn is_test_path(relative: &Path) -> bool {
    let name = relative.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
    let lower = stem.to_ascii_lowercase();
    let test_file = words(stem).iter().any(|word| TEST_FILE_WORDS.contains(&word.as_str()))
        || lower == "conftest"
        || lower.ends_with(".spec")
        || lower.ends_with("_spec")
        // Java integration tests: `OrderServiceIT.java`.
        || stem.strip_suffix("IT").is_some_and(|rest| rest.ends_with(|c: char| c.is_ascii_lowercase()));
    let test_dir = relative.parent().is_some_and(|dir| {
        dir.components().filter_map(|c| c.as_os_str().to_str()).any(|component| {
            TEST_DIR_NAMES.contains(&component.to_ascii_lowercase().as_str())
                || words(component).iter().any(|word| TEST_DIR_WORDS.contains(&word.as_str()))
        })
    });
    test_file || test_dir
}

/// Splits a file or directory name into lower-case words at punctuation and
/// at camel-case boundaries: `javaRestTest` is java, rest, test.
fn words(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut previous_lower = false;
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() {
            words.push(String::new());
        } else {
            if c.is_ascii_uppercase() && previous_lower {
                words.push(String::new());
            }
            words.last_mut().expect("starts with one word").push(c.to_ascii_lowercase());
        }
        previous_lower = c.is_ascii_lowercase();
    }
    words.retain(|word| !word.is_empty());
    words
}

/// Key exchange and encryption protect secrecy, so traffic or data recorded
/// today is exposed later. Everything else can only be attacked at the time.
pub(crate) fn urgency(usage: Usage, quantum: Quantum, weak: bool) -> Urgency {
    match (weak, quantum, usage) {
        (true, _, _) => Urgency::Now,
        (false, Quantum::Vulnerable, Usage::KeyExchange | Usage::Encryption | Usage::Configuration) => Urgency::Now,
        (false, Quantum::Vulnerable, _) => Urgency::Plan,
        (false, _, _) => Urgency::Ok,
    }
}

pub(crate) fn clip(line: &str) -> String {
    crate::text::clip(line, MAX_EVIDENCE_CHARS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urgency_follows_what_the_algorithm_protects() {
        assert_eq!(urgency(Usage::KeyExchange, Quantum::Vulnerable, false), Urgency::Now);
        assert_eq!(urgency(Usage::Encryption, Quantum::Vulnerable, false), Urgency::Now);
        assert_eq!(urgency(Usage::Signature, Quantum::Vulnerable, false), Urgency::Plan);
        assert_eq!(urgency(Usage::StoredKey, Quantum::Vulnerable, true), Urgency::Now);
        assert_eq!(urgency(Usage::KeyExchange, Quantum::PostQuantum, false), Urgency::Ok);
        assert_eq!(urgency(Usage::StoredKey, Quantum::Unknown, false), Urgency::Ok);
    }

    #[test]
    fn recognises_test_documentation_and_example_paths() {
        for path in [
            "tests/keys/a.pem",
            "pkg/tls/handshake_test.go",
            "src/crypto/acvp_fips140v1.28_test.go",
            "src/test_kex.py",
            "web/src/auth.spec.ts",
            "docs/guide.conf",
            "src/test/resources/rsa.key",
            "core/src/KeyTest.java",
            "core/src/OrderServiceIT.java",
            "x-pack/plugin/src/javaRestTest/resources/ssl/ca.crt",
            "smoke/spring-boot-smoke-tests/saml/privatekey.txt",
            "src/main/resources/test-server.key",
            "benchmark/crypto/ecdh.js",
            "config.example.yaml",
        ] {
            assert!(is_test_path(Path::new(path)), "{path}");
        }
        for path in [
            "src/kex.py",
            "pkg/tls/handshake.go",
            "contest/latest.py",
            "attestation/verify.go",
            "deploy/nginx/site.conf",
            "api/openapi-spec/tls.go",
            "src/main/java/Audit.java",
            "src/protest/greatest.rb",
        ] {
            assert!(!is_test_path(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn paths_are_shown_relative_to_the_scanned_root() {
        assert_eq!(display_path(Path::new("repo"), Path::new("repo/src/a.py")), "src/a.py");
        assert_eq!(display_path(Path::new("repo/key.pem"), Path::new("repo/key.pem")), "repo/key.pem");
        assert_eq!(display_path(Path::new("./key.pem"), Path::new("./key.pem")), "key.pem");
    }

    #[test]
    fn reads_utf16_and_skips_binary() {
        let utf16: Vec<u8> =
            [0xFF, 0xFE].into_iter().chain("KexAlgorithms x".encode_utf16().flat_map(u16::to_le_bytes)).collect();
        assert_eq!(decode(&utf16).as_deref(), Some("KexAlgorithms x"));
        assert_eq!(decode(b"plain"), Some("plain".into()));
        assert_eq!(decode(b"\x89PNG\0\0"), None);
    }

    #[test]
    fn y2q_ignore_covers_its_line_and_the_next() {
        let text = "a = 1\n# y2q:ignore legacy peer\nk = rsa.generate_private_key(65537, 2048)\nk2 = rsa.generate_private_key(65537, 2048)\n";
        let found = code::scan("py", text);
        assert_eq!(found.len(), 2);
        let (kept, suppressed) = drop_ignored(found, text);
        assert_eq!((kept.len(), suppressed), (1, 1));
        assert_eq!(kept[0].line, Some(4));
    }
}
