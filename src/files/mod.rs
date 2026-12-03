//! Takes inventory of the cryptography in a file or directory: keys and
//! certificates, server configuration, source code and dependency manifests.

mod code;
mod config;
mod deps;
mod keys;

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use ignore::WalkBuilder;

use crate::catalog::Quantum;
use crate::model::{FileFacts, Occurrence, Urgency, Usage};

/// Larger files are generated or binary far more often than they are source.
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_EVIDENCE_CHARS: usize = 140;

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

pub fn scan(root: &Path) -> io::Result<FileFacts> {
    std::fs::metadata(root)?;
    let paths: Vec<PathBuf> = WalkBuilder::new(root)
        .hidden(false)
        // The same directory must give the same inventory on every machine.
        .git_global(false)
        .filter_entry(|entry| !entry.file_name().to_str().is_some_and(|name| SKIPPED_DIRS.contains(&name)))
        .build()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_some_and(|t| t.is_file()))
        .map(|entry| entry.into_path())
        .collect();

    let next = AtomicUsize::new(0);
    let scanned = AtomicUsize::new(0);
    let found = Mutex::new(Vec::new());
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get()).min(paths.len().max(1));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                while let Some(path) = paths.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let Some(mut occurrences) = scan_file(path) else { continue };
                    scanned.fetch_add(1, Ordering::Relaxed);
                    if occurrences.is_empty() {
                        continue;
                    }
                    let shown = display_path(root, path);
                    let in_tests = is_test_path(path.strip_prefix(root).unwrap_or(path));
                    for occurrence in &mut occurrences {
                        occurrence.path = shown.clone();
                        occurrence.in_tests = in_tests;
                    }
                    found.lock().unwrap().append(&mut occurrences);
                }
            });
        }
    });

    let mut occurrences = found.into_inner().unwrap();
    occurrences.sort_by(|a, b| (a.in_tests, a.urgency, &a.path, a.line).cmp(&(b.in_tests, b.urgency, &b.path, b.line)));
    Ok(FileFacts { files_scanned: scanned.into_inner(), occurrences, baselined: 0 })
}

/// `None` when the file was not read: too large, unreadable, or binary.
fn scan_file(path: &Path) -> Option<Vec<Occurrence>> {
    let name = path.file_name()?.to_str()?;
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();

    let mut file = std::fs::File::open(path).ok()?;
    if file.metadata().ok()?.len() > MAX_FILE_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;

    if bytes.iter().take(4096).any(|&b| b == 0) {
        let der = DER_EXTENSIONS.contains(&extension.as_str()).then(|| keys::der_certificate(&bytes)).flatten();
        return der.map(|certificate| vec![certificate]);
    }
    let text = String::from_utf8_lossy(&bytes);

    let mut found = keys::scan(&text);
    if config::applies(path) {
        found.extend(config::scan(&text));
    }
    // Type declaration files describe an API; they do not use it.
    if code::applies(&extension) && !name.ends_with(".d.ts") {
        found.extend(code::scan(&extension, &text));
    }
    if deps::applies(name) {
        found.extend(deps::scan(name, &text));
    }
    Some(found)
}

fn display_path(root: &Path, path: &Path) -> String {
    let relative = path.strip_prefix(root).ok().filter(|p| !p.as_os_str().is_empty()).unwrap_or(path);
    relative.to_string_lossy().replace('\\', "/")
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
    if line.chars().count() <= MAX_EVIDENCE_CHARS {
        return line.to_string();
    }
    let mut clipped: String = line.chars().take(MAX_EVIDENCE_CHARS - 3).collect();
    clipped.push_str("...");
    clipped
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
    }
}
