//! Scans the sample tree in `tests/fixtures/sample` end to end.

use std::path::Path;

use y2q::files;
use y2q::model::Urgency::{self, Now, Ok as Fine, Plan};

#[test]
fn inventory_of_the_sample_tree() {
    let facts = files::scan(Path::new("tests/fixtures/sample")).unwrap();
    let got: Vec<(&str, Option<u32>, &str, Urgency)> =
        facts.occurrences.iter().map(|o| (o.path.as_str(), o.line, o.algorithm.as_str(), o.urgency)).collect();

    let expected = [
        // Keys and certificates, in every container format y2q reads.
        ("keys/rsa2048.pem", Some(1), "RSA-2048", Plan),
        ("keys/rsa1024.pem", Some(1), "RSA-1024", Now),
        ("keys/rsa3072-pkcs8.pem", Some(1), "RSA-3072", Plan),
        ("keys/ec-p256.pem", Some(1), "ECDSA P-256", Plan),
        ("keys/ec-p384-pkcs8.pem", Some(1), "ECDSA P-384", Plan),
        ("keys/ec-p256-public.pem", Some(1), "ECDSA P-256", Plan),
        ("keys/ed25519-pkcs8.pem", Some(1), "Ed25519", Plan),
        ("keys/mldsa65-pkcs8.pem", Some(1), "ML-DSA-65", Fine),
        ("keys/id_rsa", Some(1), "RSA-2048", Plan),
        ("keys/id_ed25519", Some(1), "Ed25519", Plan),
        ("keys/id_rsa.pub", Some(1), "RSA-2048", Plan),
        ("keys/authorized_keys", Some(2), "Ed25519", Plan),
        ("keys/cert-rsa.pem", Some(1), "RSA-2048", Plan),
        ("keys/cert-rsa.der", None, "RSA-2048", Plan),
        ("keys/cert-mldsa.pem", Some(1), "ML-DSA-65", Fine),
        ("keys/request.csr", Some(1), "RSA-2048", Plan),
        // Encrypted, so the algorithm cannot be read: recorded, not judged.
        ("keys/encrypted-pkcs8.pem", Some(1), "unknown (encrypted)", Fine),
        // Server configuration.
        ("deploy/ssh/sshd_config", Some(3), "classical key exchange", Now),
        ("deploy/nginx/site.conf", Some(3), "TLS 1.3 not enabled", Now),
        ("deploy/nginx/site.conf", Some(4), "classical key exchange", Now),
        ("deploy/nginx/modern.conf", Some(4), "hybrid key exchange", Fine),
        // Source code.
        ("app/session.py", Some(5), "RSA", Plan),
        ("app/session.py", Some(9), "ECDH", Now),
        ("app/session.py", Some(13), "RSA-OAEP", Now),
        ("app/session.py", Some(17), "RSA (JWT)", Plan),
        ("app/crypto.ts", Some(4), "ECDH", Now),
        ("app/crypto.ts", Some(7), "RSA", Now),
        ("app/main.go", Some(13), "ECDSA", Plan),
        ("app/main.go", Some(14), "ML-KEM", Fine),
        ("app/main.go", Some(15), "TLS 1.3 turned off", Now),
        ("app/Crypto.java", Some(9), "Diffie-Hellman", Now),
        // A comment that plans ML-KEM does not make the X25519 below a hybrid.
        ("app/kex.rs", Some(6), "X25519", Now),
        // The classical half of a hybrid is not an emergency.
        ("app/hybrid.py", Some(6), "X25519", Plan),
        // Dependency manifests.
        ("app/package.json", Some(4), "RSA", Plan),
        ("app/requirements.txt", Some(2), "ECDSA", Plan),
    ];
    for item in expected {
        assert!(got.contains(&item), "missing {item:?}");
    }

    // Comment lines, symmetric ciphers, vendored code, `ssl_ecdh_curve auto`
    // and a line marked y2q:ignore add nothing.
    assert_eq!((facts.count(Now), facts.count(Plan), facts.count(Fine)), (11, 23, 5), "{got:#?}");
    assert!(got.iter().all(|(path, ..)| *path != "deploy/nginx/defaults.conf" && *path != "app/legacy.py"));
    assert_eq!(facts.suppressed, 1);
    assert_eq!(facts.files_skipped, 0);

    // Test code is reported but kept out of the counts.
    let in_tests: Vec<&str> = facts.occurrences.iter().filter(|o| o.in_tests).map(|o| o.path.as_str()).collect();
    assert_eq!(in_tests, ["app/tests/test_keys.py"]);
    assert!(got.iter().all(|(path, ..)| !path.contains("node_modules")));
}

#[test]
fn a_single_file_can_be_scanned() {
    let facts = files::scan(Path::new("tests/fixtures/sample/keys/rsa1024.pem")).unwrap();
    assert_eq!(facts.files_scanned, 1);
    assert_eq!(facts.occurrences.len(), 1);
    assert_eq!(facts.occurrences[0].urgency, Now);
}

#[test]
fn a_missing_path_is_an_error() {
    assert!(files::scan(Path::new("tests/fixtures/does-not-exist")).is_err());
}

#[test]
fn sarif_and_cbom_carry_what_the_report_counts() {
    use y2q::model::{Protocol, Report, TargetReport};

    let root = "tests/fixtures/sample";
    let facts = files::scan(Path::new(root)).unwrap();
    let counted = facts.count(Now) + facts.count(Plan);
    let mut target = TargetReport::failed(root.into(), Protocol::Files, String::new());
    target.error = None;
    target.files = Some(facts);
    let report = Report::new(vec![target]);

    let sarif: serde_json::Value = serde_json::from_str(&y2q::sarif::sarif(&report)).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), counted);
    let uris: Vec<&str> = results
        .iter()
        .map(|r| r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].as_str().unwrap())
        .collect();
    assert!(uris.contains(&"tests/fixtures/sample/deploy/ssh/sshd_config"), "{uris:?}");
    assert!(uris.iter().all(|uri| !uri.contains("test_keys.py")));

    let cbom: serde_json::Value = serde_json::from_str(&y2q::cbom::cbom(&report)).unwrap();
    let rsa = cbom["components"].as_array().unwrap().iter().find(|c| c["name"] == "RSA-2048").unwrap();
    assert_eq!(rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 0);
    assert_eq!(rsa["evidence"]["occurrences"].as_array().unwrap().len(), 7);
}
