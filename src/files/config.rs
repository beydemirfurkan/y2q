//! Checks server configuration files for settings that rule out post-quantum
//! key exchange: OpenSSH, nginx, Apache httpd and HAProxy.

use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use crate::catalog::{self, Quantum};
use crate::model::{Confidence, Occurrence, Urgency, Usage};

const CONFIG_NAMES: &[&str] = &["sshd_config", "ssh_config", "nginx.conf", "httpd.conf", "apache2.conf", "haproxy.cfg"];
const CONFIG_EXTENSIONS: &[&str] = &["conf", "cfg", "cnf", "nginx", "vhost", "j2", "tmpl", "tpl", "template"];
const CONFIG_DIRS: &[&str] = &[
    "nginx",
    "apache2",
    "httpd",
    "haproxy",
    "sites-available",
    "sites-enabled",
    "conf.d",
    "sshd_config.d",
    "ssh_config.d",
];

/// True when a path looks like a server configuration file. `path` is below
/// the scanned root, so the directories above it do not count.
pub fn applies(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    CONFIG_NAMES.contains(&name)
        || CONFIG_EXTENSIONS.contains(&extension)
        || path.parent().is_some_and(|dir| {
            dir.components().any(|c| c.as_os_str().to_str().is_some_and(|c| CONFIG_DIRS.contains(&c)))
        })
}

struct Directive {
    rule: &'static str,
    regex: Regex,
    check: fn(&str) -> Verdict,
}

enum Verdict {
    /// The setting leaves post-quantum key exchange out.
    Blocks { what: &'static str, fix: &'static str },
    /// The setting names a post-quantum method.
    Enables,
    /// The setting has no bearing on post-quantum key exchange.
    Neutral,
}

const SSH_FIX: &str = "Put mlkem768x25519-sha256 and sntrup761x25519-sha512 at the front of the list, or drop the line to use OpenSSH's defaults.";
const GROUPS_FIX: &str = "Put X25519MLKEM768 at the front of the list (it needs OpenSSL 3.5 or newer), or drop the setting to use the library's defaults.";
const TLS13_FIX: &str = "Enable TLS 1.3: post-quantum key exchange is not defined for older versions.";

fn directives() -> &'static [Directive] {
    static DIRECTIVES: OnceLock<Vec<Directive>> = OnceLock::new();
    DIRECTIVES.get_or_init(|| {
        let d = |rule: &'static str, pattern: &str, check: fn(&str) -> Verdict| Directive { rule, regex: Regex::new(pattern).unwrap(), check };
        vec![
            d("config.ssh.kex-algorithms", r"(?i)^\s*KexAlgorithms[\s=]+(\S+)", ssh_kex),
            d("config.nginx.ssl-ecdh-curve", r"^\s*ssl_ecdh_curve\s+([^;]+);", tls_groups),
            d("config.nginx.ssl-protocols", r"^\s*ssl_protocols\s+([^;]+);", tls_protocol_list),
            d("config.apache.groups", r"(?i)^\s*SSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+(\S+)", tls_groups),
            d("config.apache.ssl-protocol", r"(?i)^\s*SSLProtocol\s+(.+)$", apache_protocol),
            d("config.haproxy.curves", r"^\s*ssl-default-(?:bind|server)-curves\s+(\S+)", tls_groups),
            d("config.haproxy.bind-curves", r"^\s*(?:bind|server)\s.*\scurves\s+(\S+)", tls_groups),
            d("config.haproxy.no-tls13", r"^\s*(?:bind\s|server\s|ssl-default-(?:bind|server)-options\s).*(no-tlsv13|ssl-max-ver\s+TLSv1\.[012])", |_| {
                Verdict::Blocks { what: "TLS 1.3 turned off", fix: TLS13_FIX }
            }),
        ]
    })
}

pub fn scan(text: &str) -> Vec<Occurrence> {
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        for directive in directives() {
            let Some(captures) = directive.regex.captures(line) else { continue };
            let (quantum, urgency, algorithm, fix) = match (directive.check)(captures[1].trim()) {
                Verdict::Blocks { what, fix } => (Quantum::Vulnerable, Urgency::Now, what, Some(fix.to_string())),
                Verdict::Enables => (Quantum::Hybrid, Urgency::Ok, "hybrid key exchange", None),
                Verdict::Neutral => continue,
            };
            found.push(Occurrence {
                rule: directive.rule.to_string(),
                usage: Usage::Configuration,
                algorithm: algorithm.to_string(),
                quantum,
                urgency,
                confidence: Confidence::High,
                path: String::new(),
                in_tests: false,
                line: Some(index as u32 + 1),
                evidence: super::clip(line.trim()),
                fix,
            });
        }
    }
    found
}

fn is_pq(name: &str) -> bool {
    catalog::mentions_post_quantum_kem(name)
}

/// `KexAlgorithms` takes a list, or a list prefixed with `+` (append), `-`
/// (remove) or `^` (move to the front) that edits OpenSSH's defaults.
fn ssh_kex(value: &str) -> Verdict {
    let blocks = Verdict::Blocks { what: "classical key exchange", fix: SSH_FIX };
    match value.chars().next() {
        Some('+' | '^') => Verdict::Neutral,
        Some('-') if value[1..].split(',').any(|pattern| is_pq(pattern) || pattern == "*") => blocks,
        Some('-') => Verdict::Neutral,
        _ if value.split(',').any(is_pq) => Verdict::Enables,
        _ => blocks,
    }
}

fn tls_groups(value: &str) -> Verdict {
    // Template placeholders cannot be judged, and nginx's `auto` is the
    // library's default list, which has X25519MLKEM768 from OpenSSL 3.5 on.
    if value.contains("{{") || value.contains("${") || value.eq_ignore_ascii_case("auto") {
        return Verdict::Neutral;
    }
    if value.split([':', ',']).any(is_pq) {
        Verdict::Enables
    } else {
        Verdict::Blocks { what: "classical key exchange", fix: GROUPS_FIX }
    }
}

fn tls_protocol_list(value: &str) -> Verdict {
    if value.contains("{{")
        || value.contains("${")
        || value.split_whitespace().any(|v| v.eq_ignore_ascii_case("TLSv1.3"))
    {
        Verdict::Neutral
    } else {
        Verdict::Blocks { what: "TLS 1.3 not enabled", fix: TLS13_FIX }
    }
}

/// Apache's `SSLProtocol` either lists versions or edits `all` with `+`/`-`.
fn apache_protocol(value: &str) -> Verdict {
    let tokens: Vec<String> = value.split_whitespace().map(str::to_ascii_lowercase).collect();
    let removed = tokens.iter().any(|t| t == "-tlsv1.3");
    let named = tokens.iter().any(|t| t == "tlsv1.3" || t == "+tlsv1.3");
    let all = tokens.iter().any(|t| t == "all" || t == "+all");
    if removed || !(named || all) {
        Verdict::Blocks { what: "TLS 1.3 not enabled", fix: TLS13_FIX }
    } else {
        Verdict::Neutral
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(text: &str) -> Vec<(String, Urgency)> {
        scan(text).into_iter().map(|o| (o.rule, o.urgency)).collect()
    }

    #[test]
    fn sshd_kex_lists() {
        assert_eq!(
            rules("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256"),
            [("config.ssh.kex-algorithms".into(), Urgency::Now)]
        );
        assert_eq!(
            rules("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256"),
            [("config.ssh.kex-algorithms".into(), Urgency::Ok)]
        );
        assert!(rules("KexAlgorithms +diffie-hellman-group14-sha256").is_empty());
        assert_eq!(rules("KexAlgorithms -sntrup761x25519-sha512*").len(), 1);
        assert!(rules("KexAlgorithms -diffie-hellman-group1-sha1").is_empty());
        assert!(rules("# KexAlgorithms curve25519-sha256").is_empty());
    }

    #[test]
    fn nginx_directives() {
        assert_eq!(
            rules("  ssl_ecdh_curve X25519:prime256v1;"),
            [("config.nginx.ssl-ecdh-curve".into(), Urgency::Now)]
        );
        assert_eq!(
            rules("ssl_ecdh_curve X25519MLKEM768:X25519;"),
            [("config.nginx.ssl-ecdh-curve".into(), Urgency::Ok)]
        );
        assert_eq!(rules("ssl_protocols TLSv1.2;"), [("config.nginx.ssl-protocols".into(), Urgency::Now)]);
        assert!(rules("ssl_protocols TLSv1.2 TLSv1.3;").is_empty());
        assert!(rules("ssl_ecdh_curve {{ curves }};").is_empty());
        assert!(rules("  ssl_ecdh_curve auto;").is_empty());
    }

    #[test]
    fn apache_directives() {
        assert_eq!(rules("SSLProtocol -all +TLSv1.2"), [("config.apache.ssl-protocol".into(), Urgency::Now)]);
        assert_eq!(rules("SSLProtocol all -TLSv1.3"), [("config.apache.ssl-protocol".into(), Urgency::Now)]);
        assert!(rules("SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1").is_empty());
        assert_eq!(rules("SSLOpenSSLConfCmd Groups X25519:secp384r1"), [("config.apache.groups".into(), Urgency::Now)]);
    }

    #[test]
    fn haproxy_directives() {
        assert_eq!(rules("    ssl-default-bind-curves X25519:P-256"), [("config.haproxy.curves".into(), Urgency::Now)]);
        assert_eq!(
            rules("    bind :443 ssl crt /etc/cert.pem curves X25519MLKEM768:X25519"),
            [("config.haproxy.bind-curves".into(), Urgency::Ok)]
        );
        assert_eq!(
            rules("    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tlsv13"),
            [("config.haproxy.no-tls13".into(), Urgency::Now)]
        );
    }

    #[test]
    fn recognises_configuration_paths() {
        assert!(applies(Path::new("etc/ssh/sshd_config")));
        assert!(applies(Path::new("deploy/nginx/site")));
        assert!(applies(Path::new("roles/web/templates/vhost.conf.j2")));
        assert!(!applies(Path::new("src/main.rs")));
        // Only the path below the scanned root counts.
        assert!(!applies(Path::new("src/ngx_event.c")));
    }
}
