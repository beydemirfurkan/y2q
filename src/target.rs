//! Turns what the user typed into something to scan: a network endpoint or
//! a path on disk.

use std::path::{Path, PathBuf};

use crate::model::Protocol;
use crate::probe::Starttls;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Endpoint(Endpoint),
    Path(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub protocol: Protocol,
    /// For TLS behind a plain-text upgrade: SMTP, IMAP, POP3, LDAP, PostgreSQL, XMPP, FTP.
    pub starttls: Option<Starttls>,
    /// TLS server name to send instead of `host`, as given with `--sni`.
    pub server_name: Option<String>,
}

impl Target {
    /// Accepts a file or directory (`.`, `./src`, `/etc/ssh`, anything that
    /// exists on disk) or an endpoint: `example.com`, `example.com:8443`,
    /// `https://example.com/path`, `ssh://host`, `host:22`, `[::1]:443`,
    /// `smtp://mx.example.com`, `imaps://mail.example.com`.
    pub fn parse(input: &str) -> Result<Target, String> {
        let s = input.trim();
        if s.is_empty() {
            return Err("empty target".into());
        }
        if looks_like_path(s) {
            let path = match s.strip_prefix("~/") {
                Some(rest) => std::env::home_dir().map_or_else(|| PathBuf::from(s), |home| home.join(rest)),
                None => PathBuf::from(s),
            };
            return if path.exists() { Ok(Target::Path(path)) } else { Err(format!("no such file or directory: {s}")) };
        }
        Endpoint::parse(s).map(Target::Endpoint)
    }
}

impl Endpoint {
    fn parse(s: &str) -> Result<Endpoint, String> {
        let (scheme, rest) = match s.split_once("://") {
            Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
            None => (None, s),
        };
        // Implicit TLS on the protocol's own port, or TLS after STARTTLS.
        let (mut protocol, mut starttls, scheme_port) = match scheme.as_deref() {
            None => (None, None, None),
            Some("https" | "tls") => (Some(Protocol::Tls), None, None),
            Some("ssh") => (Some(Protocol::Ssh), None, None),
            Some("smtps") => (Some(Protocol::Tls), None, Some(465)),
            Some("imaps") => (Some(Protocol::Tls), None, Some(993)),
            Some("pop3s") => (Some(Protocol::Tls), None, Some(995)),
            Some("ldaps") => (Some(Protocol::Tls), None, Some(636)),
            Some("ftps") => (Some(Protocol::Tls), None, Some(990)),
            Some(other) => match Starttls::from_scheme(other) {
                Some(upgrade) => (Some(Protocol::Tls), Some(upgrade), Some(upgrade.default_port())),
                None => return Err(format!("unsupported scheme '{other}://' in '{s}'")),
            },
        };

        // Drop any path, query or user part.
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);

        let (host, port) = split_host_port(authority).ok_or_else(|| format!("cannot read host and port from '{s}'"))?;
        if host.is_empty() {
            return Err(format!("no host in '{s}'"));
        }
        if protocol.is_none() {
            match port {
                Some(22) => protocol = Some(Protocol::Ssh),
                Some(port) => starttls = Starttls::from_port(port),
                None => {}
            }
        }
        let protocol = protocol.unwrap_or(Protocol::Tls);
        let port = port.or(scheme_port).unwrap_or(if protocol == Protocol::Ssh { 22 } else { 443 });
        Ok(Endpoint { host: host.to_string(), port, protocol, starttls, server_name: None })
    }

    pub fn display(&self) -> String {
        let address = if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        };
        match self.starttls {
            Some(upgrade) => format!("{}://{address}", upgrade.scheme()),
            None => address,
        }
    }
}

fn looks_like_path(s: &str) -> bool {
    s == "."
        || s == ".."
        || s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with('/')
        || s.starts_with("~/")
        || (!s.contains("://") && Path::new(s).exists())
}

fn split_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        return match after.strip_prefix(':') {
            Some(port) => Some((host, Some(port.parse().ok()?))),
            None if after.is_empty() => Some((host, None)),
            None => None,
        };
    }
    match authority.rsplit_once(':') {
        // More than one colon without brackets: a bare IPv6 address.
        Some((host, _)) if host.contains(':') => Some((authority, None)),
        Some((host, port)) => Some((host, Some(port.parse().ok()?))),
        None => Some((authority, None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(host: &str, port: u16, protocol: Protocol) -> Endpoint {
        Endpoint { host: host.into(), port, protocol, starttls: None, server_name: None }
    }

    fn t(host: &str, port: u16, protocol: Protocol) -> Result<Target, String> {
        Ok(Target::Endpoint(endpoint(host, port, protocol)))
    }

    fn upgraded(host: &str, port: u16, upgrade: Starttls) -> Result<Target, String> {
        Ok(Target::Endpoint(Endpoint { starttls: Some(upgrade), ..endpoint(host, port, Protocol::Tls) }))
    }

    #[test]
    fn parses_common_forms() {
        assert_eq!(Target::parse("example.com"), t("example.com", 443, Protocol::Tls));
        assert_eq!(Target::parse("example.com:8443"), t("example.com", 8443, Protocol::Tls));
        assert_eq!(Target::parse("https://example.com/a?b"), t("example.com", 443, Protocol::Tls));
        assert_eq!(Target::parse("ssh://git@example.com"), t("example.com", 22, Protocol::Ssh));
        assert_eq!(Target::parse("ssh://example.com:2222"), t("example.com", 2222, Protocol::Ssh));
        assert_eq!(Target::parse("example.com:22"), t("example.com", 22, Protocol::Ssh));
    }

    #[test]
    fn parses_ipv6() {
        assert_eq!(Target::parse("[::1]:8443"), t("::1", 8443, Protocol::Tls));
        assert_eq!(Target::parse("::1"), t("::1", 443, Protocol::Tls));
        assert_eq!(endpoint("::1", 443, Protocol::Tls).display(), "[::1]:443");
    }

    #[test]
    fn parses_mail_directory_and_database_endpoints() {
        assert_eq!(Target::parse("smtp://mx.example.com"), upgraded("mx.example.com", 25, Starttls::Smtp));
        assert_eq!(Target::parse("smtp://mx.example.com:587"), upgraded("mx.example.com", 587, Starttls::Smtp));
        assert_eq!(Target::parse("mx.example.com:587"), upgraded("mx.example.com", 587, Starttls::Smtp));
        assert_eq!(Target::parse("imap://mail.example.com"), upgraded("mail.example.com", 143, Starttls::Imap));
        assert_eq!(Target::parse("postgres://db.example.com"), upgraded("db.example.com", 5432, Starttls::Postgres));
        assert_eq!(Target::parse("ldap://dir.example.com"), upgraded("dir.example.com", 389, Starttls::Ldap));
        assert_eq!(Target::parse("imaps://mail.example.com"), t("mail.example.com", 993, Protocol::Tls));
        assert_eq!(Target::parse("smtps://mx.example.com"), t("mx.example.com", 465, Protocol::Tls));
        assert_eq!(Target::parse("xmpp://chat.example.com"), upgraded("chat.example.com", 5222, Starttls::Xmpp));
        assert_eq!(Target::parse("ftp://files.example.com"), upgraded("files.example.com", 21, Starttls::Ftp));
        let Ok(Target::Endpoint(smtp)) = Target::parse("smtp://mx.example.com") else { panic!() };
        assert_eq!(smtp.display(), "smtp://mx.example.com:25");
    }

    #[test]
    fn recognises_paths() {
        assert_eq!(Target::parse("."), Ok(Target::Path(PathBuf::from("."))));
        assert_eq!(Target::parse("src"), Ok(Target::Path(PathBuf::from("src"))));
        assert_eq!(Target::parse("Cargo.toml"), Ok(Target::Path(PathBuf::from("Cargo.toml"))));
        assert!(Target::parse("./does-not-exist").is_err());
    }

    #[test]
    fn rejects_what_it_cannot_scan() {
        assert!(Target::parse("gopher://example.com").is_err());
        assert!(Target::parse("example.com:notaport").is_err());
        assert!(Target::parse("").is_err());
    }
}
