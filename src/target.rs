//! Turns what the user typed into something to connect to.

use std::path::Path;

use crate::model::Protocol;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub protocol: Protocol,
}

impl Target {
    /// Accepts `example.com`, `example.com:8443`, `https://example.com/path`,
    /// `ssh://host`, `host:22` and bracketed IPv6 (`[::1]:443`).
    pub fn parse(input: &str) -> Result<Target, String> {
        let s = input.trim();
        if s.is_empty() {
            return Err("empty target".into());
        }
        if looks_like_path(s) {
            return Err(format!("'{s}' looks like a path; file and source scanning is not available yet"));
        }

        let (scheme, rest) = match s.split_once("://") {
            Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
            None => (None, s),
        };
        let mut protocol = match scheme.as_deref() {
            None => None,
            Some("https" | "tls") => Some(Protocol::Tls),
            Some("ssh") => Some(Protocol::Ssh),
            Some(other) => return Err(format!("unsupported scheme '{other}://' in '{s}'")),
        };

        // Drop any path, query or user part.
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);

        let (host, port) = split_host_port(authority).ok_or_else(|| format!("cannot read host and port from '{s}'"))?;
        if host.is_empty() {
            return Err(format!("no host in '{s}'"));
        }
        if protocol.is_none() && port == Some(22) {
            protocol = Some(Protocol::Ssh);
        }
        let protocol = protocol.unwrap_or(Protocol::Tls);
        let port = port.unwrap_or(match protocol {
            Protocol::Tls => 443,
            Protocol::Ssh => 22,
        });
        Ok(Target { host: host.to_string(), port, protocol })
    }

    pub fn display(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn looks_like_path(s: &str) -> bool {
    s == "."
        || s == ".."
        || s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with('/')
        || s.starts_with('~')
        || (!s.contains("://") && s.contains('/') && Path::new(s).exists())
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

    fn t(host: &str, port: u16, protocol: Protocol) -> Target {
        Target { host: host.into(), port, protocol }
    }

    #[test]
    fn parses_common_forms() {
        assert_eq!(Target::parse("example.com"), Ok(t("example.com", 443, Protocol::Tls)));
        assert_eq!(Target::parse("example.com:8443"), Ok(t("example.com", 8443, Protocol::Tls)));
        assert_eq!(Target::parse("https://example.com/a?b"), Ok(t("example.com", 443, Protocol::Tls)));
        assert_eq!(Target::parse("ssh://git@example.com"), Ok(t("example.com", 22, Protocol::Ssh)));
        assert_eq!(Target::parse("ssh://example.com:2222"), Ok(t("example.com", 2222, Protocol::Ssh)));
        assert_eq!(Target::parse("example.com:22"), Ok(t("example.com", 22, Protocol::Ssh)));
    }

    #[test]
    fn parses_ipv6() {
        assert_eq!(Target::parse("[::1]:8443"), Ok(t("::1", 8443, Protocol::Tls)));
        assert_eq!(Target::parse("::1"), Ok(t("::1", 443, Protocol::Tls)));
        assert_eq!(t("::1", 443, Protocol::Tls).display(), "[::1]:443");
    }

    #[test]
    fn rejects_what_it_cannot_scan() {
        assert!(Target::parse(".").is_err());
        assert!(Target::parse("./src").is_err());
        assert!(Target::parse("ftp://example.com").is_err());
        assert!(Target::parse("example.com:notaport").is_err());
        assert!(Target::parse("").is_err());
    }
}
