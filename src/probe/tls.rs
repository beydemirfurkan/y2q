//! Finds out which TLS 1.3 key exchange groups a server accepts.
//!
//! The trick needs no cryptography: a ClientHello that lists groups but sends
//! no key share (RFC 8446 section 4.2.8 allows this) forces the server to
//! answer with a HelloRetryRequest naming the group it wants, or with an alert
//! if it accepts none of them.

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::time::Duration;

use super::{Reader, connect};
use crate::catalog::{SECP256R1, SECP384R1, TLS_PQ_PROBES, X25519, X25519MLKEM768};

/// The order current browsers use: hybrid first, classical fallbacks after.
const BROWSER_ORDER: [u16; 4] = [X25519MLKEM768, X25519, SECP256R1, SECP384R1];

const SIGNATURE_ALGORITHMS: [u16; 14] = [
    0x0403, 0x0503, 0x0603, // ECDSA
    0x0807, 0x0808, // Ed25519, Ed448
    0x0804, 0x0805, 0x0806, // RSA-PSS
    0x0401, 0x0501, 0x0601, // RSA PKCS#1
    0x0904, 0x0905, 0x0906, // ML-DSA-44/65/87
];

const ALERT_PROTOCOL_VERSION: u8 = 70;

#[derive(Debug, PartialEq, Eq)]
pub enum GroupAnswer {
    /// The server asked to continue with this group.
    Selected(u16),
    /// The server speaks TLS 1.3 but accepts none of the offered groups.
    Refused,
    /// The server does not speak TLS 1.3.
    NoTls13,
}

#[derive(Debug, Default)]
pub struct GroupSurvey {
    pub tls13: bool,
    /// Group picked from the browser-ordered list.
    pub selected: Option<u16>,
    /// Post-quantum groups accepted when offered alone.
    pub pq_supported: Vec<u16>,
}

pub fn survey(host: &str, port: u16, timeout: Duration) -> io::Result<GroupSurvey> {
    let selected = match offer(host, port, &BROWSER_ORDER, timeout)? {
        GroupAnswer::Selected(group) => group,
        GroupAnswer::Refused | GroupAnswer::NoTls13 => return Ok(GroupSurvey::default()),
    };
    let mut pq_supported = Vec::new();
    for &group in TLS_PQ_PROBES {
        // A failed side probe is not worth failing the scan for.
        let accepted = group == selected
            || matches!(offer(host, port, &[group], timeout), Ok(GroupAnswer::Selected(g)) if g == group);
        if accepted {
            pq_supported.push(group);
        }
    }
    Ok(GroupSurvey { tls13: true, selected: Some(selected), pq_supported })
}

/// Offers `groups` in one ClientHello and reports what the server does.
pub fn offer(host: &str, port: u16, groups: &[u16], timeout: Duration) -> io::Result<GroupAnswer> {
    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    getrandom::fill(&mut session_id).map_err(io::Error::other)?;
    let sni = host.parse::<IpAddr>().is_err().then_some(host);

    let mut stream = connect(host, port, timeout)?;
    stream.write_all(&client_hello(sni, groups, &random, &session_id))?;

    let mut header = [0u8; 5];
    match stream.read_exact(&mut header) {
        Ok(()) => {}
        // Some servers hang up instead of sending an alert.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(GroupAnswer::Refused),
        Err(e) => return Err(e),
    }
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if len > 16_384 + 256 {
        return Err(invalid("oversized TLS record"));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;

    match header[0] {
        21 => Ok(match body.get(1) {
            Some(&ALERT_PROTOCOL_VERSION) => GroupAnswer::NoTls13,
            _ => GroupAnswer::Refused,
        }),
        22 => parse_server_hello(&body).ok_or_else(|| invalid("malformed ServerHello")),
        other => Err(invalid(&format!("unexpected TLS record type {other}; is this a TLS port?"))),
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn client_hello(sni: Option<&str>, groups: &[u16], random: &[u8; 32], session_id: &[u8; 32]) -> Vec<u8> {
    let mut ext = Vec::new();
    if let Some(name) = sni {
        let name = name.as_bytes();
        let mut data = Vec::new();
        put_u16(&mut data, name.len() + 3);
        data.push(0); // host_name
        put_u16(&mut data, name.len());
        data.extend_from_slice(name);
        put_ext(&mut ext, 0, &data);
    }
    put_ext(&mut ext, 43, &[2, 0x03, 0x04]); // supported_versions: TLS 1.3
    put_ext(&mut ext, 10, &u16_list(groups)); // supported_groups
    put_ext(&mut ext, 13, &u16_list(&SIGNATURE_ALGORITHMS));
    put_ext(&mut ext, 51, &[0, 0]); // key_share: no shares, ask for a retry

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(session_id);
    // TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
    body.extend_from_slice(&[0, 6, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.extend_from_slice(&[1, 0]); // no compression
    put_u16(&mut body, ext.len());
    body.extend_from_slice(&ext);

    let mut record = vec![22, 0x03, 0x01];
    put_u16(&mut record, body.len() + 4);
    record.push(1); // client_hello
    record.extend_from_slice(&[(body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8]);
    record.extend_from_slice(&body);
    record
}

fn put_u16(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&(value as u16).to_be_bytes());
}

fn put_ext(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    put_u16(out, data.len());
    out.extend_from_slice(data);
}

fn u16_list(values: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + values.len() * 2);
    put_u16(&mut out, values.len() * 2);
    for v in values {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out
}

/// Reads a ServerHello or HelloRetryRequest. Both carry the chosen group in
/// the first two bytes of the key_share extension.
fn parse_server_hello(record: &[u8]) -> Option<GroupAnswer> {
    let mut r = Reader::new(record);
    if r.u8()? != 2 {
        return None;
    }
    let len = r.u24()?;
    let mut r = Reader::new(r.take(len)?);
    r.take(2 + 32)?; // legacy_version, random
    let session_len = usize::from(r.u8()?);
    r.take(session_len)?;
    r.take(2 + 1)?; // cipher suite, compression

    let mut tls13 = false;
    let mut group = None;
    if !r.is_empty() {
        let ext_len = usize::from(r.u16()?);
        let mut ext = Reader::new(r.take(ext_len)?);
        while !ext.is_empty() {
            let kind = ext.u16()?;
            let len = usize::from(ext.u16()?);
            let data = ext.take(len)?;
            match kind {
                43 => tls13 = data == [0x03, 0x04],
                51 => group = Reader::new(data).u16(),
                _ => {}
            }
        }
    }
    Some(match (tls13, group) {
        (true, Some(group)) => GroupAnswer::Selected(group),
        (true, None) => GroupAnswer::Refused,
        (false, _) => GroupAnswer::NoTls13,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_hello(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0xAA; 32]);
        body.push(0); // empty session id
        body.extend_from_slice(&[0x13, 0x01, 0]);
        put_u16(&mut body, extensions.len());
        body.extend_from_slice(extensions);
        let mut msg = vec![2, 0, 0, body.len() as u8];
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn reads_selected_group_from_retry_request() {
        let mut ext = Vec::new();
        put_ext(&mut ext, 43, &[0x03, 0x04]);
        put_ext(&mut ext, 51, &[0x11, 0xEC]);
        assert_eq!(parse_server_hello(&server_hello(&ext)), Some(GroupAnswer::Selected(0x11EC)));
    }

    #[test]
    fn tls12_server_hello_means_no_tls13() {
        assert_eq!(parse_server_hello(&server_hello(&[])), Some(GroupAnswer::NoTls13));
    }

    #[test]
    fn truncated_server_hello_is_rejected() {
        let mut ext = Vec::new();
        put_ext(&mut ext, 43, &[0x03, 0x04]);
        let mut msg = server_hello(&ext);
        msg.truncate(msg.len() - 3);
        assert_eq!(parse_server_hello(&msg), None);
    }

    #[test]
    fn client_hello_lengths_are_consistent() {
        let hello = client_hello(Some("example.com"), &[0x11EC, 0x001D], &[1; 32], &[2; 32]);
        assert_eq!(hello[0], 22);
        let record_len = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
        assert_eq!(record_len, hello.len() - 5);
        let mut r = Reader::new(&hello[5..]);
        assert_eq!(r.u8(), Some(1));
        assert_eq!(r.u24(), Some(hello.len() - 9));
    }

    #[test]
    fn hostile_server_hellos_never_panic() {
        let mut ext = Vec::new();
        put_ext(&mut ext, 43, &[0x03, 0x04]);
        put_ext(&mut ext, 51, &[0x11, 0xEC]);
        for case in crate::testing::mutations(&server_hello(&ext)) {
            let _ = parse_server_hello(&case);
        }
    }
}
