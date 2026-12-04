//! Reads a TLS 1.2-or-older handshake by hand, for servers the rustls client
//! cannot talk to: TLS 1.0 and 1.1, RSA key transport, CBC-only suites. These
//! versions send the server's certificate in the clear, so the ClientHello and
//! the server's first flight are all that is needed. The connection is closed
//! before any key is exchanged.

use std::io::{self, Read, Write};

use super::wire::{client_hello_record, put_ext, put_u16, server_name, u16_list};
use super::{Dial, Reader, invalid};

/// Cipher suites offered, so that an old server finds one it accepts.
const CIPHER_SUITES: &[(u16, &str)] = &[
    (0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
    (0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
    (0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
    (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    // Broken ciphers, offered only so that a server that takes nothing else
    // still shows its version and certificate. No data is ever encrypted.
    (0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
];

/// x25519, secp256r1, secp384r1, secp521r1, ffdhe2048, ffdhe3072.
const GROUPS: [u16; 6] = [0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101];

/// SHA-2 and SHA-1 variants of RSA and ECDSA, as old servers expect.
const SIGNATURE_ALGORITHMS: [u16; 11] =
    [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201, 0x0203];

/// The server's first flight is a few kilobytes; a certificate chain rarely
/// exceeds this.
const MAX_FLIGHT: usize = 256 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct LegacyHandshake {
    /// "TLS 1.0" and so on.
    pub version: String,
    pub cipher_suite: String,
    /// Named group from the ServerKeyExchange of an ECDHE suite.
    pub group: Option<u16>,
    /// DER certificates, leaf first.
    pub certificates: Vec<Vec<u8>>,
}

pub fn handshake(dial: &Dial) -> io::Result<LegacyHandshake> {
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(io::Error::other)?;

    let mut stream = dial.open()?;
    stream.write_all(&client_hello(dial.sni(), &random))?;

    let mut flight = Vec::new();
    loop {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header)?;
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if len > 16_384 + 2048 {
            return Err(invalid("oversized TLS record"));
        }
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body)?;
        match header[0] {
            21 => {
                let description = body.get(1).copied().unwrap_or(0);
                return Err(invalid(format!(
                    "the server refused every TLS version and cipher suite offered (alert {description})"
                )));
            }
            22 => flight.extend_from_slice(&body),
            other => return Err(invalid(format!("unexpected TLS record type {other}; is this a TLS port?"))),
        }
        match parse_flight(&flight) {
            Flight::Done(handshake) => return Ok(handshake),
            Flight::Partial if flight.len() < MAX_FLIGHT => {}
            Flight::Partial => return Err(invalid("TLS handshake too long")),
            Flight::Malformed => return Err(invalid("malformed TLS handshake")),
        }
    }
}

fn client_hello(sni: Option<&str>, random: &[u8; 32]) -> Vec<u8> {
    let mut ext = Vec::new();
    if let Some(name) = sni {
        put_ext(&mut ext, 0, &server_name(name));
    }
    put_ext(&mut ext, 10, &u16_list(&GROUPS)); // supported_groups
    put_ext(&mut ext, 11, &[1, 0]); // ec_point_formats: uncompressed
    put_ext(&mut ext, 13, &u16_list(&SIGNATURE_ALGORITHMS));
    put_ext(&mut ext, 0xFF01, &[0]); // renegotiation_info, which old servers insist on

    let suites: Vec<u16> = CIPHER_SUITES.iter().map(|(id, _)| *id).collect();
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // up to TLS 1.2; the server may pick lower
    body.extend_from_slice(random);
    body.push(0); // no session to resume
    body.extend_from_slice(&u16_list(&suites));
    body.extend_from_slice(&[1, 0]); // no compression
    put_u16(&mut body, ext.len());
    body.extend_from_slice(&ext);
    client_hello_record(&body)
}

enum Flight {
    Done(LegacyHandshake),
    Partial,
    Malformed,
}

/// Reads ServerHello, Certificate and ServerKeyExchange out of the handshake
/// bytes received so far; done at ServerHelloDone.
fn parse_flight(bytes: &[u8]) -> Flight {
    let mut r = Reader::new(bytes);
    let mut hello: Option<(u16, u16)> = None;
    let mut certificates = Vec::new();
    let mut group = None;
    loop {
        let (Some(kind), Some(len)) = (r.u8(), r.u24()) else { return Flight::Partial };
        let Some(body) = r.take(len) else { return Flight::Partial };
        let parsed = match kind {
            2 => server_hello(body).map(|h| hello = Some(h)),
            11 => certificate_list(body).map(|list| certificates = list),
            12 => {
                // ECDHE parameters start with curve_type 3 (named_curve) and the group.
                let mut p = Reader::new(body);
                if p.u8() == Some(3) {
                    group = p.u16();
                }
                Some(())
            }
            14 => {
                let Some((version, suite)) = hello else { return Flight::Malformed };
                return Flight::Done(LegacyHandshake {
                    version: version_name(version),
                    cipher_suite: suite_name(suite),
                    group,
                    certificates,
                });
            }
            _ => Some(()),
        };
        if parsed.is_none() {
            return Flight::Malformed;
        }
    }
}

/// Version and cipher suite from a ServerHello.
fn server_hello(body: &[u8]) -> Option<(u16, u16)> {
    let mut r = Reader::new(body);
    let version = r.u16()?;
    r.take(32)?;
    let session = usize::from(r.u8()?);
    r.take(session)?;
    Some((version, r.u16()?))
}

fn certificate_list(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut r = Reader::new(body);
    let total = r.u24()?;
    let mut list = Reader::new(r.take(total)?);
    let mut certificates = Vec::new();
    while !list.is_empty() {
        let len = list.u24()?;
        certificates.push(list.take(len)?.to_vec());
    }
    Some(certificates)
}

fn version_name(version: u16) -> String {
    match version {
        0x0300 => "SSL 3.0".into(),
        0x0301 => "TLS 1.0".into(),
        0x0302 => "TLS 1.1".into(),
        0x0303 => "TLS 1.2".into(),
        other => format!("version 0x{other:04X}"),
    }
}

fn suite_name(id: u16) -> String {
    CIPHER_SUITES
        .iter()
        .find(|(suite, _)| *suite == id)
        .map_or(format!("cipher suite 0x{id:04X}"), |(_, n)| n.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    fn hello(version: u16, suite: u16) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend_from_slice(&[0xAA; 32]);
        body.push(0);
        body.extend_from_slice(&suite.to_be_bytes());
        body.push(0);
        message(2, &body)
    }

    fn certificates(ders: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for der in ders {
            list.extend_from_slice(&[0, (der.len() >> 8) as u8, der.len() as u8]);
            list.extend_from_slice(der);
        }
        let mut body = vec![0, (list.len() >> 8) as u8, list.len() as u8];
        body.extend_from_slice(&list);
        message(11, &body)
    }

    #[test]
    fn reads_a_tls10_flight_with_rsa_key_transport() {
        let mut flight = hello(0x0301, 0x002F);
        flight.extend(certificates(&[b"leaf", b"intermediate"]));
        assert!(matches!(parse_flight(&flight), Flight::Partial));
        flight.extend(message(14, &[]));
        let Flight::Done(handshake) = parse_flight(&flight) else { panic!("not done") };
        assert_eq!(handshake.version, "TLS 1.0");
        assert_eq!(handshake.cipher_suite, "TLS_RSA_WITH_AES_128_CBC_SHA");
        assert_eq!(handshake.group, None);
        assert_eq!(handshake.certificates, [b"leaf".to_vec(), b"intermediate".to_vec()]);
    }

    #[test]
    fn reads_the_group_of_an_ecdhe_suite() {
        let mut flight = hello(0x0303, 0xC013);
        flight.extend(certificates(&[b"leaf"]));
        flight.extend(message(12, &[3, 0x00, 0x17, 65]));
        flight.extend(message(14, &[]));
        let Flight::Done(handshake) = parse_flight(&flight) else { panic!("not done") };
        assert_eq!(handshake.group, Some(0x0017));
    }

    #[test]
    fn a_messages_split_across_records_waits_for_the_rest() {
        let flight = hello(0x0303, 0xC013);
        assert!(matches!(parse_flight(&flight[..10]), Flight::Partial));
        assert!(matches!(parse_flight(&message(14, &[])), Flight::Malformed));
    }

    #[test]
    fn client_hello_offers_old_suites_without_tls13() {
        let hello = client_hello(Some("example.com"), &[7; 32]);
        let record_len = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
        assert_eq!(record_len, hello.len() - 5);
        // No supported_versions extension: the server cannot pick TLS 1.3.
        assert!(!hello.windows(2).any(|w| w == [0x00, 0x2B]));
        assert!(hello.windows(2).any(|w| w == [0x00, 0x2F]));
    }

    #[test]
    fn hostile_flights_never_panic() {
        let mut flight = hello(0x0303, 0xC013);
        flight.extend(certificates(&[b"leaf"]));
        flight.extend(message(12, &[3, 0x00, 0x17, 65]));
        flight.extend(message(14, &[]));
        for case in crate::testing::mutations(&flight) {
            let _ = parse_flight(&case);
        }
    }
}
