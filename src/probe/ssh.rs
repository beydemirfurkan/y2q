//! Reads what an SSH server announces before any key exchange happens: its
//! version banner and the algorithm lists in its KEXINIT packet (RFC 4253).

use std::io::{self, BufRead, BufReader, Read, Write};
use std::time::Duration;

use super::{Reader, connect};

const SSH_MSG_KEXINIT: u8 = 20;
const MAX_PACKET: usize = 256 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct SshAnnouncement {
    pub banner: String,
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
}

pub fn probe(host: &str, port: u16, timeout: Duration) -> io::Result<SshAnnouncement> {
    let stream = connect(host, port, timeout)?;
    let mut reader = BufReader::new(stream);

    // Some servers wait for the client's banner before sending anything.
    reader.get_mut().write_all(concat!("SSH-2.0-y2q_", env!("CARGO_PKG_VERSION"), "\r\n").as_bytes())?;
    let banner = read_banner(&mut reader)?;

    let mut len = [0u8; 4];
    reader.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if !(2..=MAX_PACKET).contains(&len) {
        return Err(invalid("implausible SSH packet length"));
    }
    let mut packet = vec![0u8; len];
    reader.read_exact(&mut packet)?;

    let (kex, host_keys) = parse_kexinit(&packet).ok_or_else(|| invalid("malformed SSH KEXINIT packet"))?;
    Ok(SshAnnouncement { banner, kex, host_keys })
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// Servers may send free-text lines before the line starting with `SSH-`.
fn read_banner(reader: &mut impl BufRead) -> io::Result<String> {
    for _ in 0..64 {
        let mut line = Vec::new();
        let n = reader.by_ref().take(8192).read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&line);
        let line = line.trim_end_matches(['\r', '\n']);
        if line.starts_with("SSH-") {
            return Ok(line.to_string());
        }
    }
    Err(invalid("no SSH banner received; is this an SSH port?"))
}

/// `packet` is everything after the 4-byte length: padding length, payload, padding.
fn parse_kexinit(packet: &[u8]) -> Option<(Vec<String>, Vec<String>)> {
    let padding = usize::from(*packet.first()?);
    let payload = packet.get(1..packet.len().checked_sub(padding)?)?;
    let mut r = Reader::new(payload);
    if r.u8()? != SSH_MSG_KEXINIT {
        return None;
    }
    r.take(16)?; // cookie
    let kex = name_list(&mut r)?;
    let host_keys = name_list(&mut r)?;
    Some((kex, host_keys))
}

fn name_list(r: &mut Reader<'_>) -> Option<Vec<String>> {
    let len = r.u32()? as usize;
    let raw = std::str::from_utf8(r.take(len)?).ok()?;
    Some(raw.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kexinit(kex: &str, host_keys: &str) -> Vec<u8> {
        let mut payload = vec![SSH_MSG_KEXINIT];
        payload.extend_from_slice(&[0; 16]);
        for list in [kex, host_keys, "aes256-ctr", "aes256-ctr"] {
            payload.extend_from_slice(&(list.len() as u32).to_be_bytes());
            payload.extend_from_slice(list.as_bytes());
        }
        let mut packet = vec![4];
        packet.extend_from_slice(&payload);
        packet.extend_from_slice(&[0; 4]);
        packet
    }

    #[test]
    fn reads_algorithm_lists() {
        let packet = kexinit("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519,rsa-sha2-512");
        let (kex, host_keys) = parse_kexinit(&packet).unwrap();
        assert_eq!(kex, ["mlkem768x25519-sha256", "curve25519-sha256"]);
        assert_eq!(host_keys, ["ssh-ed25519", "rsa-sha2-512"]);
    }

    #[test]
    fn rejects_other_packets_and_truncation() {
        let mut packet = kexinit("curve25519-sha256", "ssh-ed25519");
        assert!(parse_kexinit(&packet[..20]).is_none());
        packet[1] = 21;
        assert!(parse_kexinit(&packet).is_none());
        assert!(parse_kexinit(&[]).is_none());
    }

    #[test]
    fn skips_lines_before_the_banner() {
        let mut input = io::Cursor::new(b"Welcome\r\nSSH-2.0-OpenSSH_10.0\r\nrest".to_vec());
        assert_eq!(read_banner(&mut input).unwrap(), "SSH-2.0-OpenSSH_10.0");
        let mut none = io::Cursor::new(b"HTTP/1.1 400 Bad Request\r\n".to_vec());
        assert!(read_banner(&mut none).is_err());
    }

    #[test]
    fn hostile_kexinit_packets_never_panic() {
        for case in crate::testing::mutations(&kexinit("mlkem768x25519-sha256", "ssh-ed25519")) {
            let _ = parse_kexinit(&case);
        }
    }
}
