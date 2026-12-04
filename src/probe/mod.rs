//! Network probes. Each one opens a connection, reads what the server
//! announces in the clear, and closes it. No application data is ever sent.

pub mod ssh;
pub mod starttls;
pub mod tls;
pub mod tls_cert;
pub mod tls_legacy;

use std::io;
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

pub use starttls::Starttls;

/// Where and how to connect: one value for every connection a scan opens.
#[derive(Debug, Clone, Copy)]
pub struct Dial<'a> {
    pub host: &'a str,
    pub port: u16,
    pub timeout: Duration,
    /// Name to send as TLS server name indication, when it is not `host`.
    pub server_name: Option<&'a str>,
    /// Plain-text upgrade to run before TLS starts.
    pub starttls: Option<Starttls>,
}

impl<'a> Dial<'a> {
    pub fn new(host: &'a str, port: u16, timeout: Duration) -> Self {
        Dial { host, port, timeout, server_name: None, starttls: None }
    }

    /// The name a TLS client would send, if any: none for an IP address.
    pub fn sni(&self) -> Option<&'a str> {
        let name = self.server_name.unwrap_or(self.host);
        name.parse::<IpAddr>().is_err().then_some(name)
    }

    /// A connection ready for a TLS ClientHello, or for an SSH banner.
    pub fn open(&self) -> io::Result<TcpStream> {
        let mut stream = connect(self.host, self.port, self.timeout)?;
        if let Some(protocol) = self.starttls {
            starttls::negotiate(protocol, self.server_name.unwrap_or(self.host), &mut stream)?;
        }
        Ok(stream)
    }
}

/// Connects with the same timeout for connect, read and write.
fn connect(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "host did not resolve to any address");
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                return Ok(stream);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// An answer that does not follow the protocol.
pub(crate) fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Bounds-checked reader for big-endian wire formats.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }

    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.buf.len() < n {
            return None;
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Some(head)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u24(&mut self) -> Option<usize> {
        self.take(3).map(|b| usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]))
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

/// Writers for the TLS wire format, shared by the hand-built ClientHellos.
pub(crate) mod wire {
    pub fn put_u16(out: &mut Vec<u8>, value: usize) {
        out.extend_from_slice(&(value as u16).to_be_bytes());
    }

    pub fn put_ext(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
        out.extend_from_slice(&kind.to_be_bytes());
        put_u16(out, data.len());
        out.extend_from_slice(data);
    }

    pub fn u16_list(values: &[u16]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + values.len() * 2);
        put_u16(&mut out, values.len() * 2);
        for v in values {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out
    }

    /// The server_name extension body for one host name.
    pub fn server_name(name: &str) -> Vec<u8> {
        let name = name.as_bytes();
        let mut data = Vec::new();
        put_u16(&mut data, name.len() + 3);
        data.push(0); // host_name
        put_u16(&mut data, name.len());
        data.extend_from_slice(name);
        data
    }

    /// A ClientHello `body` in one handshake record, with the record version
    /// old servers expect.
    pub fn client_hello_record(body: &[u8]) -> Vec<u8> {
        let mut record = vec![22, 0x03, 0x01];
        put_u16(&mut record, body.len() + 4);
        record.push(1); // client_hello
        record.extend_from_slice(&[(body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8]);
        record.extend_from_slice(body);
        record
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_server_name_for_addresses() {
        let dial = Dial::new("192.0.2.1", 443, Duration::from_secs(1));
        assert_eq!(dial.sni(), None);
        assert_eq!(Dial { server_name: Some("example.com"), ..dial }.sni(), Some("example.com"));
        assert_eq!(Dial::new("example.com", 443, Duration::from_secs(1)).sni(), Some("example.com"));
    }
}
