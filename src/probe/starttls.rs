//! The plain-text exchange some protocols need before TLS starts. Only the
//! upgrade command is sent: no login, no mail, no query, no file transfer.

use std::io::{self, Read, Write};

use super::invalid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Starttls {
    Smtp,
    Imap,
    Pop3,
    Ldap,
    Postgres,
    /// Client-to-server XMPP.
    Xmpp,
    Ftp,
}

impl Starttls {
    pub fn from_scheme(scheme: &str) -> Option<Starttls> {
        Some(match scheme {
            "smtp" => Starttls::Smtp,
            "imap" => Starttls::Imap,
            "pop3" => Starttls::Pop3,
            "ldap" => Starttls::Ldap,
            "postgres" | "postgresql" => Starttls::Postgres,
            "xmpp" => Starttls::Xmpp,
            "ftp" => Starttls::Ftp,
            _ => return None,
        })
    }

    /// The protocol a bare `host:port` most likely speaks.
    pub fn from_port(port: u16) -> Option<Starttls> {
        Some(match port {
            25 | 587 => Starttls::Smtp,
            143 => Starttls::Imap,
            110 => Starttls::Pop3,
            389 => Starttls::Ldap,
            5432 => Starttls::Postgres,
            5222 => Starttls::Xmpp,
            21 => Starttls::Ftp,
            _ => return None,
        })
    }

    pub fn scheme(self) -> &'static str {
        match self {
            Starttls::Smtp => "smtp",
            Starttls::Imap => "imap",
            Starttls::Pop3 => "pop3",
            Starttls::Ldap => "ldap",
            Starttls::Postgres => "postgres",
            Starttls::Xmpp => "xmpp",
            Starttls::Ftp => "ftp",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Starttls::Smtp => 25,
            Starttls::Imap => 143,
            Starttls::Pop3 => 110,
            Starttls::Ldap => 389,
            Starttls::Postgres => 5432,
            Starttls::Xmpp => 5222,
            Starttls::Ftp => 21,
        }
    }
}

/// LDAPMessage { messageID 1, extendedReq { requestName "1.3.6.1.4.1.1466.20037" } } (RFC 4511).
const LDAP_STARTTLS: &[u8] = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037";
/// SSLRequest: length 8, code 80877103.
const POSTGRES_SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

/// Runs the upgrade; afterwards the server expects a TLS ClientHello.
/// `domain` is the name XMPP addresses its stream to.
pub fn negotiate<S: Read + Write>(protocol: Starttls, domain: &str, stream: &mut S) -> io::Result<()> {
    match protocol {
        Starttls::Smtp => {
            expect_reply(stream, "SMTP", "220")?;
            stream.write_all(b"EHLO y2q.invalid\r\n")?;
            expect_reply(stream, "SMTP", "250")?;
            stream.write_all(b"STARTTLS\r\n")?;
            expect_reply(stream, "SMTP", "220")
        }
        Starttls::Ftp => {
            expect_reply(stream, "FTP", "220")?;
            stream.write_all(b"AUTH TLS\r\n")?;
            expect_reply(stream, "FTP", "234")
        }
        Starttls::Xmpp => {
            let open = format!(
                "<?xml version='1.0'?><stream:stream to='{domain}' xmlns='jabber:client' \
                 xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
            );
            stream.write_all(open.as_bytes())?;
            let features = read_until(stream, &["</stream:features>", "<stream:features/>"])?;
            if !features.contains("urn:ietf:params:xml:ns:xmpp-tls") {
                return Err(invalid("the XMPP server does not offer STARTTLS"));
            }
            stream.write_all(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")?;
            let answer = read_until(stream, &["<proceed", "<failure"])?;
            if answer.contains("<failure") {
                return Err(invalid("the XMPP server refused STARTTLS"));
            }
            // The rest of the <proceed .../> element, up to its closing bracket.
            read_until(stream, &[">"]).map(|_| ())
        }
        Starttls::Imap => {
            let greeting = line(stream)?;
            if !greeting.starts_with("* OK") {
                return Err(refused("IMAP", &greeting));
            }
            stream.write_all(b"y1 STARTTLS\r\n")?;
            // Untagged lines may come first.
            for _ in 0..16 {
                let reply = line(stream)?;
                if reply.starts_with("y1 ") {
                    return if reply.starts_with("y1 OK") { Ok(()) } else { Err(refused("IMAP", &reply)) };
                }
            }
            Err(invalid("no answer to the IMAP STARTTLS command"))
        }
        Starttls::Pop3 => {
            let greeting = line(stream)?;
            if !greeting.starts_with("+OK") {
                return Err(refused("POP3", &greeting));
            }
            stream.write_all(b"STLS\r\n")?;
            let reply = line(stream)?;
            if reply.starts_with("+OK") { Ok(()) } else { Err(refused("POP3", &reply)) }
        }
        Starttls::Ldap => {
            stream.write_all(LDAP_STARTTLS)?;
            match ldap_result_code(&ber_message(stream)?) {
                Some(0) => Ok(()),
                Some(code) => Err(invalid(format!("the LDAP server refused StartTLS (result code {code})"))),
                None => Err(invalid("malformed LDAP StartTLS response")),
            }
        }
        Starttls::Postgres => {
            stream.write_all(&POSTGRES_SSL_REQUEST)?;
            let mut answer = [0u8; 1];
            stream.read_exact(&mut answer)?;
            match answer[0] {
                b'S' => Ok(()),
                b'N' => Err(invalid("the PostgreSQL server does not offer TLS")),
                other => {
                    Err(invalid(format!("unexpected PostgreSQL answer 0x{other:02x}; is this a PostgreSQL port?")))
                }
            }
        }
    }
}

fn refused(protocol: &str, reply: &str) -> io::Error {
    invalid(format!("the {protocol} server did not accept STARTTLS: {}", crate::text::clip(reply, 80)))
}

/// One CRLF-terminated line, read a byte at a time so that nothing after it
/// is consumed: the TLS handshake follows on the same connection.
fn line(stream: &mut impl Read) -> io::Result<String> {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    while bytes.len() < 4096 {
        stream.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            return Ok(String::from_utf8_lossy(&bytes).trim_end_matches('\r').to_string());
        }
        bytes.push(byte[0]);
    }
    Err(invalid("over-long line before TLS started"))
}

/// Reads bytes up to and including the first of `markers`, a byte at a
/// time so that nothing after it is consumed.
fn read_until(stream: &mut impl Read, markers: &[&str]) -> io::Result<String> {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    while bytes.len() < 64 * 1024 {
        stream.read_exact(&mut byte)?;
        bytes.push(byte[0]);
        if markers.iter().any(|m| bytes.ends_with(m.as_bytes())) {
            return Ok(String::from_utf8_lossy(&bytes).into_owned());
        }
    }
    Err(invalid("over-long answer before TLS started"))
}

/// Reads an SMTP or FTP reply and checks its code. A reply may span lines:
/// it opens with `220-` and ends at the line that starts `220 `. FTP lets the
/// lines between say anything (RFC 959 section 4.2).
fn expect_reply(stream: &mut impl Read, protocol: &str, code: &str) -> io::Result<()> {
    let first = line(stream)?;
    if !first.starts_with(code) {
        return Err(refused(protocol, &first));
    }
    if first.as_bytes().get(3) != Some(&b'-') {
        return Ok(());
    }
    let last = format!("{code} ");
    for _ in 0..256 {
        let next = line(stream)?;
        if next.starts_with(&last) || next == code {
            return Ok(());
        }
    }
    Err(invalid(format!("over-long {protocol} reply")))
}

/// One BER element read from the stream: tag, length and contents.
fn ber_message(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head)?;
    let mut message = head.to_vec();
    let len = if head[1] < 0x80 {
        usize::from(head[1])
    } else {
        let n = usize::from(head[1] & 0x7f);
        if n == 0 || n > 3 {
            return Err(invalid("malformed LDAP response length"));
        }
        let mut bytes = vec![0u8; n];
        stream.read_exact(&mut bytes)?;
        message.extend_from_slice(&bytes);
        bytes.iter().fold(0usize, |acc, &b| acc << 8 | usize::from(b))
    };
    if len > 64 * 1024 {
        return Err(invalid("oversized LDAP response"));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    message.extend_from_slice(&body);
    Ok(message)
}

/// resultCode of an LDAP ExtendedResponse:
/// SEQUENCE { messageID INTEGER, [APPLICATION 24] { resultCode ENUMERATED, ... } }.
fn ldap_result_code(message: &[u8]) -> Option<u8> {
    let (tag, body, _) = ber(message)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, _, rest) = ber(body)?;
    if tag != 0x02 {
        return None;
    }
    let (tag, response, _) = ber(rest)?;
    if tag != 0x78 {
        return None;
    }
    let (tag, code, _) = ber(response)?;
    (tag == 0x0a && code.len() == 1).then(|| code[0])
}

fn ber(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = buf.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 3 || rest.len() < n {
            return None;
        }
        (rest[..n].iter().fold(0usize, |acc, &b| acc << 8 | usize::from(b)), &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that answers with a fixed script and records what it was sent.
    struct Script {
        input: io::Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }

    impl Script {
        fn new(input: &[u8]) -> Self {
            Script { input: io::Cursor::new(input.to_vec()), sent: Vec::new() }
        }
    }

    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.sent.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn smtp_upgrade() {
        let mut server = Script::new(
            b"220 mx.example.com ESMTP\r\n250-mx.example.com\r\n250-STARTTLS\r\n250 SIZE 1000\r\n220 Ready\r\n\x16",
        );
        negotiate(Starttls::Smtp, "example.com", &mut server).unwrap();
        assert_eq!(server.sent, b"EHLO y2q.invalid\r\nSTARTTLS\r\n");
        // The TLS bytes after the last reply are left unread.
        assert_eq!(server.input.position() as usize, server.input.get_ref().len() - 1);

        let mut refusing = Script::new(b"220 mx\r\n250 mx\r\n454 TLS not available\r\n");
        assert!(negotiate(Starttls::Smtp, "example.com", &mut refusing).unwrap_err().to_string().contains("454"));
    }

    #[test]
    fn imap_and_pop3_upgrades() {
        let mut imap = Script::new(b"* OK IMAP ready\r\n* CAPABILITY IMAP4rev1\r\ny1 OK Begin TLS\r\n");
        negotiate(Starttls::Imap, "example.com", &mut imap).unwrap();
        assert_eq!(imap.sent, b"y1 STARTTLS\r\n");
        let mut pop3 = Script::new(b"+OK POP3 ready\r\n-ERR no\r\n");
        assert!(negotiate(Starttls::Pop3, "example.com", &mut pop3).is_err());
    }

    /// ExtendedResponse with resultCode success.
    const LDAP_SUCCESS: &[u8] = b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00";

    #[test]
    fn ldap_upgrade() {
        let mut ldap = Script::new(LDAP_SUCCESS);
        negotiate(Starttls::Ldap, "example.com", &mut ldap).unwrap();
        assert_eq!(ldap.sent, LDAP_STARTTLS);
        assert_eq!(LDAP_STARTTLS.len(), 2 + 0x1d);
        let mut refusing = Script::new(b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x34\x04\x00\x04\x00");
        assert!(negotiate(Starttls::Ldap, "example.com", &mut refusing).is_err());
    }

    #[test]
    fn postgres_upgrade() {
        negotiate(Starttls::Postgres, "example.com", &mut Script::new(b"S")).unwrap();
        assert!(negotiate(Starttls::Postgres, "example.com", &mut Script::new(b"N")).is_err());
    }

    #[test]
    fn schemes_and_ports() {
        assert_eq!(Starttls::from_scheme("postgresql"), Some(Starttls::Postgres));
        assert_eq!(Starttls::from_port(587), Some(Starttls::Smtp));
        assert_eq!(Starttls::from_port(443), None);
        assert_eq!(Starttls::Imap.default_port(), 143);
    }

    #[test]
    fn hostile_ldap_answers_never_panic() {
        for case in crate::testing::mutations(LDAP_SUCCESS) {
            let _ = negotiate(Starttls::Ldap, "example.com", &mut Script::new(&case));
        }
    }

    #[test]
    fn xmpp_upgrade() {
        let mut xmpp = Script::new(
            b"<?xml version='1.0'?><stream:stream from='example.com' version='1.0'>\
              <stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>\
              </stream:features><proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>\x16",
        );
        negotiate(Starttls::Xmpp, "example.com", &mut xmpp).unwrap();
        let sent = String::from_utf8(xmpp.sent.clone()).unwrap();
        assert!(
            sent.contains("to='example.com'") && sent.ends_with("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
        );
        assert_eq!(xmpp.input.position() as usize, xmpp.input.get_ref().len() - 1);

        let mut plain = Script::new(b"<stream:stream><stream:features><bind/></stream:features>");
        assert!(
            negotiate(Starttls::Xmpp, "example.com", &mut plain).unwrap_err().to_string().contains("does not offer")
        );
    }

    #[test]
    fn ftp_upgrade() {
        // Lines inside a multi-line reply need not carry the code.
        let mut ftp =
            Script::new(b"220-Welcome\r\n    See https://example.com/ for terms.\r\n220 Ready\r\n234 AUTH TLS OK.\r\n");
        negotiate(Starttls::Ftp, "example.com", &mut ftp).unwrap();
        assert_eq!(ftp.sent, b"AUTH TLS\r\n");
        let mut refusing = Script::new(b"220 Ready\r\n500 AUTH not understood\r\n");
        assert!(negotiate(Starttls::Ftp, "example.com", &mut refusing).unwrap_err().to_string().contains("FTP"));
    }
}
