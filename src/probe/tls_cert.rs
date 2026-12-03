//! Completes one real TLS handshake to read the protocol version, the cipher
//! suite, the key exchange group and the certificate chain (which TLS 1.3
//! sends encrypted).

use std::io;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

use super::connect;
use crate::catalog::{self, Quantum};
use crate::model::{Algorithm, Certificate};

#[derive(Debug)]
pub struct Handshake {
    pub version: String,
    pub cipher_suite: String,
    /// Key exchange group of this handshake. The client offers X25519MLKEM768
    /// first, as current browsers do.
    pub group: Option<u16>,
    pub certificates: Vec<Certificate>,
}

pub fn handshake(host: &str, port: u16, timeout: Duration) -> io::Result<Handshake> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Inventory(provider)))
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|_| invalid("host is not a valid server name"))?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;

    let mut stream = connect(host, port, timeout)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut stream)?;
    }

    let version = conn.protocol_version().map(|v| format!("{v:?}")).unwrap_or_default();
    let cipher_suite = conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or_default();
    let group = conn.negotiated_key_exchange_group().map(|g| u16::from(g.name()));
    let certificates = conn.peer_certificates().unwrap_or_default().iter().filter_map(describe).collect();
    Ok(Handshake { version: pretty_version(&version), cipher_suite, group, certificates })
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

fn pretty_version(debug: &str) -> String {
    match debug {
        "TLSv1_3" => "TLS 1.3".into(),
        "TLSv1_2" => "TLS 1.2".into(),
        other => other.to_string(),
    }
}

/// Accepts whatever certificate the server presents.
///
/// y2q takes inventory: an expired or self-signed certificate still has to be
/// reported, and nothing is sent over the connection once the handshake ends.
#[derive(Debug)]
struct Inventory(Arc<CryptoProvider>);

impl ServerCertVerifier for Inventory {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let mut schemes = self.0.signature_verification_algorithms.supported_schemes();
        // Also offer ML-DSA so a server holding a post-quantum certificate can present it.
        schemes.extend([0x0904u16, 0x0905, 0x0906].map(SignatureScheme::from));
        schemes
    }
}

fn describe(der: &CertificateDer<'_>) -> Option<Certificate> {
    let (_, cert) = X509Certificate::from_der(der.as_ref()).ok()?;
    let (signature, signature_quantum) = catalog::signature_oid(&cert.signature_algorithm.algorithm.to_id_string());
    let (key, key_bits, key_quantum) = describe_key(&cert);
    Some(Certificate {
        subject: common_name(cert.subject()),
        issuer: common_name(cert.issuer()),
        not_after: cert.validity().not_after.to_datetime().date().to_string(),
        key: Algorithm { name: key, quantum: key_quantum },
        key_bits,
        signature: Algorithm { name: signature, quantum: signature_quantum },
    })
}

fn common_name(name: &x509_parser::x509::X509Name<'_>) -> String {
    name.iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| name.to_string())
}

fn describe_key(cert: &X509Certificate<'_>) -> (String, Option<u32>, Quantum) {
    let spki = cert.public_key();
    let oid = spki.algorithm.algorithm.to_id_string();
    match oid.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            let bits = match spki.parsed() {
                Ok(PublicKey::RSA(rsa)) => Some(rsa.key_size() as u32),
                _ => None,
            };
            let name = bits.map_or("RSA".to_string(), |b| format!("RSA-{b}"));
            (name, bits, Quantum::Vulnerable)
        }
        "1.2.840.10045.2.1" => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map_or("unknown curve", |oid| catalog::curve_oid(&oid.to_id_string()));
            (format!("ECDSA {curve}"), None, Quantum::Vulnerable)
        }
        // Signature OIDs double as key OIDs for EdDSA, ML-DSA and SLH-DSA.
        other => {
            let (name, quantum) = catalog::signature_oid(other);
            (name, None, quantum)
        }
    }
}
