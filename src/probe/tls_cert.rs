//! Completes one real TLS handshake to read the protocol version, the cipher
//! suite, the key exchange group and the certificate chain (which TLS 1.3
//! sends encrypted).

use std::io;
use std::sync::Arc;
use std::time::Duration;

use super::connect;
use crate::model::Certificate;
use crate::x509;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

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
    let certificates =
        conn.peer_certificates().unwrap_or_default().iter().filter_map(|der| x509::certificate(der.as_ref())).collect();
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
