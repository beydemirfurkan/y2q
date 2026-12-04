//! Reads algorithms out of X.509 certificates and public keys.

use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;
use x509_parser::x509::{SubjectPublicKeyInfo, X509Name};

use crate::catalog::{self, Quantum};
use crate::model::{Algorithm, Certificate};

pub fn certificate(der: &[u8]) -> Option<Certificate> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let (signature, signature_quantum) = catalog::signature_oid(&cert.signature_algorithm.algorithm.to_id_string());
    let (key, key_bits, key_quantum) = describe_key(cert.public_key());
    Some(Certificate {
        subject: common_name(cert.subject()),
        issuer: common_name(cert.issuer()),
        not_after: crate::timestamp::rfc3339(cert.validity().not_after.timestamp()),
        key: Algorithm { name: key, quantum: key_quantum },
        key_bits,
        signature: Algorithm { name: signature, quantum: signature_quantum },
    })
}

/// True when the certificate names itself as its issuer. Nothing relies on
/// the signature of such a certificate: it is trusted, or not, as a whole.
pub fn is_self_signed(der: &[u8]) -> bool {
    X509Certificate::from_der(der).is_ok_and(|(_, cert)| cert.subject().as_raw() == cert.issuer().as_raw())
}

/// A certificate signing request: who asks, for which key, signed how.
pub struct Request {
    pub subject: String,
    pub key: Algorithm,
    pub key_bits: Option<u32>,
    pub signature: Algorithm,
}

pub fn certification_request(der: &[u8]) -> Option<Request> {
    let (_, csr) = X509CertificationRequest::from_der(der).ok()?;
    let info = &csr.certification_request_info;
    let (signature, signature_quantum) = catalog::signature_oid(&csr.signature_algorithm.algorithm.to_id_string());
    let (key, key_bits, key_quantum) = describe_key(&info.subject_pki);
    Some(Request {
        subject: common_name(&info.subject),
        key: Algorithm { name: key, quantum: key_quantum },
        key_bits,
        signature: Algorithm { name: signature, quantum: signature_quantum },
    })
}

/// Name, size in bits when it matters, and quantum status of a DER-encoded
/// SubjectPublicKeyInfo (the body of a `PUBLIC KEY` PEM block).
pub fn public_key(der: &[u8]) -> Option<(String, Option<u32>, Quantum)> {
    let (_, spki) = SubjectPublicKeyInfo::from_der(der).ok()?;
    Some(describe_key(&spki))
}

fn common_name(name: &X509Name<'_>) -> String {
    name.iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| name.to_string())
}

fn describe_key(spki: &SubjectPublicKeyInfo<'_>) -> (String, Option<u32>, Quantum) {
    let oid = spki.algorithm.algorithm.to_id_string();
    let curve = || spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).map(|oid| oid.to_id_string());
    let bits = match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => Some(rsa.key_size() as u32),
        _ => None,
    };
    catalog::key_oid(&oid, curve().as_deref(), bits)
}
