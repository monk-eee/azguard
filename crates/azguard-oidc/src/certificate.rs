//! Certificates registered on an application, and the client assertions signed with them.
//!
//! Entra lets a confidential client prove who it is with a JWT signed by its own
//! certificate. The Azure SQL engine does this before it calls Microsoft Graph, and so do
//! `ClientCertificateCredential` and MSAL's `WithCertificate`.

use crate::error::OidcError;
use crate::keys::{parse_pkcs1_rsa_public_key, read_der_tlv};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ring::digest;
use ring::signature::{
    RSA_PKCS1_2048_8192_SHA256, RSA_PSS_2048_8192_SHA256, RsaPublicKeyComponents,
};
use serde_json::Value;

/// DER content of the rsaEncryption OID, 1.2.840.113549.1.1.1.
const RSA_ENCRYPTION_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// The public half of an X.509 certificate with an RSA key of at least 2048 bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertificate {
    der: Vec<u8>,
    n: Vec<u8>,
    e: Vec<u8>,
}

impl ClientCertificate {
    /// Reads one certificate from PEM, or from the base64 DER inside a PEM block.
    ///
    /// The validity dates are not checked, so a frozen test clock keeps working.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::InvalidCertificate`] if the text holds a private key, more than
    /// one certificate, or anything other than an RSA certificate of 2048 to 8192 bits.
    pub fn parse(text: &str) -> Result<Self, OidcError> {
        if text.contains("PRIVATE KEY") {
            return Err(OidcError::InvalidCertificate(
                "expected a certificate, not a private key",
            ));
        }
        let body = match text.split_once("-----BEGIN CERTIFICATE-----") {
            Some((_, rest)) => {
                let (body, after) = rest
                    .split_once("-----END CERTIFICATE-----")
                    .ok_or(OidcError::InvalidCertificate("unterminated PEM block"))?;
                if after.contains("-----BEGIN") {
                    return Err(OidcError::InvalidCertificate("expected one certificate"));
                }
                body
            }
            None => text,
        };
        let compact: String = body.split_whitespace().collect();
        let der = STANDARD
            .decode(compact)
            .map_err(|_| OidcError::InvalidCertificate("not PEM or base64 DER"))?;
        let (n, e) =
            rsa_public_key(&der).ok_or(OidcError::InvalidCertificate("not an RSA certificate"))?;
        if !(256..=1024).contains(&n.len()) {
            return Err(OidcError::InvalidCertificate(
                "the RSA key must have 2048 to 8192 bits",
            ));
        }
        let (n, e) = (n.to_vec(), e.to_vec());
        Ok(Self { der, n, e })
    }

    /// Base64 DER, the form Azguard stores.
    #[must_use]
    pub fn to_base64(&self) -> String {
        STANDARD.encode(&self.der)
    }

    /// Base64url SHA-1 thumbprint, as sent in a JWT `x5t` header.
    #[must_use]
    pub fn x5t(&self) -> String {
        thumbprint(&digest::SHA1_FOR_LEGACY_USE_ONLY, &self.der)
    }

    /// Base64url SHA-256 thumbprint, as sent in a JWT `x5t#S256` header.
    #[must_use]
    pub fn x5t_s256(&self) -> String {
        thumbprint(&digest::SHA256, &self.der)
    }
}

/// Verifies a client assertion against an application's registered certificates and returns
/// its claims. The caller still has to check the issuer, subject, audience and lifetime.
///
/// # Errors
///
/// Returns [`OidcError`] if the JWT is malformed, uses an algorithm other than `RS256` or
/// `PS256`, or no registered certificate produced the signature.
pub fn verify_certificate_assertion(
    assertion: &str,
    certificates: &[ClientCertificate],
) -> Result<Value, OidcError> {
    if assertion.len() > crate::claims::MAX_JWT_BYTES {
        return Err(OidcError::MalformedJwt("token length out of bounds"));
    }
    let mut parts = assertion.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(OidcError::MalformedJwt("expected 3 JWS segments"));
    };
    let head: Value = serde_json::from_slice(&decode(header)?)?;
    let algorithm = match head["alg"].as_str() {
        Some("RS256") => &RSA_PKCS1_2048_8192_SHA256,
        Some("PS256") => &RSA_PSS_2048_8192_SHA256,
        _ => return Err(OidcError::InvalidSignature),
    };
    // SQL sends only `x5t`, and newer MSAL versions only `x5t#S256`. A thumbprint narrows the
    // search; the signature is what proves possession of the key.
    let named = |certificate: &&ClientCertificate| {
        head["x5t"]
            .as_str()
            .is_none_or(|value| same_thumbprint(value, &certificate.x5t()))
            && head["x5t#S256"]
                .as_str()
                .is_none_or(|value| same_thumbprint(value, &certificate.x5t_s256()))
    };
    let signature = decode(signature)?;
    let input = format!("{header}.{payload}");
    let signed = certificates.iter().filter(named).any(|certificate| {
        RsaPublicKeyComponents {
            n: &certificate.n,
            e: &certificate.e,
        }
        .verify(algorithm, input.as_bytes(), &signature)
        .is_ok()
    });
    if !signed {
        return Err(OidcError::InvalidSignature);
    }
    Ok(serde_json::from_slice(&decode(payload)?)?)
}

fn decode(segment: &str) -> Result<Vec<u8>, OidcError> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| OidcError::InvalidBase64)
}

/// Compares a thumbprint from a JWT header with one of ours, which is unpadded base64url. MSAL
/// for Python keeps the padding, and MSAL for Java uses the standard base64 alphabet.
fn same_thumbprint(sent: &str, ours: &str) -> bool {
    sent.trim_end_matches('=')
        .bytes()
        .map(|byte| match byte {
            b'+' => b'-',
            b'/' => b'_',
            other => other,
        })
        .eq(ours.bytes())
}

fn thumbprint(algorithm: &'static digest::Algorithm, der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(algorithm, der))
}

/// Walks `Certificate.tbsCertificate.subjectPublicKeyInfo` to the RSA modulus and exponent.
fn rsa_public_key(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (certificate, trailing) = read_der_tlv(der, 0x30)?;
    let (tbs, _) = read_der_tlv(certificate, 0x30)?;
    let tbs = read_der_tlv(tbs, 0xa0).map_or(tbs, |(_, rest)| rest);
    let (_, tbs) = read_der_tlv(tbs, 0x02)?; // serialNumber
    let (_, tbs) = read_der_tlv(tbs, 0x30)?; // signature
    let (_, tbs) = read_der_tlv(tbs, 0x30)?; // issuer
    let (_, tbs) = read_der_tlv(tbs, 0x30)?; // validity
    let (_, tbs) = read_der_tlv(tbs, 0x30)?; // subject
    let (spki, _) = read_der_tlv(tbs, 0x30)?;
    let (algorithm, spki) = read_der_tlv(spki, 0x30)?;
    let (oid, _) = read_der_tlv(algorithm, 0x06)?;
    let (bits, _) = read_der_tlv(spki, 0x03)?;
    let (&unused_bits, key) = bits.split_first()?;
    if !trailing.is_empty() || oid != RSA_ENCRYPTION_OID || unused_bits != 0 {
        return None;
    }
    parse_pkcs1_rsa_public_key(key)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::keys::{RsaSigningKey, wrap_der};
    use base64::engine::general_purpose::URL_SAFE;
    use serde_json::json;

    fn certificate(key: &RsaSigningKey) -> ClientCertificate {
        ClientCertificate::parse(&key.to_jwk(None).x5c[0]).expect("certificate")
    }

    fn sign(key: &RsaSigningKey, header: &Value, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = key.sign_rs256(input.as_bytes()).expect("sign");
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    #[test]
    fn reads_pem_and_base64_and_refuses_everything_else() {
        let key = RsaSigningKey::generate().expect("key");
        let base64 = key.to_jwk(None).x5c.remove(0);
        let pem = format!("-----BEGIN CERTIFICATE-----\n{base64}\n-----END CERTIFICATE-----\n");
        let parsed = ClientCertificate::parse(&pem).expect("pem");
        assert_eq!(parsed, ClientCertificate::parse(&base64).expect("base64"));
        assert_eq!(parsed.x5t(), key.x5t());
        assert_eq!(parsed.to_base64(), base64);

        for bad in [
            "",
            "not a certificate",
            "MAA=",
            "-----BEGIN CERTIFICATE-----\nMAA=",
            "-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----",
            &format!("{pem}{pem}"),
            &base64[..base64.len() - 8],
        ] {
            assert!(ClientCertificate::parse(bad).is_err(), "accepted {bad:.40}");
        }
    }

    #[test]
    fn a_large_certificate_works_like_a_small_one() {
        let key = RsaSigningKey::generate().expect("key");
        let der = STANDARD
            .decode(&key.to_jwk(None).x5c[0])
            .expect("certificate");
        // Add a 40 KB extensions field, as a certificate with many names has.
        let (certificate, _) = read_der_tlv(&der, 0x30).expect("certificate");
        let (tbs, signature) = read_der_tlv(certificate, 0x30).expect("tbs");
        let padded = [tbs, &wrap_der(0xa3, &[0; 40_000])].concat();
        let large = wrap_der(0x30, &[&wrap_der(0x30, &padded), signature].concat());

        let large = ClientCertificate::parse(&STANDARD.encode(large)).expect("large certificate");
        let assertion = sign(
            &key,
            &json!({ "alg": "RS256", "x5t": large.x5t() }),
            &json!({}),
        );
        assert!(verify_certificate_assertion(&assertion, &[large]).is_ok());
    }

    #[test]
    fn finds_the_certificate_however_a_library_writes_its_thumbprint() {
        let key = RsaSigningKey::generate().expect("key");
        let registered = [certificate(&key)];
        for (name, digest) in [
            (
                "x5t",
                digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &registered[0].der),
            ),
            (
                "x5t#S256",
                digest::digest(&digest::SHA256, &registered[0].der),
            ),
        ] {
            for sent in [
                URL_SAFE_NO_PAD.encode(digest),
                URL_SAFE.encode(digest),
                STANDARD.encode(digest),
            ] {
                let header = json!({ "alg": "RS256", (name): sent });
                let assertion = sign(&key, &header, &json!({}));
                assert!(
                    verify_certificate_assertion(&assertion, &registered).is_ok(),
                    "{header}"
                );
            }
        }
        let header = json!({ "alg": "RS256", "x5t": "=" });
        let assertion = sign(&key, &header, &json!({}));
        assert!(verify_certificate_assertion(&assertion, &registered).is_err());
    }

    #[test]
    fn accepts_only_assertions_signed_by_a_registered_certificate() {
        let key = RsaSigningKey::generate().expect("key");
        let other = RsaSigningKey::generate().expect("other");
        let certificates = [certificate(&other), certificate(&key)];
        let claims = json!({ "iss": "app", "exp": "1" });

        // The Azure SQL engine sends no `kid`.
        let sql = json!({ "alg": "RS256", "typ": "JWT", "x5t": key.x5t() });
        let verified = verify_certificate_assertion(&sign(&key, &sql, &claims), &certificates);
        assert_eq!(verified.expect("sql assertion"), claims);
        let s256 = json!({ "alg": "RS256", "x5t#S256": certificate(&key).x5t_s256() });
        assert!(verify_certificate_assertion(&sign(&key, &s256, &claims), &certificates).is_ok());

        let stranger = RsaSigningKey::generate().expect("stranger");
        for (signer, header) in [
            (&stranger, json!({ "alg": "RS256" })),
            (&stranger, sql.clone()),
            (&key, json!({ "alg": "RS256", "x5t": other.x5t() })),
            (&key, json!({ "alg": "none" })),
            (&key, json!({ "alg": "PS256" })),
        ] {
            let forged = sign(signer, &header, &claims);
            assert!(
                verify_certificate_assertion(&forged, &certificates).is_err(),
                "accepted {header}"
            );
        }
        assert!(verify_certificate_assertion(&sign(&key, &sql, &claims), &[]).is_err());
    }
}
