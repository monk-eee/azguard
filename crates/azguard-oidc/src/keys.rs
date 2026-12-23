//! Pure-Rust RSA-2048 key generation, PKCS#8 DER encoding, and `ring`-backed RS256 signing.
//!
//! Key generation uses `ring::rand::SystemRandom` and `num-bigint` (40-round Miller-Rabin) to
//! produce standard PKCS#8 DER, which is immediately loaded and validated by
//! `ring::signature::RsaKeyPair::from_pkcs8`. All RS256 signing and verification run through
//! `ring`'s constant-time implementation with zero `unsafe` code in this crate.

use crate::error::OidcError;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer as _;
use num_traits::{One as _, Zero as _};
use ring::digest;
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{
    KeyPair as _, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, RsaKeyPair, UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;

/// RSA modulus bit length for generated signing keys.
pub const RSA_BITS: usize = 2048;
const PRIME_BITS: usize = RSA_BITS / 2;
const PRIME_BYTES: usize = PRIME_BITS / 8;
const PUBLIC_EXPONENT: u32 = 65_537;
const MILLER_RABIN_ROUNDS: usize = 40;
const MAX_PRIME_CANDIDATES: usize = 10_000;

/// Small primes used to reject composite candidates before Miller-Rabin.
const SMALL_PRIMES: &[u32] = &[
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251,
];

/// An Entra-compatible RSA signing key backed by `ring::signature::RsaKeyPair`.
#[derive(Clone)]
pub struct RsaSigningKey {
    kid: String,
    x5t: String,
    x5c_b64: String,
    n_b64: String,
    e_b64: String,
    key_pair: Arc<RsaKeyPair>,
    pkcs8_der: Arc<Vec<u8>>,
}

impl fmt::Debug for RsaSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaSigningKey")
            .field("kid", &self.kid)
            .field("x5t", &self.x5t)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// Public RSA JWK serialized in Entra `/{tenant}/discovery/v2.0/keys`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RsaJwk {
    pub kty: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub alg: String,
    pub kid: String,
    pub x5t: String,
    pub n: String,
    pub e: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub x5c: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
}

/// Standard JSON Web Key Set wrapper.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwksDocument {
    pub keys: Vec<RsaJwk>,
}

impl RsaSigningKey {
    /// Generates a fresh 2048-bit RSA signing key and verifies it via `ring`.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError`] if OS randomness or key parameter construction fails.
    pub fn generate() -> Result<Self, OidcError> {
        let rng = SystemRandom::new();
        let e = BigUint::from(PUBLIC_EXPONENT);

        let p = generate_prime(&rng, &e)?;
        let q = loop {
            let candidate = generate_prime(&rng, &e)?;
            if candidate != p {
                break candidate;
            }
        };

        // Order p > q so CRT parameters remain canonical.
        let (p, q) = if p > q { (p, q) } else { (q, p) };
        let n = &p * &q;
        let p_minus_1 = &p - BigUint::one();
        let q_minus_1 = &q - BigUint::one();
        let lambda = p_minus_1.lcm(&q_minus_1);
        let d = mod_inverse(&e, &lambda).ok_or(OidcError::KeyGeneration("e not invertible"))?;
        let dp = &d % &p_minus_1;
        let dq = &d % &q_minus_1;
        let qinv = mod_inverse(&q, &p).ok_or(OidcError::KeyGeneration("q not invertible mod p"))?;

        let pkcs1 = encode_pkcs1_rsa_private_key(&n, &e, &d, &p, &q, &dp, &dq, &qinv);
        let pkcs8 = encode_pkcs8_rsa_private_key(&pkcs1);
        Self::from_pkcs8(pkcs8, None)
    }

    /// Loads an RSA signing key from PKCS#8 DER bytes, validating via `ring`.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::InvalidPkcs8`] if `ring` rejects the DER bytes.
    pub fn from_pkcs8(pkcs8_der: Vec<u8>, kid: Option<String>) -> Result<Self, OidcError> {
        let key_pair = RsaKeyPair::from_pkcs8(&pkcs8_der).map_err(|_| OidcError::InvalidPkcs8)?;
        let pub_bytes = key_pair.public_key().as_ref();
        let (modulus, exponent) =
            parse_pkcs1_rsa_public_key(pub_bytes).ok_or(OidcError::InvalidPkcs8)?;
        let n_b64 = URL_SAFE_NO_PAD.encode(modulus);
        let e_b64 = URL_SAFE_NO_PAD.encode(exponent);

        // Derive a stable, collision-resistant kid and a deterministic self-signed X.509v3
        // certificate (`x5c`) whose SHA-1 thumbprint forms the RFC 7517 / Entra `x5t` claim.
        let sha256 = digest::digest(&digest::SHA256, pub_bytes);
        let kid = kid
            .unwrap_or_else(|| format!("azg-{}", URL_SAFE_NO_PAD.encode(&sha256.as_ref()[..12])));
        let cert_der = build_self_signed_x509_der(&key_pair, pub_bytes, sha256.as_ref())?;
        let sha1 = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &cert_der);
        let x5t = URL_SAFE_NO_PAD.encode(sha1.as_ref());
        let x5c_b64 = STANDARD.encode(&cert_der);

        Ok(Self {
            kid,
            x5t,
            x5c_b64,
            n_b64,
            e_b64,
            key_pair: Arc::new(key_pair),
            pkcs8_der: Arc::new(pkcs8_der),
        })
    }

    /// Key identifier (`kid`) placed in JWT headers and JWKS entries.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Base64URL-encoded SHA-1 public key thumbprint (`x5t`) expected by Entra/MISE clients.
    #[must_use]
    pub fn x5t(&self) -> &str {
        &self.x5t
    }

    /// Raw PKCS#8 DER bytes for secure persistence.
    #[must_use]
    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der
    }

    /// Exports the public RSA key as an Entra-compatible JWK.
    #[must_use]
    pub fn to_jwk(&self, issuer_template: Option<String>) -> RsaJwk {
        RsaJwk {
            kty: "RSA".to_owned(),
            key_use: "sig".to_owned(),
            alg: "RS256".to_owned(),
            kid: self.kid.clone(),
            x5t: self.x5t.clone(),
            n: self.n_b64.clone(),
            e: self.e_b64.clone(),
            x5c: vec![self.x5c_b64.clone()],
            issuer: issuer_template,
        }
    }

    /// Signs `signing_input` using constant-time `RS256` (`RSASSA-PKCS1-v1_5` with SHA-256).
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::SigningFailed`] if `ring` refuses to sign.
    pub fn sign_rs256(&self, signing_input: &[u8]) -> Result<Vec<u8>, OidcError> {
        let rng = SystemRandom::new();
        let mut sig = vec![0u8; self.key_pair.public().modulus_len()];
        self.key_pair
            .sign(&RSA_PKCS1_SHA256, &rng, signing_input, &mut sig)
            .map_err(|_| OidcError::SigningFailed)?;
        Ok(sig)
    }

    /// Verifies an `RS256` signature against this key's public components.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::InvalidSignature`] on any mismatch.
    pub fn verify_rs256(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), OidcError> {
        UnparsedPublicKey::new(
            &RSA_PKCS1_2048_8192_SHA256,
            self.key_pair.public_key().as_ref(),
        )
        .verify(signing_input, signature)
        .map_err(|_| OidcError::InvalidSignature)
    }
}

pub(crate) fn parse_pkcs1_rsa_public_key(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (seq, rest) = read_der_tlv(der, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (n_raw, after_n) = read_der_tlv(seq, 0x02)?;
    let (e_raw, after_e) = read_der_tlv(after_n, 0x02)?;
    if !after_e.is_empty() {
        return None;
    }
    let n = strip_leading_zero(n_raw);
    let e = strip_leading_zero(e_raw);
    (!n.is_empty() && !e.is_empty()).then_some((n, e))
}

fn strip_leading_zero(bytes: &[u8]) -> &[u8] {
    match bytes.strip_prefix(&[0u8]) {
        Some(rest) if !rest.is_empty() => rest,
        _ => bytes,
    }
}

pub(crate) fn read_der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag != expected_tag {
        return None;
    }
    let (&first_len, rest) = rest.split_first()?;
    let (len, body) = if first_len < 0x80 {
        (usize::from(first_len), rest)
    } else {
        let count = usize::from(first_len & 0x7F);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..count] {
            len = (len << 8) | usize::from(b);
        }
        (len, &rest[count..])
    };
    if body.len() < len {
        return None;
    }
    Some(body.split_at(len))
}

/// Verifies an `RS256` signature against a public [`RsaJwk`].
///
/// # Errors
///
/// Returns [`OidcError::InvalidBase64`] or [`OidcError::InvalidSignature`].
pub fn verify_rs256_jwk(
    jwk: &RsaJwk,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), OidcError> {
    if jwk.kty != "RSA" || jwk.alg != "RS256" {
        return Err(OidcError::InvalidSignature);
    }
    let n = URL_SAFE_NO_PAD
        .decode(&jwk.n)
        .map_err(|_| OidcError::InvalidBase64)?;
    let e = URL_SAFE_NO_PAD
        .decode(&jwk.e)
        .map_err(|_| OidcError::InvalidBase64)?;
    ring::signature::RsaPublicKeyComponents { n, e }
        .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input, signature)
        .map_err(|_| OidcError::InvalidSignature)
}

fn generate_prime(rng: &SystemRandom, e: &BigUint) -> Result<BigUint, OidcError> {
    let mut buf = [0u8; PRIME_BYTES];
    for _ in 0..MAX_PRIME_CANDIDATES {
        rng.fill(&mut buf).map_err(|_| OidcError::RngFailure)?;
        // Set top two bits so p * q is guaranteed to be exact 2048 bits, and set LSB for odd.
        buf[0] |= 0xC0;
        buf[PRIME_BYTES - 1] |= 0x01;
        let candidate = BigUint::from_bytes_be(&buf);

        if has_small_factor(&candidate) {
            continue;
        }
        let c_minus_1 = &candidate - BigUint::one();
        if c_minus_1.gcd(e) != BigUint::one() {
            continue;
        }
        if is_probable_prime(&candidate, rng)? {
            return Ok(candidate);
        }
    }
    Err(OidcError::KeyGeneration(
        "exceeded candidate limit searching for prime",
    ))
}

fn has_small_factor(n: &BigUint) -> bool {
    SMALL_PRIMES
        .iter()
        .any(|&p| (n % BigUint::from(p)).is_zero())
}

fn is_probable_prime(n: &BigUint, rng: &SystemRandom) -> Result<bool, OidcError> {
    let one = BigUint::one();
    let two = BigUint::from(2u8);
    if *n < two {
        return Ok(false);
    }
    let n_minus_1 = n - &one;
    let s = n_minus_1.trailing_zeros().unwrap_or(0);
    let d = &n_minus_1 >> s;

    let mut witness_buf = [0u8; PRIME_BYTES];
    let range = n - BigUint::from(3u8);
    for _ in 0..MILLER_RABIN_ROUNDS {
        rng.fill(&mut witness_buf)
            .map_err(|_| OidcError::RngFailure)?;
        let a = (BigUint::from_bytes_be(&witness_buf) % &range) + &two;
        let mut x = a.modpow(&d, n);
        if x == one || x == n_minus_1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = x.modpow(&two, n);
            if x == n_minus_1 {
                composite = false;
                break;
            }
        }
        if composite {
            return Ok(false);
        }
    }
    Ok(true)
}

fn mod_inverse(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    let a_i = BigInt::from_biguint(Sign::Plus, a.clone());
    let m_i = BigInt::from_biguint(Sign::Plus, m.clone());
    let egcd = a_i.extended_gcd(&m_i);
    if egcd.gcd != BigInt::one() {
        return None;
    }
    let mut x = egcd.x % &m_i;
    if x.sign() == Sign::Minus {
        x += &m_i;
    }
    x.to_biguint()
}

#[allow(clippy::too_many_arguments)]
fn encode_pkcs1_rsa_private_key(
    n: &BigUint,
    e: &BigUint,
    d: &BigUint,
    p: &BigUint,
    q: &BigUint,
    dp: &BigUint,
    dq: &BigUint,
    qinv: &BigUint,
) -> Vec<u8> {
    let mut seq = Vec::with_capacity(1400);
    push_der_integer(&mut seq, &[0]); // version = 0
    for part in [n, e, d, p, q, dp, dq, qinv] {
        push_der_integer(&mut seq, &part.to_bytes_be());
    }
    wrap_der(0x30, &seq)
}

fn encode_pkcs8_rsa_private_key(pkcs1: &[u8]) -> Vec<u8> {
    // AlgorithmIdentifier for rsaEncryption OID 1.2.840.113549.1.1.1 + NULL params.
    const RSA_ALG_ID: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut body = Vec::with_capacity(pkcs1.len() + 32);
    push_der_integer(&mut body, &[0]); // version = 0
    body.extend_from_slice(RSA_ALG_ID);
    body.extend_from_slice(&wrap_der(0x04, pkcs1)); // OCTET STRING
    wrap_der(0x30, &body)
}

/// Builds a deterministic self-signed DER X.509v3 certificate for JWK `x5c` / `x5t` parity.
fn build_self_signed_x509_der(
    key_pair: &RsaKeyPair,
    pkcs1_pub_der: &[u8],
    pub_sha256: &[u8],
) -> Result<Vec<u8>, OidcError> {
    // sha256WithRSAEncryption OID 1.2.840.113549.1.1.11 + NULL.
    const SHA256_RSA_ALG_ID: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    ];
    // rsaEncryption OID 1.2.840.113549.1.1.1 + NULL.
    const RSA_ALG_ID: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    // DN: CN=azguard-signing (OID 2.5.4.3, UTF8String).
    let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
    atv.extend_from_slice(&wrap_der(0x0c, b"azguard-signing"));
    let name = wrap_der(0x30, &wrap_der(0x31, &wrap_der(0x30, &atv)));

    // Validity: 2024-01-01T00:00:00Z .. 2099-12-31T23:59:59Z (covers all test clocks).
    let mut validity_inner = wrap_der(0x17, b"240101000000Z");
    validity_inner.extend_from_slice(&wrap_der(0x18, b"20991231235959Z"));
    let validity = wrap_der(0x30, &validity_inner);

    // SubjectPublicKeyInfo: SEQUENCE { rsaEncryption, BIT STRING (0 unused bits || PKCS#1 pub) }.
    let mut pub_bits = Vec::with_capacity(pkcs1_pub_der.len() + 1);
    pub_bits.push(0x00);
    pub_bits.extend_from_slice(pkcs1_pub_der);
    let mut spki_inner = Vec::with_capacity(RSA_ALG_ID.len() + pub_bits.len() + 8);
    spki_inner.extend_from_slice(RSA_ALG_ID);
    spki_inner.extend_from_slice(&wrap_der(0x03, &pub_bits));
    let spki = wrap_der(0x30, &spki_inner);

    // Deterministic positive 16-byte serial derived from the public key's SHA-256.
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&pub_sha256[..16]);
    serial[0] = (serial[0] & 0x7f) | 0x01;

    let mut tbs_inner = Vec::with_capacity(pkcs1_pub_der.len() + 128);
    tbs_inner.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]); // version v3 (2)
    push_der_integer(&mut tbs_inner, &serial);
    tbs_inner.extend_from_slice(SHA256_RSA_ALG_ID);
    tbs_inner.extend_from_slice(&name); // issuer
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&name); // subject
    tbs_inner.extend_from_slice(&spki);
    let tbs = wrap_der(0x30, &tbs_inner);

    let rng = SystemRandom::new();
    let mut sig = vec![0u8; key_pair.public().modulus_len()];
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, &tbs, &mut sig)
        .map_err(|_| OidcError::SigningFailed)?;

    let mut sig_bits = Vec::with_capacity(sig.len() + 1);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(&sig);

    let mut cert_inner = Vec::with_capacity(tbs.len() + sig_bits.len() + 32);
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(SHA256_RSA_ALG_ID);
    cert_inner.extend_from_slice(&wrap_der(0x03, &sig_bits));
    Ok(wrap_der(0x30, &cert_inner))
}

fn push_der_integer(out: &mut Vec<u8>, bytes: &[u8]) {
    let trimmed = match bytes.iter().position(|&b| b != 0) {
        Some(pos) => &bytes[pos..],
        None => &[0u8],
    };
    let needs_pad = (trimmed[0] & 0x80) != 0;
    let len = trimmed.len() + usize::from(needs_pad);
    out.push(0x02);
    push_der_len(out, len);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

pub(crate) fn wrap_der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    push_der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_rsa2048_pkcs8_and_round_trips_rs256() {
        let key = RsaSigningKey::generate().expect("keygen");
        let reloaded =
            RsaSigningKey::from_pkcs8(key.pkcs8_der().to_vec(), Some(key.kid().to_owned()))
                .expect("reload");
        assert_eq!(key.kid(), reloaded.kid());
        assert_eq!(key.x5t(), reloaded.x5t());

        let jwk = key.to_jwk(Some("https://azguard/{tenantid}/v2.0".to_owned()));
        assert_eq!(jwk.kty, "RSA");
        assert_eq!(jwk.alg, "RS256");
        assert_eq!(jwk.key_use, "sig");
        assert_eq!(jwk.x5c.len(), 1);
        let cert_der = STANDARD.decode(&jwk.x5c[0]).expect("x5c b64");
        assert_eq!(cert_der[0], 0x30);
        assert_eq!(
            jwk.x5t,
            URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &cert_der))
        );
        assert_eq!(jwk.x5c, reloaded.to_jwk(None).x5c);
        let n_bytes = URL_SAFE_NO_PAD.decode(&jwk.n).expect("n b64");
        assert_eq!(n_bytes.len(), 256);

        let msg = b"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ";
        let sig = key.sign_rs256(msg).expect("sign");
        assert_eq!(sig.len(), 256);
        reloaded.verify_rs256(msg, &sig).expect("verify key");
        verify_rs256_jwk(&jwk, msg, &sig).expect("verify jwk");

        let mut tampered = sig.clone();
        tampered[0] ^= 0xFF;
        assert!(verify_rs256_jwk(&jwk, msg, &tampered).is_err());

        let dbg = format!("{key:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(&jwk.n));
    }
}
