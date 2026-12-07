//! Pure-Rust X.509 certificate parsing, signing keys, digest computation, and signature
//! verification backed by `ring`, `der`, `spki`, and `pem-rfc7468`.

use std::fmt;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use der::asn1::{ContextSpecific, ObjectIdentifier, UintRef};
use der::{Decode, Reader, SliceReader, Tag, TagNumber, Tagged};
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED,
    ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384,
    RSA_PKCS1_2048_8192_SHA512, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, RsaKeyPair,
    RsaPublicKeyComponents, UnparsedPublicKey,
};
use spki::SubjectPublicKeyInfoRef;
use zeroize::Zeroizing;

use crate::error::{Result, Saml2Error};

/// Smallest accepted RSA modulus, counted in significant bits.
const MIN_RSA_BITS: usize = 2048;
/// Largest accepted RSA modulus, counted in significant bits (bounds verification cost).
const MAX_RSA_BITS: usize = 8192;

const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");

/// XML-DSig `RSA-SHA256` signature algorithm URI.
pub const ALG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
/// XML-DSig `RSA-SHA384` signature algorithm URI.
pub const ALG_RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
/// XML-DSig `RSA-SHA512` signature algorithm URI.
pub const ALG_RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
/// XML-DSig `ECDSA-SHA256` (P-256) signature algorithm URI.
pub const ALG_ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
/// XML-DSig `ECDSA-SHA384` (P-384) signature algorithm URI.
pub const ALG_ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";

/// XML-DSig `SHA-256` digest algorithm URI.
pub const DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
/// XML-DSig `SHA-384` digest algorithm URI.
pub const DIGEST_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
/// XML-DSig `SHA-512` digest algorithm URI.
pub const DIGEST_SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";

/// Supported asymmetric XML-DSig and HTTP-Redirect signature algorithms.
///
/// SHA-1 (`rsa-sha1`, `dsa-sha1`), symmetric `hmac-*`, and unknown URIs are unconditionally
/// rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// RSA PKCS#1 v1.5 with SHA-256 (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`).
    RsaSha256,
    /// RSA PKCS#1 v1.5 with SHA-384 (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha384`).
    RsaSha384,
    /// RSA PKCS#1 v1.5 with SHA-512 (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha512`).
    RsaSha512,
    /// ECDSA P-256 with SHA-256 (`http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256`), IEEE
    /// P1363 raw `r || s` encoding per RFC 4050 / XML-DSig 1.1.
    EcdsaSha256,
    /// ECDSA P-384 with SHA-384 (`http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384`), IEEE
    /// P1363 raw `r || s` encoding per RFC 4050 / XML-DSig 1.1.
    EcdsaSha384,
}

impl SignatureAlgorithm {
    /// Parses an XML-DSig signature algorithm URI, rejecting SHA-1, HMAC, and unknown URIs.
    pub fn from_uri(uri: &str) -> Result<Self> {
        match uri {
            ALG_RSA_SHA256 => Ok(Self::RsaSha256),
            ALG_RSA_SHA384 => Ok(Self::RsaSha384),
            ALG_RSA_SHA512 => Ok(Self::RsaSha512),
            ALG_ECDSA_SHA256 => Ok(Self::EcdsaSha256),
            ALG_ECDSA_SHA384 => Ok(Self::EcdsaSha384),
            other => Err(Saml2Error::UnsupportedAlgorithm(other.to_owned())),
        }
    }

    /// Returns the XML-DSig algorithm URI.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::RsaSha256 => ALG_RSA_SHA256,
            Self::RsaSha384 => ALG_RSA_SHA384,
            Self::RsaSha512 => ALG_RSA_SHA512,
            Self::EcdsaSha256 => ALG_ECDSA_SHA256,
            Self::EcdsaSha384 => ALG_ECDSA_SHA384,
        }
    }

    /// Default set of allowed modern asymmetric signature algorithms (no SHA-1, no HMAC).
    #[must_use]
    pub fn default_allowed() -> Vec<Self> {
        vec![
            Self::RsaSha256,
            Self::RsaSha384,
            Self::RsaSha512,
            Self::EcdsaSha256,
            Self::EcdsaSha384,
        ]
    }
}

/// Supported XML-DSig digest algorithms (SHA-2 family only; SHA-1 is rejected).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    /// SHA-256 (`http://www.w3.org/2001/04/xmlenc#sha256`).
    Sha256,
    /// SHA-384 (`http://www.w3.org/2001/04/xmldsig-more#sha384`).
    Sha384,
    /// SHA-512 (`http://www.w3.org/2001/04/xmlenc#sha512`).
    Sha512,
}

impl DigestAlgorithm {
    /// Parses an XML-DSig digest algorithm URI, rejecting SHA-1 and unknown URIs.
    pub fn from_uri(uri: &str) -> Result<Self> {
        match uri {
            DIGEST_SHA256 => Ok(Self::Sha256),
            DIGEST_SHA384 => Ok(Self::Sha384),
            DIGEST_SHA512 => Ok(Self::Sha512),
            other => Err(Saml2Error::UnsupportedAlgorithm(other.to_owned())),
        }
    }

    /// Returns the XML-DSig digest algorithm URI.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Sha256 => DIGEST_SHA256,
            Self::Sha384 => DIGEST_SHA384,
            Self::Sha512 => DIGEST_SHA512,
        }
    }

    /// Computes the cryptographic digest of `data`.
    #[must_use]
    pub fn compute(self, data: &[u8]) -> Vec<u8> {
        let alg = match self {
            Self::Sha256 => &digest::SHA256,
            Self::Sha384 => &digest::SHA384,
            Self::Sha512 => &digest::SHA512,
        };
        digest::digest(alg, data).as_ref().to_vec()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PublicKeyMaterial {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcP256(Vec<u8>),
    EcP384(Vec<u8>),
}

/// Parsed X.509 certificate used for SAML 2.0 signature verification and SP metadata publication.
///
/// Accepts PEM (`-----BEGIN CERTIFICATE-----`), raw single-line or multi-line Base64 (as embedded
/// in `<ds:X509Certificate>` or `SAML2_IDP_x509`), or raw DER bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct X509Certificate {
    der: Vec<u8>,
    key: PublicKeyMaterial,
}

impl fmt::Debug for X509Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match &self.key {
            PublicKeyMaterial::Rsa { n, .. } => format!("RSA-{}bit", significant_bits(n)),
            PublicKeyMaterial::EcP256(_) => "ECDSA-P256".to_owned(),
            PublicKeyMaterial::EcP384(_) => "ECDSA-P384".to_owned(),
        };
        f.debug_struct("X509Certificate")
            .field("der_len", &self.der.len())
            .field("key_kind", &kind)
            .finish()
    }
}

impl X509Certificate {
    /// Parses an X.509 certificate from PEM or raw Base64 (whitespace ignored).
    ///
    /// PHP equivalent: `OneLogin\Saml2\Utils::formatCert()`.
    pub fn from_pem_or_base64(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(Saml2Error::InvalidKey(
                "X.509 certificate input is empty".to_owned(),
            ));
        }

        if trimmed.contains("-----BEGIN ") {
            let (label, der_bytes) = pem_rfc7468::decode_vec(trimmed.as_bytes())
                .map_err(|err| Saml2Error::InvalidKey(format!("invalid X.509 PEM encoding: {err}")))?;
            if label != "CERTIFICATE" {
                return Err(Saml2Error::InvalidKey(format!(
                    "unsupported PEM label `{label}`; expected `CERTIFICATE`"
                )));
            }
            return Self::from_der(&der_bytes);
        }

        let compact: String = trimmed.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let der_bytes = BASE64_STANDARD
            .decode(compact.as_bytes())
            .map_err(|err| Saml2Error::InvalidKey(format!("invalid X.509 base64: {err}")))?;
        Self::from_der(&der_bytes)
    }

    /// Parses an X.509 certificate from raw DER bytes.
    pub fn from_der(der_bytes: &[u8]) -> Result<Self> {
        let key = parse_x509_cert_spki(der_bytes)?;
        Ok(Self {
            der: der_bytes.to_vec(),
            key,
        })
    }

    /// Returns the raw DER bytes of the certificate.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// Returns the single-line Base64 representation suitable for `<ds:X509Certificate>`.
    #[must_use]
    pub fn to_base64(&self) -> String {
        BASE64_STANDARD.encode(&self.der)
    }

    /// Returns the standard PEM representation (`-----BEGIN CERTIFICATE-----`).
    pub fn to_pem(&self) -> Result<String> {
        pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &self.der)
            .map_err(|err| Saml2Error::InvalidKey(format!("failed to encode PEM: {err}")))
    }

    /// Verifies `signature` over `message` using `algorithm` and this certificate's public key.
    pub fn verify(&self, algorithm: SignatureAlgorithm, message: &[u8], signature: &[u8]) -> Result<()> {
        match (&self.key, algorithm) {
            (PublicKeyMaterial::Rsa { n, e }, SignatureAlgorithm::RsaSha256) => {
                RsaPublicKeyComponents { n, e }
                    .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
                    .map_err(|_| Saml2Error::InvalidSignature)
            }
            (PublicKeyMaterial::Rsa { n, e }, SignatureAlgorithm::RsaSha384) => {
                RsaPublicKeyComponents { n, e }
                    .verify(&RSA_PKCS1_2048_8192_SHA384, message, signature)
                    .map_err(|_| Saml2Error::InvalidSignature)
            }
            (PublicKeyMaterial::Rsa { n, e }, SignatureAlgorithm::RsaSha512) => {
                RsaPublicKeyComponents { n, e }
                    .verify(&RSA_PKCS1_2048_8192_SHA512, message, signature)
                    .map_err(|_| Saml2Error::InvalidSignature)
            }
            (PublicKeyMaterial::EcP256(point), SignatureAlgorithm::EcdsaSha256) => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                    .verify(message, signature)
                    .map_err(|_| Saml2Error::InvalidSignature)
            }
            (PublicKeyMaterial::EcP384(point), SignatureAlgorithm::EcdsaSha384) => {
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)
                    .verify(message, signature)
                    .map_err(|_| Saml2Error::InvalidSignature)
            }
            _ => Err(Saml2Error::InvalidSignature),
        }
    }
}

enum SigningKeyInner {
    Rsa(RsaKeyPair),
    EcP256(EcdsaKeyPair),
    EcP384(EcdsaKeyPair),
}

/// Service Provider asymmetric private signing key (`RSA`, `ECDSA P-256`, or `ECDSA P-384`).
///
/// Always redacted in [`fmt::Debug`]. Temporary DER key buffers are wrapped in [`Zeroizing`].
#[derive(Clone)]
pub struct SigningKey {
    inner: Arc<SigningKeyInner>,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.inner.as_ref() {
            SigningKeyInner::Rsa(_) => "RSA",
            SigningKeyInner::EcP256(_) => "ECDSA-P256",
            SigningKeyInner::EcP384(_) => "ECDSA-P384",
        };
        f.debug_struct("SigningKey")
            .field("kind", &kind)
            .field("material", &"[REDACTED]")
            .finish()
    }
}

impl SigningKey {
    /// Parses a private key from PEM (`PRIVATE KEY` PKCS#8 or `RSA PRIVATE KEY` PKCS#1).
    pub fn from_pem(pem: &str) -> Result<Self> {
        let trimmed = pem.trim();
        if trimmed.is_empty() {
            return Err(Saml2Error::InvalidKey("private key PEM is empty".to_owned()));
        }
        let (label, raw_der) = pem_rfc7468::decode_vec(trimmed.as_bytes())
            .map_err(|_| Saml2Error::InvalidKey("invalid private key PEM encoding".to_owned()))?;
        let der = Zeroizing::new(raw_der);

        match label {
            "PRIVATE KEY" => Self::from_pkcs8_der(&der),
            "RSA PRIVATE KEY" => Self::from_rsa_pkcs1_der(&der),
            other => Err(Saml2Error::InvalidKey(format!(
                "unsupported private key PEM label `{other}`; expected `PRIVATE KEY` or `RSA PRIVATE KEY`"
            ))),
        }
    }

    /// Parses a PKCS#8 DER private key (RSA, ECDSA P-256, or ECDSA P-384).
    pub fn from_pkcs8_der(der_bytes: &[u8]) -> Result<Self> {
        let rng = SystemRandom::new();
        if let Ok(kp) = RsaKeyPair::from_pkcs8(der_bytes) {
            return Ok(Self {
                inner: Arc::new(SigningKeyInner::Rsa(kp)),
            });
        }
        if let Ok(kp) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der_bytes, &rng) {
            return Ok(Self {
                inner: Arc::new(SigningKeyInner::EcP256(kp)),
            });
        }
        if let Ok(kp) = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, der_bytes, &rng) {
            return Ok(Self {
                inner: Arc::new(SigningKeyInner::EcP384(kp)),
            });
        }
        Err(Saml2Error::InvalidKey(
            "unsupported or invalid PKCS#8 private key (expected RSA >= 2048-bit, P-256, or P-384)"
                .to_owned(),
        ))
    }

    /// Parses a PKCS#1 DER RSA private key.
    pub fn from_rsa_pkcs1_der(der_bytes: &[u8]) -> Result<Self> {
        let kp = RsaKeyPair::from_der(der_bytes)
            .map_err(|_| Saml2Error::InvalidKey("invalid PKCS#1 RSA private key DER".to_owned()))?;
        Ok(Self {
            inner: Arc::new(SigningKeyInner::Rsa(kp)),
        })
    }

    /// Returns the default [`SignatureAlgorithm`] matching this private key type.
    #[must_use]
    pub fn default_algorithm(&self) -> SignatureAlgorithm {
        match self.inner.as_ref() {
            SigningKeyInner::Rsa(_) => SignatureAlgorithm::RsaSha256,
            SigningKeyInner::EcP256(_) => SignatureAlgorithm::EcdsaSha256,
            SigningKeyInner::EcP384(_) => SignatureAlgorithm::EcdsaSha384,
        }
    }

    /// Returns `true` when this key can sign with `algorithm` (RSA keys sign `RSA-SHA*`, P-256
    /// keys `ECDSA-SHA256`, P-384 keys `ECDSA-SHA384`).
    #[must_use]
    pub fn supports(&self, algorithm: SignatureAlgorithm) -> bool {
        matches!(
            (self.inner.as_ref(), algorithm),
            (
                SigningKeyInner::Rsa(_),
                SignatureAlgorithm::RsaSha256 | SignatureAlgorithm::RsaSha384 | SignatureAlgorithm::RsaSha512
            ) | (SigningKeyInner::EcP256(_), SignatureAlgorithm::EcdsaSha256)
                | (SigningKeyInner::EcP384(_), SignatureAlgorithm::EcdsaSha384)
        )
    }

    /// Signs `message` with `algorithm`.
    pub fn sign(&self, algorithm: SignatureAlgorithm, message: &[u8]) -> Result<Vec<u8>> {
        let rng = SystemRandom::new();
        match (self.inner.as_ref(), algorithm) {
            (SigningKeyInner::Rsa(kp), SignatureAlgorithm::RsaSha256) => {
                let mut sig = vec![0u8; kp.public().modulus_len()];
                kp.sign(&RSA_PKCS1_SHA256, &rng, message, &mut sig)
                    .map_err(|_| Saml2Error::SigningFailed("RSA-SHA256 signing failed".to_owned()))?;
                Ok(sig)
            }
            (SigningKeyInner::Rsa(kp), SignatureAlgorithm::RsaSha384) => {
                let mut sig = vec![0u8; kp.public().modulus_len()];
                kp.sign(&RSA_PKCS1_SHA384, &rng, message, &mut sig)
                    .map_err(|_| Saml2Error::SigningFailed("RSA-SHA384 signing failed".to_owned()))?;
                Ok(sig)
            }
            (SigningKeyInner::Rsa(kp), SignatureAlgorithm::RsaSha512) => {
                let mut sig = vec![0u8; kp.public().modulus_len()];
                kp.sign(&RSA_PKCS1_SHA512, &rng, message, &mut sig)
                    .map_err(|_| Saml2Error::SigningFailed("RSA-SHA512 signing failed".to_owned()))?;
                Ok(sig)
            }
            (SigningKeyInner::EcP256(kp), SignatureAlgorithm::EcdsaSha256) => {
                let sig = kp
                    .sign(&rng, message)
                    .map_err(|_| Saml2Error::SigningFailed("ECDSA-P256-SHA256 signing failed".to_owned()))?;
                Ok(sig.as_ref().to_vec())
            }
            (SigningKeyInner::EcP384(kp), SignatureAlgorithm::EcdsaSha384) => {
                let sig = kp
                    .sign(&rng, message)
                    .map_err(|_| Saml2Error::SigningFailed("ECDSA-P384-SHA384 signing failed".to_owned()))?;
                Ok(sig.as_ref().to_vec())
            }
            _ => Err(Saml2Error::SigningFailed(format!(
                "signing key type does not match requested algorithm `{}`",
                algorithm.uri()
            ))),
        }
    }
}

fn parse_x509_cert_spki(der_bytes: &[u8]) -> Result<PublicKeyMaterial> {
    let mut outer = SliceReader::new(der_bytes)
        .map_err(|err| Saml2Error::InvalidKey(format!("invalid X.509 DER: {err}")))?;

    let spki_bytes = outer
        .sequence(|cert| -> der::Result<_> {
            let spki_der = cert.sequence(|tbs| -> der::Result<_> {
                // Optional [0] EXPLICIT version
                if Tag::peek(tbs).ok().is_some_and(|tag| {
                    tag == Tag::ContextSpecific {
                        constructed: true,
                        number: TagNumber(0),
                    }
                }) {
                    let _: ContextSpecific<der::asn1::AnyRef<'_>> = tbs.decode()?;
                }
                // serialNumber
                let _: der::asn1::AnyRef<'_> = tbs.decode()?;
                // signature AlgorithmIdentifier
                let _: der::asn1::AnyRef<'_> = tbs.decode()?;
                // issuer Name
                let _: der::asn1::AnyRef<'_> = tbs.decode()?;
                // validity Validity
                let _: der::asn1::AnyRef<'_> = tbs.decode()?;
                // subject Name
                let _: der::asn1::AnyRef<'_> = tbs.decode()?;
                // subjectPublicKeyInfo
                let spki_tlv = tbs.tlv_bytes()?;
                // Remaining optional fields
                while !tbs.is_finished() {
                    let _: der::asn1::AnyRef<'_> = tbs.decode()?;
                }
                Ok(spki_tlv.to_vec())
            })?;
            // signatureAlgorithm
            let _: der::asn1::AnyRef<'_> = cert.decode()?;
            // signatureValue
            let _: der::asn1::AnyRef<'_> = cert.decode()?;
            Ok(spki_der)
        })
        .map_err(|err| Saml2Error::InvalidKey(format!("invalid X.509 certificate DER: {err}")))?;

    outer
        .finish()
        .map_err(|err| Saml2Error::InvalidKey(format!("trailing bytes in X.509 DER: {err}")))?;

    parse_spki_der(&spki_bytes)
}

fn parse_spki_der(der_bytes: &[u8]) -> Result<PublicKeyMaterial> {
    let spki = SubjectPublicKeyInfoRef::from_der(der_bytes)
        .map_err(|err| Saml2Error::InvalidKey(format!("invalid SPKI DER: {err}")))?;
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| Saml2Error::InvalidKey("SPKI subjectPublicKey is not byte-aligned".to_owned()))?;

    let alg_oid = spki.algorithm.oid;
    if alg_oid == OID_RSA_ENCRYPTION {
        // RFC 3279 §2.3.1: rsaEncryption parameters MUST be NULL (absence is tolerated).
        if let Some(params) = spki.algorithm.parameters
            && !(params.tag() == Tag::Null && params.value().is_empty())
        {
            return Err(Saml2Error::InvalidKey(
                "rsaEncryption SPKI parameters must be NULL".to_owned(),
            ));
        }
        return parse_pkcs1_rsa_public_der(key_bytes);
    }

    if alg_oid == OID_EC_PUBLIC_KEY {
        let param_any = spki
            .algorithm
            .parameters
            .ok_or_else(|| Saml2Error::InvalidKey("EC SPKI is missing curve parameter OID".to_owned()))?;
        let curve_oid = param_any
            .decode_as::<ObjectIdentifier>()
            .map_err(|err| Saml2Error::InvalidKey(format!("invalid EC curve OID: {err}")))?;

        if curve_oid == OID_SECP256R1 {
            if key_bytes.len() != 65 || key_bytes[0] != 0x04 {
                return Err(Saml2Error::InvalidKey(
                    "P-256 SPKI key must be an uncompressed 65-byte point".to_owned(),
                ));
            }
            return Ok(PublicKeyMaterial::EcP256(key_bytes.to_vec()));
        }
        if curve_oid == OID_SECP384R1 {
            if key_bytes.len() != 97 || key_bytes[0] != 0x04 {
                return Err(Saml2Error::InvalidKey(
                    "P-384 SPKI key must be an uncompressed 97-byte point".to_owned(),
                ));
            }
            return Ok(PublicKeyMaterial::EcP384(key_bytes.to_vec()));
        }
        return Err(Saml2Error::InvalidKey(format!(
            "unsupported EC curve OID `{curve_oid}`"
        )));
    }

    Err(Saml2Error::InvalidKey(format!(
        "unsupported SPKI algorithm OID `{alg_oid}`"
    )))
}

fn parse_pkcs1_rsa_public_der(der_bytes: &[u8]) -> Result<PublicKeyMaterial> {
    let mut reader = SliceReader::new(der_bytes)
        .map_err(|err| Saml2Error::InvalidKey(format!("invalid PKCS#1 RSA key DER: {err}")))?;

    let (n, e) = reader
        .sequence(|seq| -> der::Result<_> {
            let n: UintRef<'_> = seq.decode()?;
            let e: UintRef<'_> = seq.decode()?;
            Ok((n.as_bytes().to_vec(), e.as_bytes().to_vec()))
        })
        .map_err(|err| Saml2Error::InvalidKey(format!("invalid PKCS#1 RSA SEQUENCE: {err}")))?;

    reader
        .finish()
        .map_err(|err| Saml2Error::InvalidKey(format!("trailing bytes in RSA key DER: {err}")))?;

    let bits = significant_bits(&n);
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        return Err(Saml2Error::InvalidKey(format!(
            "RSA key modulus is {bits} bits; {MIN_RSA_BITS} to {MAX_RSA_BITS} bits required"
        )));
    }
    // ring accepts odd exponents in 3..2^33; reject anything else up front.
    let e_bits = significant_bits(&e);
    if !(2..=33).contains(&e_bits) || e.last().is_none_or(|b| b & 1 == 0) {
        return Err(Saml2Error::InvalidKey(
            "RSA public exponent must be odd and between 3 and 2^33".to_owned(),
        ));
    }

    Ok(PublicKeyMaterial::Rsa { n, e })
}

/// Number of significant bits in a big-endian unsigned integer (leading zero bytes ignored).
fn significant_bits(be: &[u8]) -> usize {
    let mut iter = be.iter().skip_while(|b| **b == 0);
    match iter.next() {
        None => 0,
        Some(first) => {
            let rest = iter.count();
            rest * 8 + (8 - first.leading_zeros() as usize)
        }
    }
}
