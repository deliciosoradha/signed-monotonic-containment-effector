use crate::order::{canonical_json_string, Order};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _, UnparsedPublicKey, ED25519};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureError {
    InvalidFormat,
    InvalidKey(String),
    VerificationFailed,
    SigningFailed(String),
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => write!(f, "invalid signature format"),
            Self::InvalidKey(s) => write!(f, "invalid key: {s}"),
            Self::VerificationFailed => write!(f, "signature verification failed"),
            Self::SigningFailed(s) => write!(f, "signing failed: {s}"),
        }
    }
}

impl std::error::Error for SignatureError {}

/// Opaque 32-byte Ed25519 public key wrapper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey(pub Vec<u8>);

impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SignatureError> {
        if bytes.len() != 32 {
            return Err(SignatureError::InvalidKey(
                "ed25519 public key must be 32 bytes".into(),
            ));
        }
        Ok(Self(bytes.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Ed25519 key pair backed by `ring` (PKCS#8 v1).
pub struct KeyPair {
    inner: Ed25519KeyPair,
    pkcs8: Vec<u8>,
}

impl KeyPair {
    /// Generates a fresh Ed25519 key pair using `SystemRandom`.
    pub fn generate() -> Result<Self, SignatureError> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| SignatureError::SigningFailed("key generation failed".into()))?;
        let inner = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| SignatureError::InvalidKey("generated pkcs8 invalid".into()))?;
        Ok(Self {
            inner,
            pkcs8: pkcs8.as_ref().to_vec(),
        })
    }

    /// Loads a key pair from PKCS#8 DER bytes.
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, SignatureError> {
        let inner = Ed25519KeyPair::from_pkcs8(pkcs8)
            .map_err(|e| SignatureError::InvalidKey(format!("{e}")))?;
        Ok(Self {
            inner,
            pkcs8: pkcs8.to_vec(),
        })
    }

    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.inner.public_key().as_ref().to_vec())
    }

    /// Signs arbitrary bytes and returns the raw 64-byte Ed25519 signature.
    pub fn sign_bytes(&self, msg: &[u8]) -> Vec<u8> {
        self.inner.sign(msg).as_ref().to_vec()
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Signs `order` over canonical JSON of the full order (including provenance) with `signature` blanked.
pub fn sign_order(order: &mut Order, key: &KeyPair) -> Result<(), SignatureError> {
    order.signature = String::new();
    let msg = canonical_json_string(&order.signing_value());
    let sig = key.sign_bytes(msg.as_bytes());
    order.signature = format!("ed25519:{}", hex_encode(&sig));
    Ok(())
}

/// Verifies an order's Ed25519 signature against `pubkey`.
pub fn verify_order_signature(order: &Order, pubkey: &PublicKey) -> Result<(), SignatureError> {
    let sig_str = order
        .signature
        .strip_prefix("ed25519:")
        .ok_or(SignatureError::InvalidFormat)?;
    let sig_bytes = hex_decode(sig_str).ok_or(SignatureError::InvalidFormat)?;
    if sig_bytes.len() != 64 {
        return Err(SignatureError::InvalidFormat);
    }
    let mut unsigned = order.clone();
    unsigned.signature = String::new();
    let msg = canonical_json_string(&unsigned.signing_value());
    let verifier = UnparsedPublicKey::new(&ED25519, pubkey.as_bytes());
    verifier
        .verify(msg.as_bytes(), &sig_bytes)
        .map_err(|_| SignatureError::VerificationFailed)
}

/// Verifies an order's Ed25519 signature given a raw 32-byte public key.
pub fn verify_order_signature_bytes(order: &Order, pubkey: &[u8]) -> Result<(), SignatureError> {
    let pk = PublicKey::from_bytes(pubkey)?;
    verify_order_signature(order, &pk)
}
