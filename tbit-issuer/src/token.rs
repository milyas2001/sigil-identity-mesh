//! TBIT JWT implementation with Ed25519 signatures using the `ring` crate.
//!
//! Implements a compact JWT format (header.payload.signature) where:
//! - Header specifies EdDSA algorithm
//! - Payload contains TbitClaims
//! - Signature is Ed25519 over header.payload

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::signature::{self, Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use ring::rand::SystemRandom;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::claims::TbitClaims;

/// JWT header for TBIT tokens.
#[derive(Debug, Serialize, Deserialize)]
pub struct TbitHeader {
    /// Algorithm: always "EdDSA" for SIGIL
    pub alg: String,
    /// Token type: always "JWT"
    pub typ: String,
    /// Key ID: fingerprint of the signing public key
    pub kid: String,
}

impl TbitHeader {
    pub fn new(kid: &str) -> Self {
        Self {
            alg: "EdDSA".to_string(),
            typ: "JWT".to_string(),
            kid: kid.to_string(),
        }
    }
}

/// An Ed25519 signing key pair for TBIT token operations.
#[derive(Debug)]
pub struct TbitSigningKey {
    /// The ring Ed25519 key pair
    key_pair: Ed25519KeyPair,
    /// The public key bytes
    public_key_bytes: Vec<u8>,
    /// Key ID (SHA-256 fingerprint of the public key)
    key_id: String,
}

impl TbitSigningKey {
    /// Generate a new random Ed25519 key pair.
    pub fn generate() -> Result<Self, TokenError> {
        let rng = SystemRandom::new();
        let pkcs8_bytes = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| TokenError::KeyGeneration)?;

        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref())
            .map_err(|e| TokenError::KeyParse(e.to_string()))?;

        let public_key_bytes = key_pair.public_key().as_ref().to_vec();

        // Key ID is the first 16 hex chars of the SHA-256 of the public key
        let mut hasher = Sha256::new();
        hasher.update(&public_key_bytes);
        let hash = hasher.finalize();
        let key_id = hex::encode(&hash[..8]);

        Ok(Self {
            key_pair,
            public_key_bytes,
            key_id,
        })
    }

    /// Load a key pair from PKCS#8 DER bytes.
    pub fn from_pkcs8(pkcs8_der: &[u8]) -> Result<Self, TokenError> {
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8_der)
            .map_err(|e| TokenError::KeyParse(e.to_string()))?;

        let public_key_bytes = key_pair.public_key().as_ref().to_vec();

        let mut hasher = Sha256::new();
        hasher.update(&public_key_bytes);
        let hash = hasher.finalize();
        let key_id = hex::encode(&hash[..8]);

        Ok(Self {
            key_pair,
            public_key_bytes,
            key_id,
        })
    }

    /// Get the key ID (public key fingerprint).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Get the public key bytes.
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key_bytes
    }

    /// Get the base64url-encoded public key.
    pub fn public_key_base64(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.public_key_bytes)
    }

    /// Sign a TBIT claims payload and produce a compact JWT string.
    pub fn sign_claims(&self, claims: &TbitClaims) -> Result<String, TokenError> {
        let header = TbitHeader::new(&self.key_id);

        let header_json = serde_json::to_vec(&header)
            .map_err(TokenError::Serialization)?;
        let claims_json = serde_json::to_vec(claims)
            .map_err(TokenError::Serialization)?;

        let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);
        let claims_b64 = URL_SAFE_NO_PAD.encode(&claims_json);

        let signing_input = format!("{}.{}", header_b64, claims_b64);

        let signature = self.key_pair.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.as_ref());

        Ok(format!("{}.{}", signing_input, sig_b64))
    }

    /// Sign arbitrary bytes and return the raw signature.
    pub fn sign_bytes(&self, data: &[u8]) -> Vec<u8> {
        self.key_pair.sign(data).as_ref().to_vec()
    }
}

/// A decoded but not yet verified TBIT JWT.
#[derive(Debug)]
pub struct DecodedTbit {
    pub header: TbitHeader,
    pub claims: TbitClaims,
    pub signature_bytes: Vec<u8>,
    pub signed_data: String,
}

/// Decode a TBIT JWT string into its components WITHOUT verifying the signature.
pub fn decode_tbit(token: &str) -> Result<DecodedTbit, TokenError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(TokenError::MalformedToken("expected 3 dot-separated parts".into()));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| TokenError::Base64Decode(e.to_string()))?;
    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| TokenError::Base64Decode(e.to_string()))?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| TokenError::Base64Decode(e.to_string()))?;

    let header: TbitHeader = serde_json::from_slice(&header_bytes)
        .map_err(TokenError::Serialization)?;

    if header.alg != "EdDSA" {
        return Err(TokenError::UnsupportedAlgorithm(header.alg.clone()));
    }

    let claims: TbitClaims = serde_json::from_slice(&claims_bytes)
        .map_err(TokenError::Serialization)?;

    let signed_data = format!("{}.{}", parts[0], parts[1]);

    Ok(DecodedTbit {
        header,
        claims,
        signature_bytes,
        signed_data,
    })
}

/// Verify the Ed25519 signature of a decoded TBIT using the provided public key.
pub fn verify_signature(decoded: &DecodedTbit, public_key: &[u8]) -> Result<(), TokenError> {
    let public_key = UnparsedPublicKey::new(&ED25519, public_key);
    public_key
        .verify(decoded.signed_data.as_bytes(), &decoded.signature_bytes)
        .map_err(|_| TokenError::InvalidSignature)
}

/// One-shot: decode and verify a TBIT JWT.
pub fn decode_and_verify(token: &str, public_key: &[u8]) -> Result<TbitClaims, TokenError> {
    let decoded = decode_tbit(token)?;
    verify_signature(&decoded, public_key)?;

    if decoded.claims.is_expired() {
        return Err(TokenError::Expired);
    }

    Ok(decoded.claims)
}

/// Compute the SHA-256 hash of a token string (used for audit ledger entries).
pub fn token_hash(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Errors from token operations.
#[derive(Debug, Error)]
pub enum TokenError {
    #[error("key generation failed")]
    KeyGeneration,

    #[error("key parse error: {0}")]
    KeyParse(String),

    #[error("malformed token: {0}")]
    MalformedToken(String),

    #[error("base64 decode error: {0}")]
    Base64Decode(String),

    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    #[error("invalid signature")]
    InvalidSignature,

    #[error("token has expired")]
    Expired,

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claims::TbitClaimsBuilder;

    #[test]
    fn test_key_generation() {
        let key = TbitSigningKey::generate().unwrap();
        assert_eq!(key.public_key_bytes().len(), 32); // Ed25519 public keys are 32 bytes
        assert_eq!(key.key_id().len(), 16); // 8 bytes hex-encoded
    }

    #[test]
    fn test_sign_and_verify() {
        let key = TbitSigningKey::generate().unwrap();

        let claims = TbitClaimsBuilder::new()
            .issuer("spiffe://sigil.mesh/issuer/primary")
            .subject("spiffe://sigil.mesh/agent/coder/inst-001")
            .task_id("task-123")
            .tool_scope(vec!["code.read".into(), "code.write".into()])
            .max_ttl(300)
            .build()
            .unwrap();

        let token = key.sign_claims(&claims).unwrap();
        assert!(token.contains('.'));

        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);

        // Verify with the correct public key
        let result = decode_and_verify(&token, key.public_key_bytes());
        assert!(result.is_ok());

        let verified_claims = result.unwrap();
        assert_eq!(verified_claims.task_id, "task-123");
        assert_eq!(verified_claims.sub, "spiffe://sigil.mesh/agent/coder/inst-001");
    }

    #[test]
    fn test_verify_wrong_key_fails() {
        let key1 = TbitSigningKey::generate().unwrap();
        let key2 = TbitSigningKey::generate().unwrap();

        let claims = TbitClaimsBuilder::new()
            .issuer("spiffe://sigil.mesh/issuer/primary")
            .subject("spiffe://sigil.mesh/agent/coder/inst-001")
            .task_id("task-123")
            .tool_scope(vec!["code.read".into()])
            .max_ttl(300)
            .build()
            .unwrap();

        let token = key1.sign_claims(&claims).unwrap();

        // Verify with wrong key should fail
        let result = decode_and_verify(&token, key2.public_key_bytes());
        assert!(result.is_err());
    }

    #[test]
    fn test_tampered_token_fails() {
        let key = TbitSigningKey::generate().unwrap();

        let claims = TbitClaimsBuilder::new()
            .issuer("spiffe://sigil.mesh/issuer/primary")
            .subject("spiffe://sigil.mesh/agent/coder/inst-001")
            .task_id("task-123")
            .tool_scope(vec!["code.read".into()])
            .max_ttl(300)
            .build()
            .unwrap();

        let token = key.sign_claims(&claims).unwrap();

        // Tamper with the payload
        let parts: Vec<&str> = token.split('.').collect();
        let tampered = format!("{}.{}TAMPERED.{}", parts[0], parts[1], parts[2]);

        let result = decode_and_verify(&tampered, key.public_key_bytes());
        assert!(result.is_err());
    }

    #[test]
    fn test_token_hash() {
        let hash = token_hash("test-token-value");
        assert_eq!(hash.len(), 64); // SHA-256 produces 32 bytes = 64 hex chars
    }
}
