//! Full TBIT token validation logic.
//!
//! Validates all aspects of a TBIT:
//! 1. Structural integrity (well-formed JWT)
//! 2. Ed25519 signature verification
//! 3. Temporal validity (not expired, not before nbf)
//! 4. Claims validation (issuer, audience, scope)
//! 5. Delegation chain integrity
//! 6. Scope narrowing enforcement
//! 7. SPIFFE ID trust domain verification

use chrono::Utc;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tracing::{debug, warn};

use tbit_issuer::claims::TbitClaims;
use tbit_issuer::spiffe::{SpiffeId, TrustBundle};
use tbit_issuer::token::{decode_tbit, verify_signature, DecodedTbit, TokenError};

use crate::cache::TokenCache;
use crate::chain::ChainVerifier;

/// Configuration for the TBIT validator.
#[derive(Debug, Clone)]
pub struct ValidationConfig {
    /// Maximum allowed clock skew in seconds
    pub max_clock_skew: i64,
    /// Maximum delegation chain depth
    pub max_chain_depth: usize,
    /// Whether to verify the delegation chain signatures
    pub verify_chain_signatures: bool,
    /// Whether to enforce scope narrowing
    pub enforce_scope_narrowing: bool,
    /// Whether to check audience claims
    pub check_audience: bool,
    /// Trusted SPIFFE trust domains
    pub trusted_domains: Vec<String>,
    /// Enable token caching
    pub enable_cache: bool,
    /// Cache TTL in seconds
    pub cache_ttl: u64,
}

impl Default for ValidationConfig {
    fn default() -> Self {
        Self {
            max_clock_skew: 30,
            max_chain_depth: 10,
            verify_chain_signatures: true,
            enforce_scope_narrowing: true,
            check_audience: true,
            trusted_domains: vec!["sigil.mesh".to_string()],
            enable_cache: true,
            cache_ttl: 60,
        }
    }
}

/// The result of a successful validation.
#[derive(Debug, Clone)]
pub struct ValidationResult {
    /// The validated claims
    pub claims: TbitClaims,
    /// Whether the result came from cache
    pub cached: bool,
    /// Delegation chain depth
    pub chain_depth: usize,
    /// Time remaining until expiration (seconds)
    pub ttl_remaining: i64,
    /// Validation checks that were performed
    pub checks_passed: Vec<String>,
}

/// The TBIT token validator.
pub struct TbitValidator {
    /// Configuration
    config: ValidationConfig,
    /// Map of key_id -> public_key_bytes for known issuers
    public_keys: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    /// Trust bundle for SPIFFE ID verification
    trust_bundle: TrustBundle,
    /// Token validation cache
    cache: Option<TokenCache>,
    /// Chain verifier
    chain_verifier: ChainVerifier,
    /// Set of revoked token hashes
    revoked_tokens: Arc<RwLock<Vec<String>>>,
}

impl TbitValidator {
    /// Create a new validator with the given configuration.
    pub fn new(config: ValidationConfig) -> Self {
        let trust_bundle = TrustBundle::new(config.trusted_domains.clone());
        let cache = if config.enable_cache {
            Some(TokenCache::new(config.cache_ttl))
        } else {
            None
        };

        Self {
            chain_verifier: ChainVerifier::new(config.max_chain_depth),
            config,
            public_keys: Arc::new(RwLock::new(HashMap::new())),
            trust_bundle,
            cache,
            revoked_tokens: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Register a public key for a known issuer.
    pub fn register_public_key(&self, key_id: &str, public_key: Vec<u8>) -> Result<(), ValidationError> {
        let mut keys = self.public_keys
            .write()
            .map_err(|_| ValidationError::InternalError("lock poisoned".into()))?;
        keys.insert(key_id.to_string(), public_key);
        debug!(key_id = %key_id, "public key registered");
        Ok(())
    }

    /// Add a revoked token hash.
    pub fn add_revocation(&self, token_hash: &str) -> Result<(), ValidationError> {
        let mut revoked = self.revoked_tokens
            .write()
            .map_err(|_| ValidationError::InternalError("lock poisoned".into()))?;
        revoked.push(token_hash.to_string());
        Ok(())
    }

    /// Validate a TBIT token string.
    pub fn validate(&self, token: &str) -> Result<ValidationResult, ValidationError> {
        self.validate_with_audience(token, None)
    }

    /// Validate a TBIT token string with audience checking.
    pub fn validate_with_audience(
        &self,
        token: &str,
        expected_audience: Option<&str>,
    ) -> Result<ValidationResult, ValidationError> {
        let mut checks_passed = Vec::new();
        let token_hash = tbit_issuer::token::token_hash(token);

        // 1. Check cache first
        if let Some(ref cache) = self.cache {
            if let Some(cached_result) = cache.get(&token_hash) {
                debug!(token_hash = %token_hash, "cache hit");
                return Ok(ValidationResult {
                    claims: cached_result,
                    cached: true,
                    chain_depth: 0,
                    ttl_remaining: 0,
                    checks_passed: vec!["cached".into()],
                });
            }
        }

        // 2. Check revocation list
        {
            let revoked = self.revoked_tokens
                .read()
                .map_err(|_| ValidationError::InternalError("lock poisoned".into()))?;
            if revoked.contains(&token_hash) {
                return Err(ValidationError::TokenRevoked);
            }
        }
        checks_passed.push("revocation_check".into());

        // 3. Decode the token (structural validation)
        let decoded = decode_tbit(token)
            .map_err(ValidationError::TokenDecode)?;
        checks_passed.push("structural_integrity".into());

        // 4. Verify the Ed25519 signature
        let public_key = self.get_public_key(&decoded.header.kid)?;
        verify_signature(&decoded, &public_key)
            .map_err(ValidationError::TokenDecode)?;
        checks_passed.push("ed25519_signature".into());

        // 5. Temporal validation
        self.validate_temporal(&decoded.claims)?;
        checks_passed.push("temporal_validity".into());

        // 6. Issuer validation
        self.validate_issuer(&decoded.claims)?;
        checks_passed.push("issuer_trust".into());

        // 7. Subject validation
        self.validate_subject(&decoded.claims)?;
        checks_passed.push("subject_trust".into());

        // 8. Audience validation
        if self.config.check_audience {
            if let Some(aud) = expected_audience {
                self.validate_audience(&decoded.claims, aud)?;
                checks_passed.push("audience".into());
            }
        }

        // 9. Tool scope validation
        if decoded.claims.tool_scope.is_empty() {
            return Err(ValidationError::EmptyScope);
        }
        checks_passed.push("scope_present".into());

        // 10. Delegation chain validation
        let chain_depth = decoded.claims.delegation_chain.len();
        if chain_depth > self.config.max_chain_depth {
            return Err(ValidationError::ChainTooDeep {
                depth: chain_depth,
                max: self.config.max_chain_depth,
            });
        }

        if self.config.enforce_scope_narrowing && !decoded.claims.verify_scope_narrowing() {
            return Err(ValidationError::ScopeNarrowingViolation);
        }
        checks_passed.push("scope_narrowing".into());

        if self.config.verify_chain_signatures && chain_depth > 0 {
            self.chain_verifier
                .verify_chain(&decoded.claims.delegation_chain)
                .map_err(|e| ValidationError::ChainVerification(e.to_string()))?;
            checks_passed.push("chain_signatures".into());
        }

        // 11. Compute TTL remaining
        let ttl_remaining = decoded.claims.exp - Utc::now().timestamp();

        // 12. Cache the result
        if let Some(ref cache) = self.cache {
            cache.put(&token_hash, &decoded.claims);
        }

        Ok(ValidationResult {
            claims: decoded.claims,
            cached: false,
            chain_depth,
            ttl_remaining,
            checks_passed,
        })
    }

    /// Validate a specific tool access against a token.
    pub fn validate_tool_access(
        &self,
        token: &str,
        tool: &str,
    ) -> Result<bool, ValidationError> {
        let result = self.validate(token)?;
        Ok(result.claims.is_tool_allowed(tool))
    }

    // -- Private validation helpers --

    fn get_public_key(&self, key_id: &str) -> Result<Vec<u8>, ValidationError> {
        let keys = self.public_keys
            .read()
            .map_err(|_| ValidationError::InternalError("lock poisoned".into()))?;
        keys.get(key_id)
            .cloned()
            .ok_or_else(|| ValidationError::UnknownKeyId(key_id.to_string()))
    }

    fn validate_temporal(&self, claims: &TbitClaims) -> Result<(), ValidationError> {
        let now = Utc::now().timestamp();
        let skew = self.config.max_clock_skew;

        if now > claims.exp + skew {
            return Err(ValidationError::TokenExpired {
                expired_at: claims.exp,
                now,
            });
        }

        if now < claims.nbf - skew {
            return Err(ValidationError::TokenNotYetValid {
                valid_from: claims.nbf,
                now,
            });
        }

        Ok(())
    }

    fn validate_issuer(&self, claims: &TbitClaims) -> Result<(), ValidationError> {
        let issuer_id = SpiffeId::parse(&claims.iss)
            .map_err(|e| ValidationError::InvalidIssuer(e.to_string()))?;

        if !self.trust_bundle.is_trusted(&issuer_id) {
            return Err(ValidationError::UntrustedIssuer(claims.iss.clone()));
        }

        Ok(())
    }

    fn validate_subject(&self, claims: &TbitClaims) -> Result<(), ValidationError> {
        let subject_id = SpiffeId::parse(&claims.sub)
            .map_err(|e| ValidationError::InvalidSubject(e.to_string()))?;

        if !self.trust_bundle.is_trusted(&subject_id) {
            warn!(
                subject = %claims.sub,
                domain = %subject_id.trust_domain,
                "subject from untrusted domain"
            );
            return Err(ValidationError::UntrustedSubject(claims.sub.clone()));
        }

        Ok(())
    }

    fn validate_audience(&self, claims: &TbitClaims, expected: &str) -> Result<(), ValidationError> {
        if claims.aud.is_empty() {
            // Empty audience is permissive
            return Ok(());
        }

        if !claims.aud.contains(&expected.to_string()) {
            return Err(ValidationError::AudienceMismatch {
                expected: expected.to_string(),
                actual: claims.aud.clone(),
            });
        }

        Ok(())
    }
}

/// Errors from validation operations.
#[derive(Debug, thiserror::Error)]
pub enum ValidationError {
    #[error("token decode error: {0}")]
    TokenDecode(#[from] TokenError),

    #[error("unknown key ID: {0}")]
    UnknownKeyId(String),

    #[error("token expired at {expired_at}, now is {now}")]
    TokenExpired { expired_at: i64, now: i64 },

    #[error("token not yet valid: valid from {valid_from}, now is {now}")]
    TokenNotYetValid { valid_from: i64, now: i64 },

    #[error("invalid issuer: {0}")]
    InvalidIssuer(String),

    #[error("untrusted issuer: {0}")]
    UntrustedIssuer(String),

    #[error("invalid subject: {0}")]
    InvalidSubject(String),

    #[error("untrusted subject: {0}")]
    UntrustedSubject(String),

    #[error("audience mismatch: expected '{expected}', got {actual:?}")]
    AudienceMismatch {
        expected: String,
        actual: Vec<String>,
    },

    #[error("empty tool scope")]
    EmptyScope,

    #[error("delegation chain too deep: {depth} (max {max})")]
    ChainTooDeep { depth: usize, max: usize },

    #[error("scope narrowing violation")]
    ScopeNarrowingViolation,

    #[error("chain verification failed: {0}")]
    ChainVerification(String),

    #[error("token has been revoked")]
    TokenRevoked,

    #[error("internal error: {0}")]
    InternalError(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use tbit_issuer::claims::TbitClaimsBuilder;
    use tbit_issuer::token::TbitSigningKey;

    fn setup_validator_and_key() -> (TbitValidator, TbitSigningKey) {
        let key = TbitSigningKey::generate().unwrap();
        let validator = TbitValidator::new(ValidationConfig::default());
        validator
            .register_public_key(key.key_id(), key.public_key_bytes().to_vec())
            .unwrap();
        (validator, key)
    }

    #[test]
    fn test_validate_valid_token() {
        let (validator, key) = setup_validator_and_key();

        let claims = TbitClaimsBuilder::new()
            .issuer("spiffe://sigil.mesh/agent/issuer/primary")
            .subject("spiffe://sigil.mesh/agent/coder/inst-001")
            .task_id("task-123")
            .tool_scope(vec!["code.read".into()])
            .max_ttl(300)
            .build()
            .unwrap();

        let token = key.sign_claims(&claims).unwrap();
        let result = validator.validate(&token).unwrap();

        assert!(!result.cached);
        assert!(result.ttl_remaining > 0);
        assert!(result.checks_passed.contains(&"ed25519_signature".to_string()));
    }

    #[test]
    fn test_validate_revoked_token() {
        let (validator, key) = setup_validator_and_key();

        let claims = TbitClaimsBuilder::new()
            .issuer("spiffe://sigil.mesh/agent/issuer/primary")
            .subject("spiffe://sigil.mesh/agent/coder/inst-001")
            .task_id("task-123")
            .tool_scope(vec!["code.read".into()])
            .max_ttl(300)
            .build()
            .unwrap();

        let token = key.sign_claims(&claims).unwrap();
        let hash = tbit_issuer::token::token_hash(&token);

        validator.add_revocation(&hash).unwrap();

        let result = validator.validate(&token);
        assert!(matches!(result, Err(ValidationError::TokenRevoked)));
    }

    #[test]
    fn test_validate_unknown_key() {
        let validator = TbitValidator::new(ValidationConfig::default());
        let key = TbitSigningKey::generate().unwrap();

        let claims = TbitClaimsBuilder::new()
            .issuer("spiffe://sigil.mesh/agent/issuer/primary")
            .subject("spiffe://sigil.mesh/agent/coder/inst-001")
            .task_id("task-123")
            .tool_scope(vec!["code.read".into()])
            .max_ttl(300)
            .build()
            .unwrap();

        let token = key.sign_claims(&claims).unwrap();
        let result = validator.validate(&token);

        assert!(matches!(result, Err(ValidationError::UnknownKeyId(_))));
    }
}
