//! Token minting service for SIGIL.
//!
//! The Issuer is responsible for:
//! - Minting new TBITs with Ed25519 signatures
//! - Validating delegation requests (scope narrowing)
//! - Recording issuance events in the audit ledger
//! - Managing signing key rotation

use chrono::Utc;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tracing::{info, warn};
use uuid::Uuid;

use crate::claims::{DelegationEntry, TbitClaims, TbitClaimsBuilder};
use crate::spiffe::{AgentType, SpiffeId, TrustBundle};
use crate::token::{TbitSigningKey, TokenError};

/// Configuration for the TBIT issuer.
#[derive(Debug, Clone)]
pub struct IssuerConfig {
    /// Trust domain for SPIFFE IDs
    pub trust_domain: String,
    /// Maximum allowed TTL in seconds
    pub max_ttl: u64,
    /// Maximum delegation chain depth
    pub max_chain_depth: usize,
    /// SPIFFE ID of this issuer instance
    pub issuer_spiffe_id: String,
}

impl Default for IssuerConfig {
    fn default() -> Self {
        Self {
            trust_domain: "sigil.mesh".to_string(),
            max_ttl: 300,
            max_chain_depth: 10,
            issuer_spiffe_id: "spiffe://sigil.mesh/agent/issuer/primary".to_string(),
        }
    }
}

/// Request to mint a new TBIT.
#[derive(Debug, Clone)]
pub struct MintRequest {
    /// SPIFFE ID of the agent requesting the token
    pub subject_spiffe_id: String,
    /// The task this token should be bound to
    pub task_id: String,
    /// Requested tool scopes
    pub tool_scope: Vec<String>,
    /// Requested TTL (will be capped at max_ttl)
    pub requested_ttl: u64,
    /// Intended audience
    pub audience: Vec<String>,
    /// Parent TBIT (for delegated tokens)
    pub parent_token: Option<String>,
}

/// Result of a successful mint operation.
#[derive(Debug, Clone)]
pub struct MintResult {
    /// The signed JWT token string
    pub token: String,
    /// Unique token ID (JTI)
    pub token_id: String,
    /// SHA-256 hash of the token
    pub token_hash: String,
    /// When the token expires
    pub expires_at: i64,
    /// Depth of the delegation chain
    pub chain_depth: usize,
}

/// The TBIT issuer service.
pub struct TbitIssuer {
    /// Configuration
    config: IssuerConfig,
    /// Current signing key
    signing_key: Arc<TbitSigningKey>,
    /// Trust bundle for SPIFFE validation
    trust_bundle: TrustBundle,
    /// Registry of issued tokens (token_hash -> claims) for revocation
    issued_tokens: Arc<RwLock<HashMap<String, IssuedTokenRecord>>>,
    /// Revoked token hashes
    revoked_tokens: Arc<RwLock<Vec<String>>>,
}

/// Record of an issued token for tracking.
#[derive(Debug, Clone)]
pub struct IssuedTokenRecord {
    pub token_id: String,
    pub token_hash: String,
    pub subject: String,
    pub task_id: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub chain_depth: usize,
}

impl TbitIssuer {
    /// Create a new TBIT issuer with a fresh signing key.
    pub fn new(config: IssuerConfig) -> Result<Self, IssuerError> {
        let signing_key = TbitSigningKey::generate()
            .map_err(IssuerError::Token)?;

        let mut trust_bundle = TrustBundle::default_sigil();
        trust_bundle.add_domain(&config.trust_domain);

        info!(
            issuer = %config.issuer_spiffe_id,
            key_id = %signing_key.key_id(),
            "TBIT Issuer initialized"
        );

        Ok(Self {
            config,
            signing_key: Arc::new(signing_key),
            trust_bundle,
            issued_tokens: Arc::new(RwLock::new(HashMap::new())),
            revoked_tokens: Arc::new(RwLock::new(Vec::new())),
        })
    }

    /// Create an issuer with a specific signing key.
    pub fn with_key(config: IssuerConfig, signing_key: TbitSigningKey) -> Self {
        let mut trust_bundle = TrustBundle::default_sigil();
        trust_bundle.add_domain(&config.trust_domain);

        Self {
            config,
            signing_key: Arc::new(signing_key),
            trust_bundle,
            issued_tokens: Arc::new(RwLock::new(HashMap::new())),
            revoked_tokens: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Mint a new TBIT token.
    pub fn mint(&self, request: MintRequest) -> Result<MintResult, IssuerError> {
        // Validate the subject SPIFFE ID
        let subject = SpiffeId::parse(&request.subject_spiffe_id)
            .map_err(|e| IssuerError::InvalidSpiffeId(e.to_string()))?;

        if !self.trust_bundle.is_trusted(&subject) {
            return Err(IssuerError::UntrustedDomain(subject.trust_domain.clone()));
        }

        // Validate tool scope is not empty
        if request.tool_scope.is_empty() {
            return Err(IssuerError::EmptyScope);
        }

        // Cap the TTL
        let ttl = request.requested_ttl.min(self.config.max_ttl);

        // Build delegation chain
        let delegation_chain = if let Some(ref parent_token) = request.parent_token {
            self.build_delegation_chain(parent_token, &request)?
        } else {
            // Root delegation: issuer delegates directly
            let entry = self.create_root_delegation(&request)?;
            vec![entry]
        };

        // Check chain depth
        if delegation_chain.len() > self.config.max_chain_depth {
            return Err(IssuerError::ChainTooDeep {
                depth: delegation_chain.len(),
                max: self.config.max_chain_depth,
            });
        }

        // Build claims
        let claims = TbitClaimsBuilder::new()
            .issuer(&self.config.issuer_spiffe_id)
            .subject(&request.subject_spiffe_id)
            .audience(request.audience)
            .task_id(&request.task_id)
            .tool_scope(request.tool_scope)
            .delegation_chain(delegation_chain.clone())
            .max_ttl(ttl)
            .trust_domain(&self.config.trust_domain)
            .build()
            .map_err(|e| IssuerError::Claims(e.to_string()))?;

        // Verify scope narrowing
        if !claims.verify_scope_narrowing() {
            return Err(IssuerError::ScopeNarrowingViolation);
        }

        // Sign the token
        let token = self.signing_key.sign_claims(&claims)
            .map_err(IssuerError::Token)?;

        // Compute token hash
        let token_hash = crate::token::token_hash(&token);

        let result = MintResult {
            token: token.clone(),
            token_id: claims.jti.clone(),
            token_hash: token_hash.clone(),
            expires_at: claims.exp,
            chain_depth: delegation_chain.len(),
        };

        // Record the issuance
        let record = IssuedTokenRecord {
            token_id: claims.jti,
            token_hash: token_hash.clone(),
            subject: claims.sub,
            task_id: claims.task_id,
            issued_at: claims.iat,
            expires_at: claims.exp,
            chain_depth: delegation_chain.len(),
        };

        self.issued_tokens
            .write()
            .map_err(|_| IssuerError::LockPoisoned)?
            .insert(token_hash, record);

        info!(
            token_id = %result.token_id,
            chain_depth = result.chain_depth,
            "TBIT minted successfully"
        );

        Ok(result)
    }

    /// Revoke a token by its hash.
    pub fn revoke(&self, token_hash: &str) -> Result<(), IssuerError> {
        let mut revoked = self.revoked_tokens
            .write()
            .map_err(|_| IssuerError::LockPoisoned)?;

        if revoked.contains(&token_hash.to_string()) {
            warn!(token_hash = %token_hash, "token already revoked");
            return Ok(());
        }

        revoked.push(token_hash.to_string());

        info!(token_hash = %token_hash, "token revoked");
        Ok(())
    }

    /// Check if a token has been revoked.
    pub fn is_revoked(&self, token_hash: &str) -> Result<bool, IssuerError> {
        let revoked = self.revoked_tokens
            .read()
            .map_err(|_| IssuerError::LockPoisoned)?;
        Ok(revoked.contains(&token_hash.to_string()))
    }

    /// Get the public key for token verification.
    pub fn public_key(&self) -> &[u8] {
        self.signing_key.public_key_bytes()
    }

    /// Get the key ID of the current signing key.
    pub fn key_id(&self) -> &str {
        self.signing_key.key_id()
    }

    /// Get the number of currently tracked tokens.
    pub fn issued_count(&self) -> Result<usize, IssuerError> {
        let tokens = self.issued_tokens
            .read()
            .map_err(|_| IssuerError::LockPoisoned)?;
        Ok(tokens.len())
    }

    /// Create a root delegation entry (issuer -> agent).
    fn create_root_delegation(&self, request: &MintRequest) -> Result<DelegationEntry, IssuerError> {
        let timestamp = Utc::now();

        // Construct the signing payload: parent_hash || delegate_spiffe_id || timestamp
        let parent_hash = "0".repeat(64); // Root has no parent
        let signing_payload = format!(
            "{}||{}||{}",
            parent_hash, request.subject_spiffe_id, timestamp.timestamp()
        );

        let signature = self.signing_key.sign_bytes(signing_payload.as_bytes());
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&signature);

        Ok(DelegationEntry {
            delegator: self.config.issuer_spiffe_id.clone(),
            delegate: request.subject_spiffe_id.clone(),
            signature: sig_b64,
            parent_hash,
            timestamp,
            scopes_granted: request.tool_scope.clone(),
        })
    }

    /// Build a delegation chain from a parent token.
    fn build_delegation_chain(
        &self,
        parent_token: &str,
        request: &MintRequest,
    ) -> Result<Vec<DelegationEntry>, IssuerError> {
        // Decode the parent token
        let parent_claims = crate::token::decode_and_verify(parent_token, self.public_key())
            .map_err(|e| IssuerError::ParentTokenInvalid(e.to_string()))?;

        // Verify the parent token is not revoked
        let parent_hash = crate::token::token_hash(parent_token);
        if self.is_revoked(&parent_hash)? {
            return Err(IssuerError::ParentTokenRevoked);
        }

        // Verify scope narrowing: requested scopes must be subset of parent's scopes
        for scope in &request.tool_scope {
            if !parent_claims.is_tool_allowed(scope) {
                return Err(IssuerError::ScopeEscalation {
                    requested: scope.clone(),
                    parent_scopes: parent_claims.tool_scope.clone(),
                });
            }
        }

        // Build the new chain by appending to the parent's chain
        let mut chain = parent_claims.delegation_chain.clone();

        let timestamp = Utc::now();

        // Compute hash of the last chain entry
        let last_entry_json = serde_json::to_string(chain.last().unwrap_or(&DelegationEntry {
            delegator: String::new(),
            delegate: String::new(),
            signature: String::new(),
            parent_hash: "0".repeat(64),
            timestamp,
            scopes_granted: vec![],
        }))
        .map_err(|e| IssuerError::Claims(e.to_string()))?;

        let mut hasher = Sha256::new();
        hasher.update(last_entry_json.as_bytes());
        let prev_hash = hex::encode(hasher.finalize());

        // Sign the new delegation
        let signing_payload = format!(
            "{}||{}||{}",
            prev_hash, request.subject_spiffe_id, timestamp.timestamp()
        );
        let signature = self.signing_key.sign_bytes(signing_payload.as_bytes());
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&signature);

        chain.push(DelegationEntry {
            delegator: parent_claims.sub.clone(),
            delegate: request.subject_spiffe_id.clone(),
            signature: sig_b64,
            parent_hash: prev_hash,
            timestamp,
            scopes_granted: request.tool_scope.clone(),
        });

        Ok(chain)
    }
}

/// Errors from the issuer service.
#[derive(Debug, thiserror::Error)]
pub enum IssuerError {
    #[error("token error: {0}")]
    Token(#[from] TokenError),

    #[error("invalid SPIFFE ID: {0}")]
    InvalidSpiffeId(String),

    #[error("untrusted domain: {0}")]
    UntrustedDomain(String),

    #[error("empty tool scope")]
    EmptyScope,

    #[error("delegation chain too deep: {depth} (max {max})")]
    ChainTooDeep { depth: usize, max: usize },

    #[error("scope narrowing violation")]
    ScopeNarrowingViolation,

    #[error("scope escalation: requested '{requested}' not in parent scopes {parent_scopes:?}")]
    ScopeEscalation {
        requested: String,
        parent_scopes: Vec<String>,
    },

    #[error("parent token invalid: {0}")]
    ParentTokenInvalid(String),

    #[error("parent token has been revoked")]
    ParentTokenRevoked,

    #[error("claims error: {0}")]
    Claims(String),

    #[error("internal lock poisoned")]
    LockPoisoned,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_issuer() -> TbitIssuer {
        TbitIssuer::new(IssuerConfig::default()).unwrap()
    }

    #[test]
    fn test_mint_root_token() {
        let issuer = test_issuer();

        let request = MintRequest {
            subject_spiffe_id: "spiffe://sigil.mesh/agent/coder/inst-001".to_string(),
            task_id: "task-build-feature".to_string(),
            tool_scope: vec!["code.read".into(), "code.write".into()],
            requested_ttl: 120,
            audience: vec!["spiffe://sigil.mesh/agent/reviewer/inst-002".into()],
            parent_token: None,
        };

        let result = issuer.mint(request).unwrap();
        assert!(!result.token.is_empty());
        assert_eq!(result.chain_depth, 1);
        assert!(result.expires_at > Utc::now().timestamp());
    }

    #[test]
    fn test_mint_delegated_token() {
        let issuer = test_issuer();

        // Mint a parent token first
        let parent_request = MintRequest {
            subject_spiffe_id: "spiffe://sigil.mesh/agent/orchestrator/root".to_string(),
            task_id: "task-main".to_string(),
            tool_scope: vec!["code.*".into(), "network.read".into()],
            requested_ttl: 300,
            audience: vec![],
            parent_token: None,
        };

        let parent_result = issuer.mint(parent_request).unwrap();

        // Delegate with narrowed scope
        let child_request = MintRequest {
            subject_spiffe_id: "spiffe://sigil.mesh/agent/coder/inst-001".to_string(),
            task_id: "task-main".to_string(),
            tool_scope: vec!["code.read".into()],
            requested_ttl: 60,
            audience: vec![],
            parent_token: Some(parent_result.token),
        };

        let child_result = issuer.mint(child_request).unwrap();
        assert_eq!(child_result.chain_depth, 2);
    }

    #[test]
    fn test_scope_escalation_rejected() {
        let issuer = test_issuer();

        let parent_request = MintRequest {
            subject_spiffe_id: "spiffe://sigil.mesh/agent/orchestrator/root".to_string(),
            task_id: "task-main".to_string(),
            tool_scope: vec!["code.read".into()],
            requested_ttl: 300,
            audience: vec![],
            parent_token: None,
        };

        let parent_result = issuer.mint(parent_request).unwrap();

        // Try to escalate privileges
        let child_request = MintRequest {
            subject_spiffe_id: "spiffe://sigil.mesh/agent/coder/inst-001".to_string(),
            task_id: "task-main".to_string(),
            tool_scope: vec!["code.read".into(), "admin.delete".into()],
            requested_ttl: 60,
            audience: vec![],
            parent_token: Some(parent_result.token),
        };

        let result = issuer.mint(child_request);
        assert!(result.is_err());
    }

    #[test]
    fn test_token_revocation() {
        let issuer = test_issuer();

        let request = MintRequest {
            subject_spiffe_id: "spiffe://sigil.mesh/agent/coder/inst-001".to_string(),
            task_id: "task-001".to_string(),
            tool_scope: vec!["code.read".into()],
            requested_ttl: 60,
            audience: vec![],
            parent_token: None,
        };

        let result = issuer.mint(request).unwrap();

        assert!(!issuer.is_revoked(&result.token_hash).unwrap());
        issuer.revoke(&result.token_hash).unwrap();
        assert!(issuer.is_revoked(&result.token_hash).unwrap());
    }

    #[test]
    fn test_ttl_capping() {
        let issuer = test_issuer(); // max_ttl = 300

        let request = MintRequest {
            subject_spiffe_id: "spiffe://sigil.mesh/agent/coder/inst-001".to_string(),
            task_id: "task-001".to_string(),
            tool_scope: vec!["code.read".into()],
            requested_ttl: 9999, // Way over max
            audience: vec![],
            parent_token: None,
        };

        let result = issuer.mint(request).unwrap();
        let expected_max = Utc::now().timestamp() + 300;
        // Allow 2 seconds of slack for test execution
        assert!(result.expires_at <= expected_max + 2);
    }
}
