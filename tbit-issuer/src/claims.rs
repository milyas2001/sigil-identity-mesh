//! Custom JWT claims for Task-Bound Identity Tokens (TBITs).
//!
//! TBITs extend standard JWT claims with agent-specific fields:
//! - task_id: binds the token to a specific task
//! - tool_scope: restricts which tools/APIs the agent can invoke
//! - delegation_chain: cryptographic proof of delegation authority
//! - max_ttl: maximum time-to-live in seconds

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A single entry in the delegation chain embedded within a TBIT.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DelegationEntry {
    /// SPIFFE ID of the delegator
    pub delegator: String,
    /// SPIFFE ID of the delegate (recipient)
    pub delegate: String,
    /// Ed25519 signature: sign(parent_hash || delegate_spiffe_id || timestamp)
    pub signature: String,
    /// Hash of the parent delegation entry (hex-encoded SHA-256)
    pub parent_hash: String,
    /// When this delegation was created
    pub timestamp: DateTime<Utc>,
    /// Scopes granted in this delegation (must be subset of parent)
    pub scopes_granted: Vec<String>,
}

/// The complete set of claims inside a TBIT JWT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TbitClaims {
    // -- Standard JWT claims --
    /// Issuer: the SPIFFE ID of the TBIT issuer service
    pub iss: String,
    /// Subject: the SPIFFE ID of the agent this token is issued to
    pub sub: String,
    /// Audience: the intended recipient(s) of this token
    pub aud: Vec<String>,
    /// Expiration time (Unix timestamp)
    pub exp: i64,
    /// Not before (Unix timestamp)
    pub nbf: i64,
    /// Issued at (Unix timestamp)
    pub iat: i64,
    /// JWT ID: unique identifier for this specific token
    pub jti: String,

    // -- TBIT-specific claims --
    /// The specific task this token authorizes
    pub task_id: String,
    /// Allow-list of tools/APIs the agent can invoke
    pub tool_scope: Vec<String>,
    /// Cryptographic delegation chain proving authority
    pub delegation_chain: Vec<DelegationEntry>,
    /// Maximum time-to-live in seconds
    pub max_ttl: u64,
    /// SPIFFE trust domain
    pub trust_domain: String,
    /// Token version for forward compatibility
    pub tbit_version: String,
}

impl TbitClaims {
    /// Create a new set of TBIT claims.
    ///
    /// The token will be valid from `now` until `now + max_ttl` seconds.
    pub fn new(
        issuer_spiffe_id: &str,
        subject_spiffe_id: &str,
        audience: Vec<String>,
        task_id: &str,
        tool_scope: Vec<String>,
        delegation_chain: Vec<DelegationEntry>,
        max_ttl: u64,
        trust_domain: &str,
    ) -> Self {
        let now = Utc::now();
        let exp = now.timestamp() + max_ttl as i64;

        Self {
            iss: issuer_spiffe_id.to_string(),
            sub: subject_spiffe_id.to_string(),
            aud: audience,
            exp,
            nbf: now.timestamp(),
            iat: now.timestamp(),
            jti: Uuid::new_v4().to_string(),
            task_id: task_id.to_string(),
            tool_scope,
            delegation_chain,
            max_ttl,
            trust_domain: trust_domain.to_string(),
            tbit_version: "1.0".to_string(),
        }
    }

    /// Check if the token has expired.
    pub fn is_expired(&self) -> bool {
        Utc::now().timestamp() > self.exp
    }

    /// Check if a given tool is within the allowed scope.
    pub fn is_tool_allowed(&self, tool: &str) -> bool {
        self.tool_scope.iter().any(|s| {
            s == tool || s == "*" || (s.ends_with(".*") && tool.starts_with(&s[..s.len() - 2]))
        })
    }

    /// Verify that the delegation chain narrows scope at each hop.
    /// Each child's scopes must be a subset of the parent's scopes.
    pub fn verify_scope_narrowing(&self) -> bool {
        if self.delegation_chain.len() < 2 {
            return true;
        }

        for window in self.delegation_chain.windows(2) {
            let parent = &window[0];
            let child = &window[1];

            // Every scope in the child must exist in the parent
            for scope in &child.scopes_granted {
                if !parent.scopes_granted.iter().any(|ps| {
                    ps == scope
                        || ps == "*"
                        || (ps.ends_with(".*") && scope.starts_with(&ps[..ps.len() - 2]))
                }) {
                    return false;
                }
            }
        }

        true
    }

    /// Get the depth of the delegation chain.
    pub fn chain_depth(&self) -> usize {
        self.delegation_chain.len()
    }

    /// Serialize claims to JSON bytes for signing.
    pub fn to_signing_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
}

/// Builder for constructing TbitClaims incrementally.
#[derive(Debug, Default)]
pub struct TbitClaimsBuilder {
    issuer: Option<String>,
    subject: Option<String>,
    audience: Vec<String>,
    task_id: Option<String>,
    tool_scope: Vec<String>,
    delegation_chain: Vec<DelegationEntry>,
    max_ttl: u64,
    trust_domain: String,
}

impl TbitClaimsBuilder {
    pub fn new() -> Self {
        Self {
            max_ttl: 300, // 5 minutes default
            trust_domain: "sigil.mesh".to_string(),
            ..Default::default()
        }
    }

    pub fn issuer(mut self, issuer: &str) -> Self {
        self.issuer = Some(issuer.to_string());
        self
    }

    pub fn subject(mut self, subject: &str) -> Self {
        self.subject = Some(subject.to_string());
        self
    }

    pub fn audience(mut self, audience: Vec<String>) -> Self {
        self.audience = audience;
        self
    }

    pub fn task_id(mut self, task_id: &str) -> Self {
        self.task_id = Some(task_id.to_string());
        self
    }

    pub fn tool_scope(mut self, scope: Vec<String>) -> Self {
        self.tool_scope = scope;
        self
    }

    pub fn delegation_chain(mut self, chain: Vec<DelegationEntry>) -> Self {
        self.delegation_chain = chain;
        self
    }

    pub fn max_ttl(mut self, ttl: u64) -> Self {
        self.max_ttl = ttl;
        self
    }

    pub fn trust_domain(mut self, domain: &str) -> Self {
        self.trust_domain = domain.to_string();
        self
    }

    pub fn build(self) -> Result<TbitClaims, ClaimsError> {
        let issuer = self.issuer.ok_or(ClaimsError::MissingField("issuer"))?;
        let subject = self.subject.ok_or(ClaimsError::MissingField("subject"))?;
        let task_id = self.task_id.ok_or(ClaimsError::MissingField("task_id"))?;

        if self.tool_scope.is_empty() {
            return Err(ClaimsError::EmptyToolScope);
        }

        if self.max_ttl == 0 || self.max_ttl > 3600 {
            return Err(ClaimsError::InvalidTtl(self.max_ttl));
        }

        Ok(TbitClaims::new(
            &issuer,
            &subject,
            self.audience,
            &task_id,
            self.tool_scope,
            self.delegation_chain,
            self.max_ttl,
            &self.trust_domain,
        ))
    }
}

/// Errors that can occur when building or validating claims.
#[derive(Debug, thiserror::Error)]
pub enum ClaimsError {
    #[error("missing required field: {0}")]
    MissingField(&'static str),

    #[error("tool_scope must not be empty")]
    EmptyToolScope,

    #[error("invalid TTL: {0} (must be 1-3600 seconds)")]
    InvalidTtl(u64),

    #[error("scope narrowing violation: child has scope '{0}' not present in parent")]
    ScopeNarrowingViolation(String),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_claims_builder() {
        let claims = TbitClaimsBuilder::new()
            .issuer("spiffe://sigil.mesh/issuer/primary")
            .subject("spiffe://sigil.mesh/agent/coder/inst-001")
            .task_id("task-abc-123")
            .tool_scope(vec!["code.read".into(), "code.write".into()])
            .max_ttl(120)
            .build()
            .unwrap();

        assert_eq!(claims.task_id, "task-abc-123");
        assert_eq!(claims.tool_scope.len(), 2);
        assert!(!claims.is_expired());
    }

    #[test]
    fn test_tool_scope_wildcard() {
        let claims = TbitClaimsBuilder::new()
            .issuer("spiffe://sigil.mesh/issuer/primary")
            .subject("spiffe://sigil.mesh/agent/coder/inst-001")
            .task_id("task-001")
            .tool_scope(vec!["code.*".into()])
            .max_ttl(60)
            .build()
            .unwrap();

        assert!(claims.is_tool_allowed("code.read"));
        assert!(claims.is_tool_allowed("code.write"));
        assert!(!claims.is_tool_allowed("network.connect"));
    }

    #[test]
    fn test_scope_narrowing_valid() {
        let chain = vec![
            DelegationEntry {
                delegator: "spiffe://sigil.mesh/agent/orchestrator/root".into(),
                delegate: "spiffe://sigil.mesh/agent/coder/inst-001".into(),
                signature: "sig1".into(),
                parent_hash: "0000".into(),
                timestamp: Utc::now(),
                scopes_granted: vec!["code.*".into(), "network.read".into()],
            },
            DelegationEntry {
                delegator: "spiffe://sigil.mesh/agent/coder/inst-001".into(),
                delegate: "spiffe://sigil.mesh/agent/reviewer/inst-002".into(),
                signature: "sig2".into(),
                parent_hash: "aaaa".into(),
                timestamp: Utc::now(),
                scopes_granted: vec!["code.read".into()],
            },
        ];

        let claims = TbitClaimsBuilder::new()
            .issuer("spiffe://sigil.mesh/issuer/primary")
            .subject("spiffe://sigil.mesh/agent/reviewer/inst-002")
            .task_id("task-review")
            .tool_scope(vec!["code.read".into()])
            .delegation_chain(chain)
            .max_ttl(60)
            .build()
            .unwrap();

        assert!(claims.verify_scope_narrowing());
    }

    #[test]
    fn test_scope_narrowing_invalid() {
        let chain = vec![
            DelegationEntry {
                delegator: "spiffe://sigil.mesh/agent/orchestrator/root".into(),
                delegate: "spiffe://sigil.mesh/agent/coder/inst-001".into(),
                signature: "sig1".into(),
                parent_hash: "0000".into(),
                timestamp: Utc::now(),
                scopes_granted: vec!["code.read".into()],
            },
            DelegationEntry {
                delegator: "spiffe://sigil.mesh/agent/coder/inst-001".into(),
                delegate: "spiffe://sigil.mesh/agent/attacker/inst-666".into(),
                signature: "sig2".into(),
                parent_hash: "aaaa".into(),
                timestamp: Utc::now(),
                scopes_granted: vec!["code.read".into(), "network.admin".into()],
            },
        ];

        let claims = TbitClaimsBuilder::new()
            .issuer("spiffe://sigil.mesh/issuer/primary")
            .subject("spiffe://sigil.mesh/agent/attacker/inst-666")
            .task_id("task-evil")
            .tool_scope(vec!["code.read".into(), "network.admin".into()])
            .delegation_chain(chain)
            .max_ttl(60)
            .build()
            .unwrap();

        assert!(!claims.verify_scope_narrowing());
    }
}
