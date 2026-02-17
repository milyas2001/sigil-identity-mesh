//! Ed25519 signature chaining for delegation authority.
//!
//! Each link in the chain is signed as:
//!   sign(parent_hash || child_spiffe_id || timestamp || scope_narrowing)
//!
//! This creates a cryptographic proof that each delegation was authorized
//! by the parent and that scopes were properly narrowed.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// A signing key for creating delegation chain links.
#[derive(Debug)]
pub struct ChainSigningKey {
    key_pair: Ed25519KeyPair,
    public_key_bytes: Vec<u8>,
    spiffe_id: String,
}

impl ChainSigningKey {
    /// Generate a new signing key for the given SPIFFE ID.
    pub fn generate(spiffe_id: &str) -> Result<Self, ChainError> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| ChainError::KeyGeneration)?;
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|e| ChainError::KeyParse(e.to_string()))?;
        let public_key_bytes = key_pair.public_key().as_ref().to_vec();

        Ok(Self {
            key_pair,
            public_key_bytes,
            spiffe_id: spiffe_id.to_string(),
        })
    }

    /// Get the public key bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key_bytes
    }

    /// Get the SPIFFE ID associated with this key.
    pub fn spiffe_id(&self) -> &str {
        &self.spiffe_id
    }

    /// Sign a delegation payload.
    pub fn sign(&self, payload: &[u8]) -> Vec<u8> {
        self.key_pair.sign(payload).as_ref().to_vec()
    }
}

/// A single link in the delegation chain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChainLink {
    /// Unique identifier for this link
    pub link_id: String,
    /// SPIFFE ID of the delegator (parent)
    pub delegator_spiffe_id: String,
    /// SPIFFE ID of the delegate (child)
    pub delegate_spiffe_id: String,
    /// Ed25519 public key of the delegator (base64url)
    pub delegator_public_key: String,
    /// SHA-256 hash of the parent link (hex). Root links use all zeros.
    pub parent_hash: String,
    /// Timestamp of this delegation
    pub timestamp: DateTime<Utc>,
    /// Scopes granted in this delegation
    pub scopes: Vec<String>,
    /// Ed25519 signature of: parent_hash || delegate_spiffe_id || timestamp || scopes
    pub signature: String,
}

impl ChainLink {
    /// Compute the SHA-256 hash of this link (used as parent_hash for the next link).
    pub fn hash(&self) -> String {
        let canonical = self.canonical_bytes();
        let mut hasher = Sha256::new();
        hasher.update(&canonical);
        hex::encode(hasher.finalize())
    }

    /// Get the canonical byte representation for hashing.
    fn canonical_bytes(&self) -> Vec<u8> {
        let canonical = format!(
            "{}||{}||{}||{}||{}||{}",
            self.link_id,
            self.delegator_spiffe_id,
            self.delegate_spiffe_id,
            self.parent_hash,
            self.timestamp.timestamp(),
            self.scopes.join(","),
        );
        canonical.into_bytes()
    }

    /// Get the signing payload: parent_hash || delegate_spiffe_id || timestamp || scopes
    pub fn signing_payload(&self) -> Vec<u8> {
        let payload = format!(
            "{}||{}||{}||{}",
            self.parent_hash,
            self.delegate_spiffe_id,
            self.timestamp.timestamp(),
            self.scopes.join(","),
        );
        payload.into_bytes()
    }
}

/// A complete delegation chain: ordered list of cryptographically linked entries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationChain {
    /// The ordered chain of links
    pub links: Vec<ChainLink>,
    /// Chain ID (derived from root link hash)
    pub chain_id: String,
    /// When the chain was created
    pub created_at: DateTime<Utc>,
}

impl DelegationChain {
    /// Get the root delegator SPIFFE ID.
    pub fn root_delegator(&self) -> Option<&str> {
        self.links.first().map(|l| l.delegator_spiffe_id.as_str())
    }

    /// Get the leaf delegate SPIFFE ID.
    pub fn leaf_delegate(&self) -> Option<&str> {
        self.links.last().map(|l| l.delegate_spiffe_id.as_str())
    }

    /// Get the depth of the chain.
    pub fn depth(&self) -> usize {
        self.links.len()
    }

    /// Get the scopes available at the leaf of the chain.
    pub fn leaf_scopes(&self) -> Option<&Vec<String>> {
        self.links.last().map(|l| &l.scopes)
    }
}

/// Builder for constructing delegation chains incrementally.
pub struct ChainBuilder {
    links: Vec<ChainLink>,
}

impl ChainBuilder {
    /// Create a new chain builder.
    pub fn new() -> Self {
        Self { links: Vec::new() }
    }

    /// Add the root delegation (first link in the chain).
    pub fn add_root(
        mut self,
        signing_key: &ChainSigningKey,
        delegate_spiffe_id: &str,
        scopes: Vec<String>,
    ) -> Result<Self, ChainError> {
        if !self.links.is_empty() {
            return Err(ChainError::RootAlreadyExists);
        }

        if scopes.is_empty() {
            return Err(ChainError::EmptyScopes);
        }

        let link_id = Uuid::new_v4().to_string();
        let parent_hash = "0".repeat(64);
        let timestamp = Utc::now();

        let mut link = ChainLink {
            link_id,
            delegator_spiffe_id: signing_key.spiffe_id().to_string(),
            delegate_spiffe_id: delegate_spiffe_id.to_string(),
            delegator_public_key: URL_SAFE_NO_PAD.encode(signing_key.public_key()),
            parent_hash,
            timestamp,
            scopes,
            signature: String::new(),
        };

        // Sign the link
        let payload = link.signing_payload();
        let signature = signing_key.sign(&payload);
        link.signature = URL_SAFE_NO_PAD.encode(&signature);

        self.links.push(link);
        Ok(self)
    }

    /// Add a child delegation link.
    pub fn add_delegation(
        mut self,
        signing_key: &ChainSigningKey,
        delegate_spiffe_id: &str,
        scopes: Vec<String>,
    ) -> Result<Self, ChainError> {
        if self.links.is_empty() {
            return Err(ChainError::NoRoot);
        }

        let parent = self.links.last().unwrap();

        // Verify the signing key matches the parent's delegate
        if signing_key.spiffe_id() != parent.delegate_spiffe_id {
            return Err(ChainError::SignerMismatch {
                expected: parent.delegate_spiffe_id.clone(),
                actual: signing_key.spiffe_id().to_string(),
            });
        }

        // Verify scope narrowing
        for scope in &scopes {
            let is_subset = parent.scopes.iter().any(|ps| {
                ps == scope
                    || ps == "*"
                    || (ps.ends_with(".*") && scope.starts_with(&ps[..ps.len() - 2]))
            });
            if !is_subset {
                return Err(ChainError::ScopeEscalation {
                    scope: scope.clone(),
                    parent_scopes: parent.scopes.clone(),
                });
            }
        }

        if scopes.is_empty() {
            return Err(ChainError::EmptyScopes);
        }

        let parent_hash = parent.hash();
        let link_id = Uuid::new_v4().to_string();
        let timestamp = Utc::now();

        let mut link = ChainLink {
            link_id,
            delegator_spiffe_id: signing_key.spiffe_id().to_string(),
            delegate_spiffe_id: delegate_spiffe_id.to_string(),
            delegator_public_key: URL_SAFE_NO_PAD.encode(signing_key.public_key()),
            parent_hash,
            timestamp,
            scopes,
            signature: String::new(),
        };

        let payload = link.signing_payload();
        let signature = signing_key.sign(&payload);
        link.signature = URL_SAFE_NO_PAD.encode(&signature);

        self.links.push(link);
        Ok(self)
    }

    /// Build the final delegation chain.
    pub fn build(self) -> Result<DelegationChain, ChainError> {
        if self.links.is_empty() {
            return Err(ChainError::NoRoot);
        }

        let chain_id = self.links[0].hash();

        Ok(DelegationChain {
            links: self.links,
            chain_id,
            created_at: Utc::now(),
        })
    }
}

impl Default for ChainBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Errors from chain operations.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    #[error("key generation failed")]
    KeyGeneration,

    #[error("key parse error: {0}")]
    KeyParse(String),

    #[error("root link already exists")]
    RootAlreadyExists,

    #[error("no root link; add_root must be called first")]
    NoRoot,

    #[error("signer mismatch: expected '{expected}', got '{actual}'")]
    SignerMismatch { expected: String, actual: String },

    #[error("scope escalation: '{scope}' not in parent scopes {parent_scopes:?}")]
    ScopeEscalation {
        scope: String,
        parent_scopes: Vec<String>,
    },

    #[error("empty scopes not allowed")]
    EmptyScopes,

    #[error("verification failed: {0}")]
    Verification(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_chain() {
        let root_key = ChainSigningKey::generate(
            "spiffe://sigil.mesh/agent/issuer/primary",
        )
        .unwrap();

        let agent_key = ChainSigningKey::generate(
            "spiffe://sigil.mesh/agent/orchestrator/root",
        )
        .unwrap();

        let chain = ChainBuilder::new()
            .add_root(
                &root_key,
                "spiffe://sigil.mesh/agent/orchestrator/root",
                vec!["code.*".into(), "network.read".into()],
            )
            .unwrap()
            .add_delegation(
                &agent_key,
                "spiffe://sigil.mesh/agent/coder/inst-001",
                vec!["code.read".into(), "code.write".into()],
            )
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(chain.depth(), 2);
        assert_eq!(
            chain.root_delegator().unwrap(),
            "spiffe://sigil.mesh/agent/issuer/primary"
        );
        assert_eq!(
            chain.leaf_delegate().unwrap(),
            "spiffe://sigil.mesh/agent/coder/inst-001"
        );
    }

    #[test]
    fn test_scope_narrowing_enforced() {
        let root_key = ChainSigningKey::generate(
            "spiffe://sigil.mesh/agent/issuer/primary",
        )
        .unwrap();

        let agent_key = ChainSigningKey::generate(
            "spiffe://sigil.mesh/agent/orchestrator/root",
        )
        .unwrap();

        let result = ChainBuilder::new()
            .add_root(
                &root_key,
                "spiffe://sigil.mesh/agent/orchestrator/root",
                vec!["code.read".into()],
            )
            .unwrap()
            .add_delegation(
                &agent_key,
                "spiffe://sigil.mesh/agent/coder/inst-001",
                vec!["code.read".into(), "admin.delete".into()], // Escalation!
            );

        assert!(result.is_err());
    }

    #[test]
    fn test_signer_mismatch_rejected() {
        let root_key = ChainSigningKey::generate(
            "spiffe://sigil.mesh/agent/issuer/primary",
        )
        .unwrap();

        // Wrong SPIFFE ID for the signer
        let wrong_key = ChainSigningKey::generate(
            "spiffe://sigil.mesh/agent/attacker/evil",
        )
        .unwrap();

        let result = ChainBuilder::new()
            .add_root(
                &root_key,
                "spiffe://sigil.mesh/agent/orchestrator/root",
                vec!["code.*".into()],
            )
            .unwrap()
            .add_delegation(
                &wrong_key,
                "spiffe://sigil.mesh/agent/coder/inst-001",
                vec!["code.read".into()],
            );

        assert!(matches!(result, Err(ChainError::SignerMismatch { .. })));
    }

    #[test]
    fn test_link_hashing() {
        let key = ChainSigningKey::generate(
            "spiffe://sigil.mesh/agent/issuer/primary",
        )
        .unwrap();

        let chain = ChainBuilder::new()
            .add_root(
                &key,
                "spiffe://sigil.mesh/agent/orchestrator/root",
                vec!["code.*".into()],
            )
            .unwrap()
            .build()
            .unwrap();

        let link = &chain.links[0];
        let hash = link.hash();

        // Hash should be consistent
        assert_eq!(hash.len(), 64);
        assert_eq!(link.hash(), hash);
    }
}
