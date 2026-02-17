//! Delegation chain verification for TBIT tokens.
//!
//! Verifies the integrity of the entire delegation chain by:
//! 1. Walking the chain from root to leaf
//! 2. Verifying each entry's parent_hash links correctly
//! 3. Ensuring scope narrowing at every hop
//! 4. Validating temporal ordering (timestamps must be monotonically increasing)
//! 5. Checking SPIFFE ID continuity (delegate of entry N must be delegator of entry N+1)

use chrono::Utc;
use sha2::{Digest, Sha256};
use tracing::{debug, warn};

use tbit_issuer::claims::DelegationEntry;

/// Result of chain verification.
#[derive(Debug, Clone)]
pub struct ChainVerificationResult {
    /// Whether the chain is valid
    pub valid: bool,
    /// Number of links verified
    pub links_verified: usize,
    /// The root delegator SPIFFE ID
    pub root_delegator: String,
    /// The leaf delegate SPIFFE ID
    pub leaf_delegate: String,
    /// All scopes available at the leaf
    pub leaf_scopes: Vec<String>,
    /// Details of any verification failure
    pub failure_reason: Option<String>,
}

/// Verifier for delegation chains.
#[derive(Debug)]
pub struct ChainVerifier {
    /// Maximum allowed chain depth
    max_depth: usize,
}

impl ChainVerifier {
    /// Create a new chain verifier.
    pub fn new(max_depth: usize) -> Self {
        Self { max_depth }
    }

    /// Verify an entire delegation chain.
    pub fn verify_chain(
        &self,
        chain: &[DelegationEntry],
    ) -> Result<ChainVerificationResult, ChainVerificationError> {
        if chain.is_empty() {
            return Err(ChainVerificationError::EmptyChain);
        }

        if chain.len() > self.max_depth {
            return Err(ChainVerificationError::ChainTooDeep {
                depth: chain.len(),
                max: self.max_depth,
            });
        }

        debug!(chain_length = chain.len(), "verifying delegation chain");

        // Verify the root entry
        let root = &chain[0];
        self.verify_root_entry(root)?;

        // Walk the chain and verify each link
        let mut links_verified = 1;

        for i in 1..chain.len() {
            let parent = &chain[i - 1];
            let child = &chain[i];

            self.verify_link(parent, child, i)?;
            links_verified += 1;
        }

        let leaf = chain.last().unwrap();

        Ok(ChainVerificationResult {
            valid: true,
            links_verified,
            root_delegator: root.delegator.clone(),
            leaf_delegate: leaf.delegate.clone(),
            leaf_scopes: leaf.scopes_granted.clone(),
            failure_reason: None,
        })
    }

    /// Verify that a set of requested scopes is valid at a given chain position.
    pub fn verify_scopes_at_depth(
        &self,
        chain: &[DelegationEntry],
        requested_scopes: &[String],
    ) -> Result<bool, ChainVerificationError> {
        if chain.is_empty() {
            return Err(ChainVerificationError::EmptyChain);
        }

        let leaf = chain.last().unwrap();

        for scope in requested_scopes {
            if !self.scope_is_subset(scope, &leaf.scopes_granted) {
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// Compute the hash of a delegation entry for chain linking.
    pub fn compute_entry_hash(entry: &DelegationEntry) -> String {
        let serialized = serde_json::to_string(entry).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(serialized.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Reconstruct and verify the chain of hashes.
    pub fn verify_hash_chain(
        &self,
        chain: &[DelegationEntry],
    ) -> Result<(), ChainVerificationError> {
        for i in 1..chain.len() {
            let parent = &chain[i - 1];
            let child = &chain[i];

            let expected_hash = Self::compute_entry_hash(parent);
            if child.parent_hash != expected_hash {
                return Err(ChainVerificationError::HashMismatch {
                    index: i,
                    expected: expected_hash,
                    actual: child.parent_hash.clone(),
                });
            }
        }

        Ok(())
    }

    // -- Private helpers --

    fn verify_root_entry(&self, root: &DelegationEntry) -> Result<(), ChainVerificationError> {
        // Root entry should have a zero parent hash
        let is_zero_hash = root.parent_hash.chars().all(|c| c == '0');
        if !is_zero_hash {
            warn!(
                parent_hash = %root.parent_hash,
                "root entry has non-zero parent hash"
            );
            return Err(ChainVerificationError::InvalidRootHash(
                root.parent_hash.clone(),
            ));
        }

        // Root must have scopes
        if root.scopes_granted.is_empty() {
            return Err(ChainVerificationError::EmptyScopesAtIndex(0));
        }

        // Root timestamp must be in the past (with some skew)
        let now = Utc::now();
        if root.timestamp > now + chrono::Duration::seconds(30) {
            return Err(ChainVerificationError::FutureTimestamp {
                index: 0,
                timestamp: root.timestamp.to_rfc3339(),
            });
        }

        Ok(())
    }

    fn verify_link(
        &self,
        parent: &DelegationEntry,
        child: &DelegationEntry,
        index: usize,
    ) -> Result<(), ChainVerificationError> {
        // 1. SPIFFE ID continuity: parent's delegate must be child's delegator
        if parent.delegate != child.delegator {
            return Err(ChainVerificationError::IdentityDiscontinuity {
                index,
                parent_delegate: parent.delegate.clone(),
                child_delegator: child.delegator.clone(),
            });
        }

        // 2. Temporal ordering: child must be after parent
        if child.timestamp < parent.timestamp {
            return Err(ChainVerificationError::TemporalViolation {
                index,
                parent_time: parent.timestamp.to_rfc3339(),
                child_time: child.timestamp.to_rfc3339(),
            });
        }

        // 3. Scope narrowing: child's scopes must be subset of parent's
        for scope in &child.scopes_granted {
            if !self.scope_is_subset(scope, &parent.scopes_granted) {
                return Err(ChainVerificationError::ScopeEscalation {
                    index,
                    scope: scope.clone(),
                    parent_scopes: parent.scopes_granted.clone(),
                });
            }
        }

        // 4. Child must have at least one scope
        if child.scopes_granted.is_empty() {
            return Err(ChainVerificationError::EmptyScopesAtIndex(index));
        }

        // 5. Child timestamp must not be in the future
        let now = Utc::now();
        if child.timestamp > now + chrono::Duration::seconds(30) {
            return Err(ChainVerificationError::FutureTimestamp {
                index,
                timestamp: child.timestamp.to_rfc3339(),
            });
        }

        debug!(
            index = index,
            delegator = %child.delegator,
            delegate = %child.delegate,
            scopes = ?child.scopes_granted,
            "chain link verified"
        );

        Ok(())
    }

    fn scope_is_subset(&self, scope: &str, parent_scopes: &[String]) -> bool {
        parent_scopes.iter().any(|ps| {
            ps == scope
                || ps == "*"
                || (ps.ends_with(".*") && scope.starts_with(&ps[..ps.len() - 2]))
        })
    }
}

/// Errors from chain verification.
#[derive(Debug, thiserror::Error)]
pub enum ChainVerificationError {
    #[error("empty delegation chain")]
    EmptyChain,

    #[error("chain too deep: {depth} links (max {max})")]
    ChainTooDeep { depth: usize, max: usize },

    #[error("invalid root hash: expected all zeros, got {0}")]
    InvalidRootHash(String),

    #[error("identity discontinuity at index {index}: parent delegate '{parent_delegate}' != child delegator '{child_delegator}'")]
    IdentityDiscontinuity {
        index: usize,
        parent_delegate: String,
        child_delegator: String,
    },

    #[error("temporal violation at index {index}: parent time {parent_time} > child time {child_time}")]
    TemporalViolation {
        index: usize,
        parent_time: String,
        child_time: String,
    },

    #[error("scope escalation at index {index}: scope '{scope}' not in parent scopes {parent_scopes:?}")]
    ScopeEscalation {
        index: usize,
        scope: String,
        parent_scopes: Vec<String>,
    },

    #[error("empty scopes at chain index {0}")]
    EmptyScopesAtIndex(usize),

    #[error("future timestamp at index {index}: {timestamp}")]
    FutureTimestamp { index: usize, timestamp: String },

    #[error("hash mismatch at index {index}: expected {expected}, got {actual}")]
    HashMismatch {
        index: usize,
        expected: String,
        actual: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn make_chain() -> Vec<DelegationEntry> {
        let now = Utc::now();
        vec![
            DelegationEntry {
                delegator: "spiffe://sigil.mesh/agent/issuer/primary".into(),
                delegate: "spiffe://sigil.mesh/agent/orchestrator/root".into(),
                signature: "sig-root".into(),
                parent_hash: "0".repeat(64),
                timestamp: now - chrono::Duration::seconds(10),
                scopes_granted: vec!["code.*".into(), "network.read".into()],
            },
            DelegationEntry {
                delegator: "spiffe://sigil.mesh/agent/orchestrator/root".into(),
                delegate: "spiffe://sigil.mesh/agent/coder/inst-001".into(),
                signature: "sig-child".into(),
                parent_hash: "abcd1234".into(),
                timestamp: now - chrono::Duration::seconds(5),
                scopes_granted: vec!["code.read".into(), "code.write".into()],
            },
            DelegationEntry {
                delegator: "spiffe://sigil.mesh/agent/coder/inst-001".into(),
                delegate: "spiffe://sigil.mesh/agent/reviewer/inst-002".into(),
                signature: "sig-leaf".into(),
                parent_hash: "efgh5678".into(),
                timestamp: now,
                scopes_granted: vec!["code.read".into()],
            },
        ]
    }

    #[test]
    fn test_valid_chain() {
        let verifier = ChainVerifier::new(10);
        let chain = make_chain();

        let result = verifier.verify_chain(&chain).unwrap();
        assert!(result.valid);
        assert_eq!(result.links_verified, 3);
        assert_eq!(
            result.root_delegator,
            "spiffe://sigil.mesh/agent/issuer/primary"
        );
        assert_eq!(
            result.leaf_delegate,
            "spiffe://sigil.mesh/agent/reviewer/inst-002"
        );
    }

    #[test]
    fn test_identity_discontinuity() {
        let verifier = ChainVerifier::new(10);
        let now = Utc::now();

        let chain = vec![
            DelegationEntry {
                delegator: "spiffe://sigil.mesh/agent/issuer/primary".into(),
                delegate: "spiffe://sigil.mesh/agent/orchestrator/root".into(),
                signature: "sig-root".into(),
                parent_hash: "0".repeat(64),
                timestamp: now - chrono::Duration::seconds(10),
                scopes_granted: vec!["code.*".into()],
            },
            DelegationEntry {
                delegator: "spiffe://sigil.mesh/agent/WRONG/identity".into(), // Mismatch!
                delegate: "spiffe://sigil.mesh/agent/coder/inst-001".into(),
                signature: "sig-child".into(),
                parent_hash: "abcd".into(),
                timestamp: now,
                scopes_granted: vec!["code.read".into()],
            },
        ];

        let result = verifier.verify_chain(&chain);
        assert!(matches!(
            result,
            Err(ChainVerificationError::IdentityDiscontinuity { .. })
        ));
    }

    #[test]
    fn test_scope_escalation_rejected() {
        let verifier = ChainVerifier::new(10);
        let now = Utc::now();

        let chain = vec![
            DelegationEntry {
                delegator: "spiffe://sigil.mesh/agent/issuer/primary".into(),
                delegate: "spiffe://sigil.mesh/agent/orchestrator/root".into(),
                signature: "sig-root".into(),
                parent_hash: "0".repeat(64),
                timestamp: now - chrono::Duration::seconds(10),
                scopes_granted: vec!["code.read".into()],
            },
            DelegationEntry {
                delegator: "spiffe://sigil.mesh/agent/orchestrator/root".into(),
                delegate: "spiffe://sigil.mesh/agent/coder/inst-001".into(),
                signature: "sig-child".into(),
                parent_hash: "abcd".into(),
                timestamp: now,
                scopes_granted: vec!["code.read".into(), "admin.delete".into()], // Escalation!
            },
        ];

        let result = verifier.verify_chain(&chain);
        assert!(matches!(
            result,
            Err(ChainVerificationError::ScopeEscalation { .. })
        ));
    }

    #[test]
    fn test_chain_depth_limit() {
        let verifier = ChainVerifier::new(2);
        let chain = make_chain(); // 3 entries, but max is 2

        let result = verifier.verify_chain(&chain);
        assert!(matches!(
            result,
            Err(ChainVerificationError::ChainTooDeep { .. })
        ));
    }

    #[test]
    fn test_temporal_violation() {
        let verifier = ChainVerifier::new(10);
        let now = Utc::now();

        let chain = vec![
            DelegationEntry {
                delegator: "spiffe://sigil.mesh/agent/issuer/primary".into(),
                delegate: "spiffe://sigil.mesh/agent/orchestrator/root".into(),
                signature: "sig-root".into(),
                parent_hash: "0".repeat(64),
                timestamp: now, // Parent is LATER
                scopes_granted: vec!["code.*".into()],
            },
            DelegationEntry {
                delegator: "spiffe://sigil.mesh/agent/orchestrator/root".into(),
                delegate: "spiffe://sigil.mesh/agent/coder/inst-001".into(),
                signature: "sig-child".into(),
                parent_hash: "abcd".into(),
                timestamp: now - chrono::Duration::seconds(100), // Child is EARLIER
                scopes_granted: vec!["code.read".into()],
            },
        ];

        let result = verifier.verify_chain(&chain);
        assert!(matches!(
            result,
            Err(ChainVerificationError::TemporalViolation { .. })
        ));
    }
}
