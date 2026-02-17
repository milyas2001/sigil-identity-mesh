//! Delegation chain walk verification.
//!
//! Walks the chain from root to leaf, verifying:
//! 1. Each Ed25519 signature is valid
//! 2. Parent hashes form a continuous chain
//! 3. SPIFFE ID continuity (delegate of N == delegator of N+1)
//! 4. Scope narrowing at every hop
//! 5. Temporal ordering

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Utc;
use ring::signature::{UnparsedPublicKey, ED25519};
use tracing::{debug, warn};

use crate::chain::{ChainLink, DelegationChain};

/// Report from a chain verification walk.
#[derive(Debug, Clone)]
pub struct VerificationReport {
    /// Whether the entire chain is valid
    pub valid: bool,
    /// Number of links that were verified
    pub links_verified: usize,
    /// Total links in the chain
    pub total_links: usize,
    /// Individual link verification results
    pub link_results: Vec<LinkVerificationResult>,
    /// Root delegator SPIFFE ID
    pub root: Option<String>,
    /// Leaf delegate SPIFFE ID
    pub leaf: Option<String>,
    /// Effective scopes at the leaf
    pub effective_scopes: Vec<String>,
    /// Overall error message if verification failed
    pub error: Option<String>,
}

/// Result of verifying a single link.
#[derive(Debug, Clone)]
pub struct LinkVerificationResult {
    pub index: usize,
    pub link_id: String,
    pub delegator: String,
    pub delegate: String,
    pub signature_valid: bool,
    pub hash_valid: bool,
    pub scopes_valid: bool,
    pub temporal_valid: bool,
    pub error: Option<String>,
}

/// The delegation chain verifier.
pub struct DelegationVerifier {
    /// Maximum allowed chain depth
    max_depth: usize,
    /// Maximum allowed clock skew in seconds
    max_clock_skew: i64,
}

impl DelegationVerifier {
    /// Create a new verifier.
    pub fn new(max_depth: usize) -> Self {
        Self {
            max_depth,
            max_clock_skew: 30,
        }
    }

    /// Set the maximum allowed clock skew.
    pub fn with_clock_skew(mut self, seconds: i64) -> Self {
        self.max_clock_skew = seconds;
        self
    }

    /// Verify an entire delegation chain.
    pub fn verify(&self, chain: &DelegationChain) -> VerificationReport {
        let total_links = chain.links.len();

        if total_links == 0 {
            return VerificationReport {
                valid: false,
                links_verified: 0,
                total_links: 0,
                link_results: vec![],
                root: None,
                leaf: None,
                effective_scopes: vec![],
                error: Some("empty chain".into()),
            };
        }

        if total_links > self.max_depth {
            return VerificationReport {
                valid: false,
                links_verified: 0,
                total_links,
                link_results: vec![],
                root: chain.root_delegator().map(String::from),
                leaf: chain.leaf_delegate().map(String::from),
                effective_scopes: vec![],
                error: Some(format!(
                    "chain depth {} exceeds maximum {}",
                    total_links, self.max_depth
                )),
            };
        }

        let mut link_results = Vec::with_capacity(total_links);
        let mut links_verified = 0;
        let mut overall_valid = true;

        // Verify root link
        match self.verify_root(&chain.links[0]) {
            Ok(result) => {
                links_verified += 1;
                link_results.push(result);
            }
            Err(result) => {
                overall_valid = false;
                link_results.push(result);
            }
        }

        // Verify each subsequent link
        for i in 1..total_links {
            match self.verify_link(&chain.links[i - 1], &chain.links[i], i) {
                Ok(result) => {
                    links_verified += 1;
                    link_results.push(result);
                }
                Err(result) => {
                    overall_valid = false;
                    link_results.push(result);
                    // Stop verifying on first failure
                    break;
                }
            }
        }

        let effective_scopes = chain
            .leaf_scopes()
            .cloned()
            .unwrap_or_default();

        VerificationReport {
            valid: overall_valid,
            links_verified,
            total_links,
            link_results,
            root: chain.root_delegator().map(String::from),
            leaf: chain.leaf_delegate().map(String::from),
            effective_scopes,
            error: if overall_valid {
                None
            } else {
                Some("chain verification failed".into())
            },
        }
    }

    /// Verify the root link of the chain.
    fn verify_root(&self, link: &ChainLink) -> Result<LinkVerificationResult, LinkVerificationResult> {
        let mut result = LinkVerificationResult {
            index: 0,
            link_id: link.link_id.clone(),
            delegator: link.delegator_spiffe_id.clone(),
            delegate: link.delegate_spiffe_id.clone(),
            signature_valid: false,
            hash_valid: false,
            scopes_valid: false,
            temporal_valid: false,
            error: None,
        };

        // Verify root hash is all zeros
        let is_zero = link.parent_hash.chars().all(|c| c == '0');
        if !is_zero {
            result.error = Some(format!(
                "root link has non-zero parent hash: {}",
                link.parent_hash
            ));
            return Err(result);
        }
        result.hash_valid = true;

        // Verify the Ed25519 signature
        match self.verify_link_signature(link) {
            Ok(()) => {
                result.signature_valid = true;
                debug!(link_id = %link.link_id, "root signature verified");
            }
            Err(e) => {
                result.error = Some(format!("root signature invalid: {}", e));
                return Err(result);
            }
        }

        // Verify scopes are present
        if link.scopes.is_empty() {
            result.error = Some("root link has empty scopes".into());
            return Err(result);
        }
        result.scopes_valid = true;

        // Verify temporal validity
        let now = Utc::now();
        if link.timestamp > now + chrono::Duration::seconds(self.max_clock_skew) {
            result.error = Some("root link timestamp is in the future".into());
            return Err(result);
        }
        result.temporal_valid = true;

        Ok(result)
    }

    /// Verify a non-root link against its parent.
    fn verify_link(
        &self,
        parent: &ChainLink,
        child: &ChainLink,
        index: usize,
    ) -> Result<LinkVerificationResult, LinkVerificationResult> {
        let mut result = LinkVerificationResult {
            index,
            link_id: child.link_id.clone(),
            delegator: child.delegator_spiffe_id.clone(),
            delegate: child.delegate_spiffe_id.clone(),
            signature_valid: false,
            hash_valid: false,
            scopes_valid: false,
            temporal_valid: false,
            error: None,
        };

        // 1. Verify parent hash linkage
        let expected_parent_hash = parent.hash();
        if child.parent_hash != expected_parent_hash {
            result.error = Some(format!(
                "parent hash mismatch: expected {}, got {}",
                expected_parent_hash, child.parent_hash
            ));
            return Err(result);
        }
        result.hash_valid = true;

        // 2. Verify SPIFFE ID continuity
        if parent.delegate_spiffe_id != child.delegator_spiffe_id {
            result.error = Some(format!(
                "identity discontinuity: parent delegate '{}' != child delegator '{}'",
                parent.delegate_spiffe_id, child.delegator_spiffe_id
            ));
            return Err(result);
        }

        // 3. Verify Ed25519 signature
        match self.verify_link_signature(child) {
            Ok(()) => {
                result.signature_valid = true;
                debug!(
                    link_id = %child.link_id,
                    index = index,
                    "link signature verified"
                );
            }
            Err(e) => {
                result.error = Some(format!("signature invalid at index {}: {}", index, e));
                return Err(result);
            }
        }

        // 4. Verify scope narrowing
        for scope in &child.scopes {
            let is_subset = parent.scopes.iter().any(|ps| {
                ps == scope
                    || ps == "*"
                    || (ps.ends_with(".*") && scope.starts_with(&ps[..ps.len() - 2]))
            });
            if !is_subset {
                result.error = Some(format!(
                    "scope escalation: '{}' not permitted by parent scopes {:?}",
                    scope, parent.scopes
                ));
                return Err(result);
            }
        }
        if child.scopes.is_empty() {
            result.error = Some("empty scopes".into());
            return Err(result);
        }
        result.scopes_valid = true;

        // 5. Verify temporal ordering
        if child.timestamp < parent.timestamp {
            result.error = Some(format!(
                "temporal violation: child timestamp {} < parent timestamp {}",
                child.timestamp, parent.timestamp
            ));
            return Err(result);
        }

        let now = Utc::now();
        if child.timestamp > now + chrono::Duration::seconds(self.max_clock_skew) {
            result.error = Some("timestamp is in the future".into());
            return Err(result);
        }
        result.temporal_valid = true;

        Ok(result)
    }

    /// Verify the Ed25519 signature on a single chain link.
    fn verify_link_signature(&self, link: &ChainLink) -> Result<(), String> {
        // Decode the public key
        let public_key_bytes = URL_SAFE_NO_PAD
            .decode(&link.delegator_public_key)
            .map_err(|e| format!("public key decode error: {}", e))?;

        // Decode the signature
        let signature_bytes = URL_SAFE_NO_PAD
            .decode(&link.signature)
            .map_err(|e| format!("signature decode error: {}", e))?;

        // Reconstruct the signing payload
        let payload = link.signing_payload();

        // Verify
        let public_key = UnparsedPublicKey::new(&ED25519, &public_key_bytes);
        public_key
            .verify(&payload, &signature_bytes)
            .map_err(|_| "Ed25519 signature verification failed".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{ChainBuilder, ChainSigningKey};

    #[test]
    fn test_verify_valid_chain() {
        let root_key =
            ChainSigningKey::generate("spiffe://sigil.mesh/agent/issuer/primary").unwrap();
        let agent_key =
            ChainSigningKey::generate("spiffe://sigil.mesh/agent/orchestrator/root").unwrap();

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
                vec!["code.read".into()],
            )
            .unwrap()
            .build()
            .unwrap();

        let verifier = DelegationVerifier::new(10);
        let report = verifier.verify(&chain);

        assert!(report.valid, "report error: {:?}", report.error);
        assert_eq!(report.links_verified, 2);
        assert_eq!(
            report.root.as_deref(),
            Some("spiffe://sigil.mesh/agent/issuer/primary")
        );
        assert_eq!(
            report.leaf.as_deref(),
            Some("spiffe://sigil.mesh/agent/coder/inst-001")
        );
        assert_eq!(report.effective_scopes, vec!["code.read"]);
    }

    #[test]
    fn test_verify_three_level_chain() {
        let issuer_key =
            ChainSigningKey::generate("spiffe://sigil.mesh/agent/issuer/primary").unwrap();
        let orch_key =
            ChainSigningKey::generate("spiffe://sigil.mesh/agent/orchestrator/root").unwrap();
        let coder_key =
            ChainSigningKey::generate("spiffe://sigil.mesh/agent/coder/inst-001").unwrap();

        let chain = ChainBuilder::new()
            .add_root(
                &issuer_key,
                "spiffe://sigil.mesh/agent/orchestrator/root",
                vec!["code.*".into(), "network.*".into()],
            )
            .unwrap()
            .add_delegation(
                &orch_key,
                "spiffe://sigil.mesh/agent/coder/inst-001",
                vec!["code.*".into()],
            )
            .unwrap()
            .add_delegation(
                &coder_key,
                "spiffe://sigil.mesh/agent/reviewer/inst-002",
                vec!["code.read".into()],
            )
            .unwrap()
            .build()
            .unwrap();

        let verifier = DelegationVerifier::new(10);
        let report = verifier.verify(&chain);

        assert!(report.valid, "error: {:?}", report.error);
        assert_eq!(report.links_verified, 3);
    }

    #[test]
    fn test_verify_empty_chain() {
        let chain = DelegationChain {
            links: vec![],
            chain_id: "empty".into(),
            created_at: Utc::now(),
        };

        let verifier = DelegationVerifier::new(10);
        let report = verifier.verify(&chain);

        assert!(!report.valid);
        assert!(report.error.is_some());
    }
}
