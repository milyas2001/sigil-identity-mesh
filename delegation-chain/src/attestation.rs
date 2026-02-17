//! Signed attestation structures for delegation evidence.
//!
//! Attestations are signed statements that prove specific facts about
//! delegation authority, tool usage, or policy compliance. They can be
//! independently verified and recorded in the audit ledger.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::chain::ChainSigningKey;

/// The type of attestation being made.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum AttestationType {
    /// Attests that a delegation was properly authorized
    DelegationAuthorized,
    /// Attests that a tool invocation was within scope
    ToolInvocationAuthorized,
    /// Attests that a policy check passed
    PolicyCompliance,
    /// Attests that a token was properly validated
    TokenValidated,
    /// Attests that a token was revoked
    TokenRevoked,
    /// Attests that a chain was verified
    ChainVerified,
    /// Custom attestation type
    Custom(String),
}

impl std::fmt::Display for AttestationType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DelegationAuthorized => write!(f, "delegation_authorized"),
            Self::ToolInvocationAuthorized => write!(f, "tool_invocation_authorized"),
            Self::PolicyCompliance => write!(f, "policy_compliance"),
            Self::TokenValidated => write!(f, "token_validated"),
            Self::TokenRevoked => write!(f, "token_revoked"),
            Self::ChainVerified => write!(f, "chain_verified"),
            Self::Custom(s) => write!(f, "custom:{}", s),
        }
    }
}

/// An unsigned attestation containing the facts being attested.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attestation {
    /// Unique identifier for this attestation
    pub attestation_id: String,
    /// Type of attestation
    pub attestation_type: AttestationType,
    /// SPIFFE ID of the entity making the attestation
    pub attester: String,
    /// SPIFFE ID of the entity being attested about
    pub subject: String,
    /// When the attestation was created
    pub timestamp: DateTime<Utc>,
    /// The specific claims being attested
    pub claims: AttestationClaims,
    /// Reference to the task this attestation relates to
    pub task_id: String,
    /// Optional reference to a delegation chain ID
    pub chain_id: Option<String>,
}

/// The specific claims within an attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationClaims {
    /// Key-value pairs of attested facts
    pub facts: Vec<AttestationFact>,
    /// Optional evidence hash (e.g., hash of the token or chain)
    pub evidence_hash: Option<String>,
}

/// A single fact within an attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationFact {
    pub key: String,
    pub value: String,
}

impl Attestation {
    /// Create a new attestation.
    pub fn new(
        attestation_type: AttestationType,
        attester: &str,
        subject: &str,
        task_id: &str,
        facts: Vec<AttestationFact>,
    ) -> Self {
        Self {
            attestation_id: Uuid::new_v4().to_string(),
            attestation_type,
            attester: attester.to_string(),
            subject: subject.to_string(),
            timestamp: Utc::now(),
            claims: AttestationClaims {
                facts,
                evidence_hash: None,
            },
            task_id: task_id.to_string(),
            chain_id: None,
        }
    }

    /// Set the evidence hash.
    pub fn with_evidence(mut self, evidence_hash: &str) -> Self {
        self.claims.evidence_hash = Some(evidence_hash.to_string());
        self
    }

    /// Set the chain ID reference.
    pub fn with_chain_id(mut self, chain_id: &str) -> Self {
        self.chain_id = Some(chain_id.to_string());
        self
    }

    /// Compute the SHA-256 hash of the attestation content (for signing).
    pub fn content_hash(&self) -> String {
        let content = serde_json::to_vec(self).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(&content);
        hex::encode(hasher.finalize())
    }

    /// Get the canonical bytes for signing.
    pub fn signing_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
}

/// A signed attestation: the attestation plus its Ed25519 signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedAttestation {
    /// The attestation being signed
    pub attestation: Attestation,
    /// Ed25519 signature over the attestation content (base64url)
    pub signature: String,
    /// Public key of the signer (base64url)
    pub signer_public_key: String,
    /// Hash of the signed attestation (for audit ledger reference)
    pub attestation_hash: String,
}

impl SignedAttestation {
    /// Create a signed attestation.
    pub fn sign(attestation: Attestation, signing_key: &ChainSigningKey) -> Self {
        let content = attestation.signing_bytes();
        let signature = signing_key.sign(&content);
        let sig_b64 = URL_SAFE_NO_PAD.encode(&signature);
        let pub_key_b64 = URL_SAFE_NO_PAD.encode(signing_key.public_key());

        // Compute hash of the entire signed attestation
        let mut hasher = Sha256::new();
        hasher.update(&content);
        hasher.update(&signature);
        let attestation_hash = hex::encode(hasher.finalize());

        Self {
            attestation,
            signature: sig_b64,
            signer_public_key: pub_key_b64,
            attestation_hash,
        }
    }

    /// Verify the signature on this attestation.
    pub fn verify(&self) -> Result<bool, String> {
        let public_key_bytes = URL_SAFE_NO_PAD
            .decode(&self.signer_public_key)
            .map_err(|e| format!("public key decode error: {}", e))?;

        let signature_bytes = URL_SAFE_NO_PAD
            .decode(&self.signature)
            .map_err(|e| format!("signature decode error: {}", e))?;

        let content = self.attestation.signing_bytes();

        let public_key = UnparsedPublicKey::new(&ED25519, &public_key_bytes);
        match public_key.verify(&content, &signature_bytes) {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    /// Verify that the signer matches the expected SPIFFE ID's public key.
    pub fn verify_signer(&self, expected_public_key: &[u8]) -> bool {
        let actual = URL_SAFE_NO_PAD.decode(&self.signer_public_key).unwrap_or_default();
        actual == expected_public_key
    }
}

/// Create an attestation for a delegation authorization event.
pub fn attest_delegation(
    attester: &str,
    delegator: &str,
    delegate: &str,
    task_id: &str,
    scopes: &[String],
    signing_key: &ChainSigningKey,
) -> SignedAttestation {
    let facts = vec![
        AttestationFact {
            key: "delegator".into(),
            value: delegator.to_string(),
        },
        AttestationFact {
            key: "delegate".into(),
            value: delegate.to_string(),
        },
        AttestationFact {
            key: "scopes".into(),
            value: scopes.join(","),
        },
    ];

    let attestation =
        Attestation::new(AttestationType::DelegationAuthorized, attester, delegate, task_id, facts);

    SignedAttestation::sign(attestation, signing_key)
}

/// Create an attestation for a tool invocation authorization.
pub fn attest_tool_invocation(
    attester: &str,
    agent: &str,
    task_id: &str,
    tool: &str,
    token_hash: &str,
    signing_key: &ChainSigningKey,
) -> SignedAttestation {
    let facts = vec![
        AttestationFact {
            key: "tool".into(),
            value: tool.to_string(),
        },
        AttestationFact {
            key: "token_hash".into(),
            value: token_hash.to_string(),
        },
    ];

    let attestation = Attestation::new(
        AttestationType::ToolInvocationAuthorized,
        attester,
        agent,
        task_id,
        facts,
    )
    .with_evidence(token_hash);

    SignedAttestation::sign(attestation, signing_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_and_verify_attestation() {
        let key =
            ChainSigningKey::generate("spiffe://sigil.mesh/agent/issuer/primary").unwrap();

        let attestation = Attestation::new(
            AttestationType::DelegationAuthorized,
            "spiffe://sigil.mesh/agent/issuer/primary",
            "spiffe://sigil.mesh/agent/coder/inst-001",
            "task-123",
            vec![
                AttestationFact {
                    key: "action".into(),
                    value: "delegate".into(),
                },
            ],
        );

        let signed = SignedAttestation::sign(attestation, &key);

        assert!(signed.verify().unwrap());
        assert!(signed.verify_signer(key.public_key()));
        assert!(!signed.attestation_hash.is_empty());
    }

    #[test]
    fn test_attest_delegation() {
        let key =
            ChainSigningKey::generate("spiffe://sigil.mesh/agent/issuer/primary").unwrap();

        let signed = attest_delegation(
            "spiffe://sigil.mesh/agent/issuer/primary",
            "spiffe://sigil.mesh/agent/issuer/primary",
            "spiffe://sigil.mesh/agent/coder/inst-001",
            "task-456",
            &["code.read".into(), "code.write".into()],
            &key,
        );

        assert!(signed.verify().unwrap());
        assert_eq!(
            signed.attestation.attestation_type,
            AttestationType::DelegationAuthorized
        );
    }

    #[test]
    fn test_attest_tool_invocation() {
        let key =
            ChainSigningKey::generate("spiffe://sigil.mesh/agent/validator/v1").unwrap();

        let signed = attest_tool_invocation(
            "spiffe://sigil.mesh/agent/validator/v1",
            "spiffe://sigil.mesh/agent/coder/inst-001",
            "task-789",
            "code.write",
            "abc123hash",
            &key,
        );

        assert!(signed.verify().unwrap());
        assert_eq!(
            signed.attestation.attestation_type,
            AttestationType::ToolInvocationAuthorized
        );
        assert_eq!(
            signed.attestation.claims.evidence_hash.as_deref(),
            Some("abc123hash")
        );
    }

    #[test]
    fn test_tampered_attestation_fails() {
        let key =
            ChainSigningKey::generate("spiffe://sigil.mesh/agent/issuer/primary").unwrap();

        let attestation = Attestation::new(
            AttestationType::PolicyCompliance,
            "spiffe://sigil.mesh/agent/issuer/primary",
            "spiffe://sigil.mesh/agent/coder/inst-001",
            "task-000",
            vec![],
        );

        let mut signed = SignedAttestation::sign(attestation, &key);

        // Tamper with the attestation
        signed.attestation.task_id = "tampered-task".into();

        // Verification should fail
        assert!(!signed.verify().unwrap());
    }
}
