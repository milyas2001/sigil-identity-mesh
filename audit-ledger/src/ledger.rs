//! Append-only audit ledger backed by a Merkle tree.
//!
//! Every significant event in SIGIL (token issuance, validation, delegation,
//! revocation) is recorded as an AuditEntry and anchored in the Merkle tree.
//! This provides tamper-evidence: any modification to past entries will
//! change the Merkle root and be detectable.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, RwLock};
use uuid::Uuid;

use crate::merkle::{MerkleProof, MerkleTree};

/// Types of auditable events.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum AuditEventType {
    /// A TBIT token was issued
    TokenIssued,
    /// A TBIT token was validated
    TokenValidated,
    /// A TBIT token was rejected (failed validation)
    TokenRejected,
    /// A TBIT token was revoked
    TokenRevoked,
    /// A delegation chain was created
    DelegationCreated,
    /// A delegation chain was verified
    DelegationVerified,
    /// A policy evaluation occurred
    PolicyEvaluated,
    /// A tool invocation was authorized
    ToolAuthorized,
    /// A tool invocation was denied
    ToolDenied,
    /// A key rotation occurred
    KeyRotated,
    /// An attestation was created
    AttestationCreated,
}

impl std::fmt::Display for AuditEventType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TokenIssued => write!(f, "token_issued"),
            Self::TokenValidated => write!(f, "token_validated"),
            Self::TokenRejected => write!(f, "token_rejected"),
            Self::TokenRevoked => write!(f, "token_revoked"),
            Self::DelegationCreated => write!(f, "delegation_created"),
            Self::DelegationVerified => write!(f, "delegation_verified"),
            Self::PolicyEvaluated => write!(f, "policy_evaluated"),
            Self::ToolAuthorized => write!(f, "tool_authorized"),
            Self::ToolDenied => write!(f, "tool_denied"),
            Self::KeyRotated => write!(f, "key_rotated"),
            Self::AttestationCreated => write!(f, "attestation_created"),
        }
    }
}

/// A single audit entry in the ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Unique entry ID
    pub entry_id: String,
    /// Sequence number (monotonically increasing)
    pub sequence: u64,
    /// When this event occurred
    pub timestamp: DateTime<Utc>,
    /// Type of event
    pub event_type: AuditEventType,
    /// SPIFFE ID of the actor that triggered this event
    pub actor: String,
    /// SPIFFE ID of the subject of this event (if applicable)
    pub subject: Option<String>,
    /// Task ID related to this event
    pub task_id: Option<String>,
    /// Hash of the token involved (if applicable)
    pub token_hash: Option<String>,
    /// Hash of the delegation chain involved (if applicable)
    pub chain_id: Option<String>,
    /// Additional metadata
    pub metadata: serde_json::Value,
    /// SHA-256 hash of the previous entry (for chaining)
    pub prev_entry_hash: String,
    /// SHA-256 hash of this entry (computed from all fields above)
    pub entry_hash: String,
}

impl AuditEntry {
    /// Compute the hash of this entry (excluding the entry_hash field itself).
    pub fn compute_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.entry_id.as_bytes());
        hasher.update(self.sequence.to_be_bytes());
        hasher.update(self.timestamp.to_rfc3339().as_bytes());
        hasher.update(self.event_type.to_string().as_bytes());
        hasher.update(self.actor.as_bytes());
        if let Some(ref subject) = self.subject {
            hasher.update(subject.as_bytes());
        }
        if let Some(ref task_id) = self.task_id {
            hasher.update(task_id.as_bytes());
        }
        if let Some(ref token_hash) = self.token_hash {
            hasher.update(token_hash.as_bytes());
        }
        if let Some(ref chain_id) = self.chain_id {
            hasher.update(chain_id.as_bytes());
        }
        hasher.update(self.metadata.to_string().as_bytes());
        hasher.update(self.prev_entry_hash.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Verify the integrity of this entry's hash.
    pub fn verify_hash(&self) -> bool {
        self.compute_hash() == self.entry_hash
    }
}

/// The append-only audit ledger.
pub struct AuditLedger {
    /// All entries in order
    entries: Arc<RwLock<Vec<AuditEntry>>>,
    /// The Merkle tree anchoring all entries
    merkle_tree: Arc<RwLock<MerkleTree>>,
    /// Current sequence number
    sequence: Arc<RwLock<u64>>,
}

impl AuditLedger {
    /// Create a new empty audit ledger.
    pub fn new() -> Self {
        Self {
            entries: Arc::new(RwLock::new(Vec::new())),
            merkle_tree: Arc::new(RwLock::new(MerkleTree::new())),
            sequence: Arc::new(RwLock::new(0)),
        }
    }

    /// Record a new audit event.
    pub fn record(&self, event: AuditEvent) -> Result<AuditReceipt, LedgerError> {
        let mut entries = self.entries.write().map_err(|_| LedgerError::LockPoisoned)?;
        let mut tree = self.merkle_tree.write().map_err(|_| LedgerError::LockPoisoned)?;
        let mut seq = self.sequence.write().map_err(|_| LedgerError::LockPoisoned)?;

        *seq += 1;
        let sequence = *seq;

        let prev_entry_hash = entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));

        let mut entry = AuditEntry {
            entry_id: Uuid::new_v4().to_string(),
            sequence,
            timestamp: Utc::now(),
            event_type: event.event_type,
            actor: event.actor,
            subject: event.subject,
            task_id: event.task_id,
            token_hash: event.token_hash,
            chain_id: event.chain_id,
            metadata: event.metadata.unwrap_or(serde_json::Value::Null),
            prev_entry_hash,
            entry_hash: String::new(),
        };

        // Compute the entry hash
        entry.entry_hash = entry.compute_hash();

        // Append to the Merkle tree
        tree.append(entry.entry_hash.as_bytes());

        let merkle_root = tree.root().unwrap_or("").to_string();
        let leaf_index = tree.len() - 1;

        // Generate the inclusion proof
        let proof = tree.proof(leaf_index);

        entries.push(entry.clone());

        Ok(AuditReceipt {
            entry_id: entry.entry_id,
            sequence,
            entry_hash: entry.entry_hash,
            merkle_root,
            leaf_index,
            proof,
        })
    }

    /// Get the current Merkle root.
    pub fn merkle_root(&self) -> Result<Option<String>, LedgerError> {
        let tree = self.merkle_tree.read().map_err(|_| LedgerError::LockPoisoned)?;
        Ok(tree.root().map(String::from))
    }

    /// Get the total number of entries.
    pub fn len(&self) -> Result<usize, LedgerError> {
        let entries = self.entries.read().map_err(|_| LedgerError::LockPoisoned)?;
        Ok(entries.len())
    }

    /// Check if the ledger is empty.
    pub fn is_empty(&self) -> Result<bool, LedgerError> {
        Ok(self.len()? == 0)
    }

    /// Get an entry by its sequence number.
    pub fn get_by_sequence(&self, sequence: u64) -> Result<Option<AuditEntry>, LedgerError> {
        let entries = self.entries.read().map_err(|_| LedgerError::LockPoisoned)?;
        Ok(entries.iter().find(|e| e.sequence == sequence).cloned())
    }

    /// Get an entry by its entry ID.
    pub fn get_by_id(&self, entry_id: &str) -> Result<Option<AuditEntry>, LedgerError> {
        let entries = self.entries.read().map_err(|_| LedgerError::LockPoisoned)?;
        Ok(entries.iter().find(|e| e.entry_id == entry_id).cloned())
    }

    /// Get all entries for a given task.
    pub fn get_by_task(&self, task_id: &str) -> Result<Vec<AuditEntry>, LedgerError> {
        let entries = self.entries.read().map_err(|_| LedgerError::LockPoisoned)?;
        Ok(entries
            .iter()
            .filter(|e| e.task_id.as_deref() == Some(task_id))
            .cloned()
            .collect())
    }

    /// Get all entries for a given actor.
    pub fn get_by_actor(&self, actor: &str) -> Result<Vec<AuditEntry>, LedgerError> {
        let entries = self.entries.read().map_err(|_| LedgerError::LockPoisoned)?;
        Ok(entries
            .iter()
            .filter(|e| e.actor == actor)
            .cloned()
            .collect())
    }

    /// Get entries by event type.
    pub fn get_by_type(&self, event_type: &AuditEventType) -> Result<Vec<AuditEntry>, LedgerError> {
        let entries = self.entries.read().map_err(|_| LedgerError::LockPoisoned)?;
        Ok(entries
            .iter()
            .filter(|e| &e.event_type == event_type)
            .cloned()
            .collect())
    }

    /// Get entries within a time range.
    pub fn get_by_time_range(
        &self,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<AuditEntry>, LedgerError> {
        let entries = self.entries.read().map_err(|_| LedgerError::LockPoisoned)?;
        Ok(entries
            .iter()
            .filter(|e| e.timestamp >= from && e.timestamp <= to)
            .cloned()
            .collect())
    }

    /// Verify the integrity of the entire ledger.
    pub fn verify_integrity(&self) -> Result<IntegrityReport, LedgerError> {
        let entries = self.entries.read().map_err(|_| LedgerError::LockPoisoned)?;

        let mut valid = true;
        let mut errors = Vec::new();

        for (i, entry) in entries.iter().enumerate() {
            // Verify entry hash
            if !entry.verify_hash() {
                valid = false;
                errors.push(format!(
                    "entry {} (seq {}): hash mismatch",
                    entry.entry_id, entry.sequence
                ));
            }

            // Verify chain linkage
            if i > 0 {
                let prev = &entries[i - 1];
                if entry.prev_entry_hash != prev.entry_hash {
                    valid = false;
                    errors.push(format!(
                        "entry {} (seq {}): prev_entry_hash mismatch",
                        entry.entry_id, entry.sequence
                    ));
                }
            } else {
                // First entry should reference all-zero hash
                if entry.prev_entry_hash != "0".repeat(64) {
                    valid = false;
                    errors.push(format!(
                        "first entry has non-zero prev_entry_hash: {}",
                        entry.prev_entry_hash
                    ));
                }
            }

            // Verify sequence ordering
            if entry.sequence != (i as u64 + 1) {
                valid = false;
                errors.push(format!(
                    "entry {}: expected sequence {}, got {}",
                    entry.entry_id,
                    i + 1,
                    entry.sequence
                ));
            }
        }

        Ok(IntegrityReport {
            valid,
            entries_checked: entries.len(),
            errors,
        })
    }

    /// Generate a Merkle proof for a specific entry.
    pub fn proof_for_entry(&self, sequence: u64) -> Result<Option<MerkleProof>, LedgerError> {
        let tree = self.merkle_tree.read().map_err(|_| LedgerError::LockPoisoned)?;

        if sequence == 0 || sequence as usize > tree.len() {
            return Ok(None);
        }

        Ok(tree.proof((sequence - 1) as usize))
    }

    /// Get all entries (for export/backup).
    pub fn all_entries(&self) -> Result<Vec<AuditEntry>, LedgerError> {
        let entries = self.entries.read().map_err(|_| LedgerError::LockPoisoned)?;
        Ok(entries.clone())
    }
}

impl Default for AuditLedger {
    fn default() -> Self {
        Self::new()
    }
}

/// An event to be recorded in the audit ledger.
pub struct AuditEvent {
    pub event_type: AuditEventType,
    pub actor: String,
    pub subject: Option<String>,
    pub task_id: Option<String>,
    pub token_hash: Option<String>,
    pub chain_id: Option<String>,
    pub metadata: Option<serde_json::Value>,
}

impl AuditEvent {
    pub fn token_issued(actor: &str, subject: &str, task_id: &str, token_hash: &str) -> Self {
        Self {
            event_type: AuditEventType::TokenIssued,
            actor: actor.to_string(),
            subject: Some(subject.to_string()),
            task_id: Some(task_id.to_string()),
            token_hash: Some(token_hash.to_string()),
            chain_id: None,
            metadata: None,
        }
    }

    pub fn token_validated(actor: &str, token_hash: &str) -> Self {
        Self {
            event_type: AuditEventType::TokenValidated,
            actor: actor.to_string(),
            subject: None,
            task_id: None,
            token_hash: Some(token_hash.to_string()),
            chain_id: None,
            metadata: None,
        }
    }

    pub fn token_revoked(actor: &str, token_hash: &str) -> Self {
        Self {
            event_type: AuditEventType::TokenRevoked,
            actor: actor.to_string(),
            subject: None,
            task_id: None,
            token_hash: Some(token_hash.to_string()),
            chain_id: None,
            metadata: None,
        }
    }

    pub fn delegation_created(actor: &str, subject: &str, chain_id: &str) -> Self {
        Self {
            event_type: AuditEventType::DelegationCreated,
            actor: actor.to_string(),
            subject: Some(subject.to_string()),
            task_id: None,
            token_hash: None,
            chain_id: Some(chain_id.to_string()),
            metadata: None,
        }
    }

    pub fn tool_authorized(actor: &str, tool: &str, token_hash: &str) -> Self {
        Self {
            event_type: AuditEventType::ToolAuthorized,
            actor: actor.to_string(),
            subject: None,
            task_id: None,
            token_hash: Some(token_hash.to_string()),
            chain_id: None,
            metadata: Some(serde_json::json!({ "tool": tool })),
        }
    }

    pub fn tool_denied(actor: &str, tool: &str, reason: &str) -> Self {
        Self {
            event_type: AuditEventType::ToolDenied,
            actor: actor.to_string(),
            subject: None,
            task_id: None,
            token_hash: None,
            chain_id: None,
            metadata: Some(serde_json::json!({ "tool": tool, "reason": reason })),
        }
    }
}

/// Receipt returned after recording an audit event.
#[derive(Debug, Clone)]
pub struct AuditReceipt {
    pub entry_id: String,
    pub sequence: u64,
    pub entry_hash: String,
    pub merkle_root: String,
    pub leaf_index: usize,
    pub proof: Option<MerkleProof>,
}

/// Report from an integrity verification.
#[derive(Debug)]
pub struct IntegrityReport {
    pub valid: bool,
    pub entries_checked: usize,
    pub errors: Vec<String>,
}

/// Errors from ledger operations.
#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("internal lock poisoned")]
    LockPoisoned,

    #[error("entry not found")]
    NotFound,

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_record_and_retrieve() {
        let ledger = AuditLedger::new();

        let event = AuditEvent::token_issued(
            "spiffe://sigil.mesh/agent/issuer/primary",
            "spiffe://sigil.mesh/agent/coder/inst-001",
            "task-123",
            "hash-abc",
        );

        let receipt = ledger.record(event).unwrap();
        assert_eq!(receipt.sequence, 1);
        assert!(!receipt.entry_hash.is_empty());
        assert!(!receipt.merkle_root.is_empty());

        let entry = ledger.get_by_sequence(1).unwrap().unwrap();
        assert_eq!(entry.event_type, AuditEventType::TokenIssued);
    }

    #[test]
    fn test_multiple_entries() {
        let ledger = AuditLedger::new();

        for i in 0..10 {
            let event = AuditEvent::token_issued(
                "spiffe://sigil.mesh/agent/issuer/primary",
                &format!("spiffe://sigil.mesh/agent/coder/inst-{:03}", i),
                &format!("task-{}", i),
                &format!("hash-{}", i),
            );
            ledger.record(event).unwrap();
        }

        assert_eq!(ledger.len().unwrap(), 10);
    }

    #[test]
    fn test_integrity_verification() {
        let ledger = AuditLedger::new();

        for i in 0..5 {
            let event = AuditEvent::token_issued(
                "spiffe://sigil.mesh/agent/issuer/primary",
                "spiffe://sigil.mesh/agent/coder/inst-001",
                &format!("task-{}", i),
                &format!("hash-{}", i),
            );
            ledger.record(event).unwrap();
        }

        let report = ledger.verify_integrity().unwrap();
        assert!(report.valid, "errors: {:?}", report.errors);
        assert_eq!(report.entries_checked, 5);
    }

    #[test]
    fn test_query_by_task() {
        let ledger = AuditLedger::new();

        let event1 = AuditEvent::token_issued(
            "actor", "subject", "task-A", "hash-1",
        );
        let event2 = AuditEvent::token_issued(
            "actor", "subject", "task-B", "hash-2",
        );
        let event3 = AuditEvent::token_issued(
            "actor", "subject", "task-A", "hash-3",
        );

        ledger.record(event1).unwrap();
        ledger.record(event2).unwrap();
        ledger.record(event3).unwrap();

        let task_a = ledger.get_by_task("task-A").unwrap();
        assert_eq!(task_a.len(), 2);

        let task_b = ledger.get_by_task("task-B").unwrap();
        assert_eq!(task_b.len(), 1);
    }

    #[test]
    fn test_query_by_event_type() {
        let ledger = AuditLedger::new();

        ledger.record(AuditEvent::token_issued("a", "s", "t", "h1")).unwrap();
        ledger.record(AuditEvent::token_revoked("a", "h2")).unwrap();
        ledger.record(AuditEvent::token_issued("a", "s", "t", "h3")).unwrap();

        let issued = ledger.get_by_type(&AuditEventType::TokenIssued).unwrap();
        assert_eq!(issued.len(), 2);

        let revoked = ledger.get_by_type(&AuditEventType::TokenRevoked).unwrap();
        assert_eq!(revoked.len(), 1);
    }

    #[test]
    fn test_merkle_proof_for_entry() {
        let ledger = AuditLedger::new();

        for i in 0..8 {
            let event = AuditEvent::token_issued(
                "actor", "subject", &format!("task-{}", i), &format!("hash-{}", i),
            );
            ledger.record(event).unwrap();
        }

        let proof = ledger.proof_for_entry(4).unwrap().unwrap();
        assert!(MerkleTree::verify_proof(&proof));
    }

    #[test]
    fn test_entry_hash_integrity() {
        let ledger = AuditLedger::new();

        let event = AuditEvent::token_issued("actor", "subject", "task", "hash");
        ledger.record(event).unwrap();

        let entry = ledger.get_by_sequence(1).unwrap().unwrap();
        assert!(entry.verify_hash());
    }
}
