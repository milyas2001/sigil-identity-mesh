//! Audit Ledger library for SIGIL.
//!
//! Provides a Merkle tree-backed, append-only audit log for recording
//! all token issuance, validation, delegation, and revocation events.

pub mod merkle;
pub mod ledger;
pub mod query;

pub use merkle::MerkleTree;
pub use ledger::{AuditLedger, AuditEntry, AuditEventType};
pub use query::{AuditQuery, AuditQueryResult, ComplianceReport};
