//! Delegation chain library for SIGIL.
//!
//! Provides Ed25519 signature chaining, verification, and signed attestations
//! for proving delegation authority between AI agents.

pub mod chain;
pub mod verifier;
pub mod attestation;

pub use chain::{ChainBuilder, ChainLink, DelegationChain, ChainSigningKey};
pub use verifier::{DelegationVerifier, VerificationReport};
pub use attestation::{Attestation, AttestationType, SignedAttestation};
