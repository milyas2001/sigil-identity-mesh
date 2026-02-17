//! TBIT Validator library for SIGIL.
//!
//! Provides comprehensive validation of Task-Bound Identity Tokens including:
//! - Ed25519 signature verification
//! - Claims validation (expiration, scope, audience)
//! - Delegation chain verification
//! - Token caching for performance

pub mod validator;
pub mod chain;
pub mod cache;

pub use validator::{TbitValidator, ValidationConfig, ValidationResult, ValidationError};
pub use chain::{ChainVerifier, ChainVerificationResult};
pub use cache::TokenCache;
