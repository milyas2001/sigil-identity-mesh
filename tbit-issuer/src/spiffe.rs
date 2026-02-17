//! SPIFFE ID integration for SIGIL.
//!
//! Implements SPIFFE (Secure Production Identity Framework for Everyone) ID
//! generation and validation for AI agents in the SIGIL mesh.
//!
//! SPIFFE IDs follow the format:
//!   spiffe://<trust-domain>/agent/<agent-type>/<instance-id>

use thiserror::Error;
use uuid::Uuid;

/// The default trust domain for SIGIL deployments.
pub const DEFAULT_TRUST_DOMAIN: &str = "sigil.mesh";

/// Maximum length of a SPIFFE ID as per the SPIFFE specification.
pub const MAX_SPIFFE_ID_LENGTH: usize = 2048;

/// Known agent types in the SIGIL mesh.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AgentType {
    /// Orchestrator agents that coordinate other agents
    Orchestrator,
    /// Code generation and modification agents
    Coder,
    /// Code review and analysis agents
    Reviewer,
    /// Testing and QA agents
    Tester,
    /// Deployment and operations agents
    Deployer,
    /// Security scanning and audit agents
    Security,
    /// The TBIT issuer service itself
    Issuer,
    /// Custom agent type
    Custom(String),
}

impl AgentType {
    /// Get the string representation used in SPIFFE IDs.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Orchestrator => "orchestrator",
            Self::Coder => "coder",
            Self::Reviewer => "reviewer",
            Self::Tester => "tester",
            Self::Deployer => "deployer",
            Self::Security => "security",
            Self::Issuer => "issuer",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// Parse an agent type from a string.
    pub fn from_str(s: &str) -> Self {
        match s {
            "orchestrator" => Self::Orchestrator,
            "coder" => Self::Coder,
            "reviewer" => Self::Reviewer,
            "tester" => Self::Tester,
            "deployer" => Self::Deployer,
            "security" => Self::Security,
            "issuer" => Self::Issuer,
            other => Self::Custom(other.to_string()),
        }
    }
}

/// A validated SPIFFE ID for an agent in the SIGIL mesh.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpiffeId {
    /// The trust domain (e.g., "sigil.mesh")
    pub trust_domain: String,
    /// The type of agent
    pub agent_type: AgentType,
    /// The unique instance identifier
    pub instance_id: String,
}

impl SpiffeId {
    /// Create a new SPIFFE ID for an agent.
    pub fn new(trust_domain: &str, agent_type: AgentType, instance_id: &str) -> Result<Self, SpiffeError> {
        let id = Self {
            trust_domain: trust_domain.to_string(),
            agent_type,
            instance_id: instance_id.to_string(),
        };
        id.validate()?;
        Ok(id)
    }

    /// Generate a new SPIFFE ID with a random UUID instance ID.
    pub fn generate(trust_domain: &str, agent_type: AgentType) -> Result<Self, SpiffeError> {
        let instance_id = Uuid::new_v4().to_string();
        Self::new(trust_domain, agent_type, &instance_id)
    }

    /// Parse a SPIFFE ID from its URI string form.
    pub fn parse(uri: &str) -> Result<Self, SpiffeError> {
        if !uri.starts_with("spiffe://") {
            return Err(SpiffeError::InvalidScheme(uri.to_string()));
        }

        if uri.len() > MAX_SPIFFE_ID_LENGTH {
            return Err(SpiffeError::TooLong(uri.len()));
        }

        let path = &uri[9..]; // strip "spiffe://"
        let parts: Vec<&str> = path.split('/').collect();

        if parts.len() < 4 {
            return Err(SpiffeError::InvalidFormat(uri.to_string()));
        }

        let trust_domain = parts[0];
        if trust_domain.is_empty() {
            return Err(SpiffeError::EmptyTrustDomain);
        }

        if parts[1] != "agent" {
            return Err(SpiffeError::InvalidFormat(
                format!("expected 'agent' segment, got '{}'", parts[1]),
            ));
        }

        let agent_type = AgentType::from_str(parts[2]);
        let instance_id = parts[3..].join("/");

        if instance_id.is_empty() {
            return Err(SpiffeError::EmptyInstanceId);
        }

        Self::new(trust_domain, agent_type, &instance_id)
    }

    /// Convert to the full SPIFFE URI string.
    pub fn to_uri(&self) -> String {
        format!(
            "spiffe://{}/agent/{}/{}",
            self.trust_domain,
            self.agent_type.as_str(),
            self.instance_id
        )
    }

    /// Validate the SPIFFE ID components.
    fn validate(&self) -> Result<(), SpiffeError> {
        if self.trust_domain.is_empty() {
            return Err(SpiffeError::EmptyTrustDomain);
        }

        // Trust domain must be a valid DNS name
        if !self.trust_domain.chars().all(|c| c.is_alphanumeric() || c == '.' || c == '-') {
            return Err(SpiffeError::InvalidTrustDomain(self.trust_domain.clone()));
        }

        if self.instance_id.is_empty() {
            return Err(SpiffeError::EmptyInstanceId);
        }

        let uri = self.to_uri();
        if uri.len() > MAX_SPIFFE_ID_LENGTH {
            return Err(SpiffeError::TooLong(uri.len()));
        }

        Ok(())
    }

    /// Check if this SPIFFE ID belongs to the given trust domain.
    pub fn is_in_trust_domain(&self, domain: &str) -> bool {
        self.trust_domain == domain
    }

    /// Check if this is an issuer SPIFFE ID.
    pub fn is_issuer(&self) -> bool {
        self.agent_type == AgentType::Issuer
    }
}

impl std::fmt::Display for SpiffeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_uri())
    }
}

/// Errors from SPIFFE ID operations.
#[derive(Debug, Error)]
pub enum SpiffeError {
    #[error("invalid SPIFFE URI scheme: {0}")]
    InvalidScheme(String),

    #[error("invalid SPIFFE ID format: {0}")]
    InvalidFormat(String),

    #[error("empty trust domain")]
    EmptyTrustDomain,

    #[error("invalid trust domain: {0}")]
    InvalidTrustDomain(String),

    #[error("empty instance ID")]
    EmptyInstanceId,

    #[error("SPIFFE ID too long: {0} bytes (max {MAX_SPIFFE_ID_LENGTH})")]
    TooLong(usize),
}

/// Manages a trust bundle for SPIFFE ID verification.
#[derive(Debug)]
pub struct TrustBundle {
    /// Trusted domains
    trusted_domains: Vec<String>,
}

impl TrustBundle {
    /// Create a new trust bundle with the given trusted domains.
    pub fn new(domains: Vec<String>) -> Self {
        Self {
            trusted_domains: domains,
        }
    }

    /// Create a trust bundle for the default SIGIL domain.
    pub fn default_sigil() -> Self {
        Self::new(vec![DEFAULT_TRUST_DOMAIN.to_string()])
    }

    /// Check if a SPIFFE ID is trusted by this bundle.
    pub fn is_trusted(&self, id: &SpiffeId) -> bool {
        self.trusted_domains.contains(&id.trust_domain)
    }

    /// Add a trusted domain.
    pub fn add_domain(&mut self, domain: &str) {
        if !self.trusted_domains.contains(&domain.to_string()) {
            self.trusted_domains.push(domain.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_spiffe_id_creation() {
        let id = SpiffeId::new("sigil.mesh", AgentType::Coder, "inst-001").unwrap();
        assert_eq!(id.to_uri(), "spiffe://sigil.mesh/agent/coder/inst-001");
    }

    #[test]
    fn test_spiffe_id_parse() {
        let id = SpiffeId::parse("spiffe://sigil.mesh/agent/orchestrator/root-001").unwrap();
        assert_eq!(id.trust_domain, "sigil.mesh");
        assert_eq!(id.agent_type, AgentType::Orchestrator);
        assert_eq!(id.instance_id, "root-001");
    }

    #[test]
    fn test_spiffe_id_generate() {
        let id = SpiffeId::generate("sigil.mesh", AgentType::Reviewer).unwrap();
        assert!(id.to_uri().starts_with("spiffe://sigil.mesh/agent/reviewer/"));
    }

    #[test]
    fn test_trust_bundle() {
        let bundle = TrustBundle::default_sigil();
        let trusted = SpiffeId::new("sigil.mesh", AgentType::Coder, "a").unwrap();
        let untrusted = SpiffeId::new("evil.mesh", AgentType::Coder, "b").unwrap();

        assert!(bundle.is_trusted(&trusted));
        assert!(!bundle.is_trusted(&untrusted));
    }

    #[test]
    fn test_invalid_spiffe_ids() {
        assert!(SpiffeId::parse("http://example.com").is_err());
        assert!(SpiffeId::parse("spiffe://").is_err());
        assert!(SpiffeId::parse("spiffe://domain/wrong/format").is_err());
    }
}
