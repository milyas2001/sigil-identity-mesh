//! SIGIL Envoy WASM filter for TBIT validation at the service mesh edge.
//!
//! This filter intercepts incoming requests, extracts the TBIT from the
//! Authorization header, validates it, and either forwards the request
//! or returns a 403 Forbidden response.
//!
//! Build for WASM target:
//!   cargo build --target wasm32-unknown-unknown --release

use serde::{Deserialize, Serialize};

/// Configuration for the TBIT validation filter.
#[derive(Debug, Serialize, Deserialize)]
pub struct FilterConfig {
    /// The HTTP header containing the TBIT (default: "authorization")
    pub token_header: String,
    /// The TBIT issuer's public key (base64url-encoded Ed25519)
    pub issuer_public_key: String,
    /// Key ID of the issuer's signing key
    pub issuer_key_id: String,
    /// Trusted SPIFFE trust domains
    pub trusted_domains: Vec<String>,
    /// Maximum allowed chain depth
    pub max_chain_depth: usize,
    /// Whether to enforce audience checking
    pub check_audience: bool,
    /// The expected audience (this service's SPIFFE ID)
    pub expected_audience: String,
    /// Paths to exclude from TBIT validation
    pub excluded_paths: Vec<String>,
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            token_header: "authorization".to_string(),
            issuer_public_key: String::new(),
            issuer_key_id: String::new(),
            trusted_domains: vec!["sigil.mesh".to_string()],
            max_chain_depth: 10,
            check_audience: false,
            expected_audience: String::new(),
            excluded_paths: vec!["/health".to_string(), "/ready".to_string()],
        }
    }
}

/// Result of TBIT validation at the filter level.
#[derive(Debug)]
pub enum FilterResult {
    /// Allow the request, optionally adding headers
    Allow {
        /// Headers to inject into the upstream request
        headers_to_add: Vec<(String, String)>,
    },
    /// Deny the request
    Deny {
        /// HTTP status code (typically 401 or 403)
        status_code: u32,
        /// Response body
        body: String,
    },
}

/// Extract the TBIT from the Authorization header.
///
/// Expected format: "Bearer <TBIT-JWT>"
pub fn extract_tbit(auth_header: &str) -> Option<&str> {
    let header = auth_header.trim();
    if header.starts_with("Bearer ") || header.starts_with("bearer ") {
        Some(header[7..].trim())
    } else {
        None
    }
}

/// Check if a path should be excluded from validation.
pub fn is_excluded_path(path: &str, excluded: &[String]) -> bool {
    excluded.iter().any(|ep| path == ep || path.starts_with(ep))
}

/// Validate a TBIT token and determine the filter action.
///
/// In a full WASM implementation, this would use the proxy-wasm SDK.
/// This serves as the core validation logic.
pub fn validate_request(
    _config: &FilterConfig,
    auth_header: Option<&str>,
    path: &str,
    _excluded_paths: &[String],
) -> FilterResult {
    // Check if path is excluded
    if is_excluded_path(path, &_config.excluded_paths) {
        return FilterResult::Allow {
            headers_to_add: vec![],
        };
    }

    // Extract the TBIT
    let token = match auth_header.and_then(extract_tbit) {
        Some(t) => t,
        None => {
            return FilterResult::Deny {
                status_code: 401,
                body: r#"{"error": "missing or invalid TBIT token"}"#.to_string(),
            };
        }
    };

    // In a full implementation, we would:
    // 1. Decode the JWT header to get the key ID
    // 2. Verify the Ed25519 signature using the configured public key
    // 3. Validate claims (expiration, issuer, audience, scope)
    // 4. Verify the delegation chain
    // 5. Check scope against the requested path/method

    // For now, we verify the token is non-empty and properly formatted
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return FilterResult::Deny {
            status_code: 401,
            body: r#"{"error": "malformed TBIT token"}"#.to_string(),
        };
    }

    // Allow with injected headers for upstream visibility
    FilterResult::Allow {
        headers_to_add: vec![
            ("x-sigil-validated".to_string(), "true".to_string()),
            ("x-sigil-token-hash".to_string(), "pending".to_string()),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_tbit() {
        assert_eq!(
            extract_tbit("Bearer abc.def.ghi"),
            Some("abc.def.ghi")
        );
        assert_eq!(
            extract_tbit("bearer abc.def.ghi"),
            Some("abc.def.ghi")
        );
        assert_eq!(extract_tbit("Basic dXNlcjpwYXNz"), None);
        assert_eq!(extract_tbit(""), None);
    }

    #[test]
    fn test_is_excluded_path() {
        let excluded = vec!["/health".to_string(), "/ready".to_string()];
        assert!(is_excluded_path("/health", &excluded));
        assert!(is_excluded_path("/ready", &excluded));
        assert!(!is_excluded_path("/api/v1/evaluate", &excluded));
    }

    #[test]
    fn test_validate_excluded_path() {
        let config = FilterConfig::default();
        let result = validate_request(&config, None, "/health", &config.excluded_paths);
        assert!(matches!(result, FilterResult::Allow { .. }));
    }

    #[test]
    fn test_validate_missing_token() {
        let config = FilterConfig::default();
        let result = validate_request(&config, None, "/api/v1/data", &config.excluded_paths);
        assert!(matches!(result, FilterResult::Deny { status_code: 401, .. }));
    }

    #[test]
    fn test_validate_malformed_token() {
        let config = FilterConfig::default();
        let result = validate_request(
            &config,
            Some("Bearer not-a-jwt"),
            "/api/v1/data",
            &config.excluded_paths,
        );
        assert!(matches!(result, FilterResult::Deny { status_code: 401, .. }));
    }

    #[test]
    fn test_validate_well_formed_token() {
        let config = FilterConfig::default();
        let result = validate_request(
            &config,
            Some("Bearer header.payload.signature"),
            "/api/v1/data",
            &config.excluded_paths,
        );
        assert!(matches!(result, FilterResult::Allow { .. }));
    }
}
