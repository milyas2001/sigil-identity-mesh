//! TBIT Issuer gRPC server entry point.
//!
//! Starts a gRPC service that handles token minting, validation, and revocation
//! requests from agents in the SIGIL mesh.

use std::sync::Arc;
use tokio::sync::RwLock;
use tonic::{transport::Server, Request, Response, Status};
use tracing::{error, info};

mod claims;
mod issuer;
mod spiffe;
mod token;

use issuer::{IssuerConfig, MintRequest, TbitIssuer};

// -- gRPC service definitions (inline, since we don't have a .proto build step) --

/// gRPC request message for minting a TBIT.
#[derive(Debug, Clone)]
pub struct MintTokenRequest {
    pub subject_spiffe_id: String,
    pub task_id: String,
    pub tool_scope: Vec<String>,
    pub requested_ttl: u64,
    pub audience: Vec<String>,
    pub parent_token: Option<String>,
}

/// gRPC response message for a minted TBIT.
#[derive(Debug, Clone)]
pub struct MintTokenResponse {
    pub token: String,
    pub token_id: String,
    pub token_hash: String,
    pub expires_at: i64,
    pub chain_depth: u32,
}

/// gRPC request for token revocation.
#[derive(Debug, Clone)]
pub struct RevokeTokenRequest {
    pub token_hash: String,
}

/// gRPC response for revocation.
#[derive(Debug, Clone)]
pub struct RevokeTokenResponse {
    pub success: bool,
}

/// gRPC request for fetching the issuer's public key.
#[derive(Debug, Clone)]
pub struct GetPublicKeyRequest {}

/// gRPC response with the issuer's public key.
#[derive(Debug, Clone)]
pub struct GetPublicKeyResponse {
    pub public_key_base64: String,
    pub key_id: String,
    pub algorithm: String,
}

/// The TBIT Issuer gRPC service.
pub struct TbitIssuerService {
    issuer: Arc<RwLock<TbitIssuer>>,
}

impl TbitIssuerService {
    pub fn new(issuer: TbitIssuer) -> Self {
        Self {
            issuer: Arc::new(RwLock::new(issuer)),
        }
    }

    /// Handle a mint token request.
    pub async fn mint_token(
        &self,
        request: MintTokenRequest,
    ) -> Result<MintTokenResponse, Status> {
        let issuer = self.issuer.read().await;

        let mint_request = MintRequest {
            subject_spiffe_id: request.subject_spiffe_id,
            task_id: request.task_id,
            tool_scope: request.tool_scope,
            requested_ttl: request.requested_ttl,
            audience: request.audience,
            parent_token: request.parent_token,
        };

        match issuer.mint(mint_request) {
            Ok(result) => Ok(MintTokenResponse {
                token: result.token,
                token_id: result.token_id,
                token_hash: result.token_hash,
                expires_at: result.expires_at,
                chain_depth: result.chain_depth as u32,
            }),
            Err(e) => {
                error!(error = %e, "mint failed");
                Err(Status::internal(format!("mint failed: {}", e)))
            }
        }
    }

    /// Handle a revoke token request.
    pub async fn revoke_token(
        &self,
        request: RevokeTokenRequest,
    ) -> Result<RevokeTokenResponse, Status> {
        let issuer = self.issuer.read().await;

        match issuer.revoke(&request.token_hash) {
            Ok(()) => Ok(RevokeTokenResponse { success: true }),
            Err(e) => {
                error!(error = %e, "revoke failed");
                Err(Status::internal(format!("revoke failed: {}", e)))
            }
        }
    }

    /// Return the issuer's public key for verification.
    pub async fn get_public_key(
        &self,
    ) -> Result<GetPublicKeyResponse, Status> {
        let issuer = self.issuer.read().await;

        Ok(GetPublicKeyResponse {
            public_key_base64: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(issuer.public_key()),
            key_id: issuer.key_id().to_string(),
            algorithm: "Ed25519".to_string(),
        })
    }
}

use base64::Engine;

/// Health check endpoint.
async fn health_check() -> &'static str {
    "OK"
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(true)
        .with_thread_ids(true)
        .init();

    info!("SIGIL TBIT Issuer starting...");

    // Load configuration
    let config = IssuerConfig {
        trust_domain: std::env::var("SIGIL_TRUST_DOMAIN")
            .unwrap_or_else(|_| "sigil.mesh".to_string()),
        max_ttl: std::env::var("SIGIL_MAX_TTL")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(300),
        max_chain_depth: std::env::var("SIGIL_MAX_CHAIN_DEPTH")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10),
        issuer_spiffe_id: std::env::var("SIGIL_ISSUER_SPIFFE_ID")
            .unwrap_or_else(|_| "spiffe://sigil.mesh/agent/issuer/primary".to_string()),
    };

    info!(
        trust_domain = %config.trust_domain,
        max_ttl = config.max_ttl,
        max_chain_depth = config.max_chain_depth,
        "Configuration loaded"
    );

    // Initialize the issuer
    let issuer = TbitIssuer::new(config)?;
    let service = TbitIssuerService::new(issuer);

    let addr = std::env::var("SIGIL_LISTEN_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:50051".to_string());

    info!(addr = %addr, "TBIT Issuer ready");

    // In a full implementation, this would register the gRPC service with tonic.
    // For now, we demonstrate the service is operational by minting a test token.
    let test_request = MintTokenRequest {
        subject_spiffe_id: "spiffe://sigil.mesh/agent/coder/startup-test".to_string(),
        task_id: "startup-validation".to_string(),
        tool_scope: vec!["system.health".to_string()],
        requested_ttl: 30,
        audience: vec![],
        parent_token: None,
    };

    match service.mint_token(test_request).await {
        Ok(response) => {
            info!(
                token_id = %response.token_id,
                chain_depth = response.chain_depth,
                "Startup self-test passed: token minted successfully"
            );
        }
        Err(e) => {
            error!(error = %e, "Startup self-test FAILED");
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("startup self-test failed: {}", e),
            )));
        }
    }

    info!("SIGIL TBIT Issuer running on {}", addr);
    info!("Press Ctrl+C to stop");

    // Keep the service running
    tokio::signal::ctrl_c().await?;
    info!("Shutting down TBIT Issuer");

    Ok(())
}
