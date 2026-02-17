//! Integration test: full TBIT issuance -> validation -> delegation -> audit flow.
//!
//! This test exercises the complete SIGIL lifecycle:
//! 1. Generate signing keys
//! 2. Mint a root TBIT for an orchestrator agent
//! 3. Validate the root TBIT
//! 4. Delegate from orchestrator to coder (with scope narrowing)
//! 5. Validate the delegated TBIT
//! 6. Verify the delegation chain
//! 7. Record all events in the audit ledger
//! 8. Verify audit ledger integrity
//! 9. Revoke a token and confirm rejection

#[cfg(test)]
mod tests {
    use tbit_issuer::claims::TbitClaimsBuilder;
    use tbit_issuer::issuer::{IssuerConfig, MintRequest, TbitIssuer};
    use tbit_issuer::spiffe::{AgentType, SpiffeId};
    use tbit_issuer::token::{decode_and_verify, TbitSigningKey};

    use tbit_validator::validator::{TbitValidator, ValidationConfig};

    use delegation_chain::chain::{ChainBuilder, ChainSigningKey};
    use delegation_chain::verifier::DelegationVerifier;
    use delegation_chain::attestation::{attest_delegation, attest_tool_invocation};

    use audit_ledger::ledger::{AuditEvent, AuditLedger};
    use audit_ledger::merkle::MerkleTree;
    use audit_ledger::query::{AuditQuery, generate_compliance_report};

    #[test]
    fn test_full_sigil_flow() {
        // ── Step 1: Initialize the issuer ──
        let config = IssuerConfig {
            trust_domain: "sigil.mesh".to_string(),
            max_ttl: 300,
            max_chain_depth: 10,
            issuer_spiffe_id: "spiffe://sigil.mesh/agent/issuer/primary".to_string(),
        };

        let issuer = TbitIssuer::new(config).unwrap();
        let ledger = AuditLedger::new();

        // ── Step 2: Mint root TBIT for orchestrator ──
        let root_request = MintRequest {
            subject_spiffe_id: "spiffe://sigil.mesh/agent/orchestrator/root".to_string(),
            task_id: "task-build-feature-x".to_string(),
            tool_scope: vec![
                "code.*".to_string(),
                "network.read".to_string(),
                "deploy.staging".to_string(),
            ],
            requested_ttl: 300,
            audience: vec![],
            parent_token: None,
        };

        let root_result = issuer.mint(root_request).unwrap();
        assert!(!root_result.token.is_empty());
        assert_eq!(root_result.chain_depth, 1);

        // Record issuance in audit ledger
        let receipt1 = ledger.record(AuditEvent::token_issued(
            "spiffe://sigil.mesh/agent/issuer/primary",
            "spiffe://sigil.mesh/agent/orchestrator/root",
            "task-build-feature-x",
            &root_result.token_hash,
        )).unwrap();
        assert_eq!(receipt1.sequence, 1);

        // ── Step 3: Validate the root TBIT ──
        let validator = TbitValidator::new(ValidationConfig::default());
        validator.register_public_key(
            issuer.key_id(),
            issuer.public_key().to_vec(),
        ).unwrap();

        let validation = validator.validate(&root_result.token).unwrap();
        assert!(!validation.cached);
        assert!(validation.ttl_remaining > 0);
        assert!(validation.checks_passed.contains(&"ed25519_signature".to_string()));

        // Record validation in audit ledger
        ledger.record(AuditEvent::token_validated(
            "spiffe://sigil.mesh/agent/validator/v1",
            &root_result.token_hash,
        )).unwrap();

        // ── Step 4: Delegate from orchestrator to coder ──
        let delegate_request = MintRequest {
            subject_spiffe_id: "spiffe://sigil.mesh/agent/coder/inst-001".to_string(),
            task_id: "task-build-feature-x".to_string(),
            tool_scope: vec!["code.read".to_string(), "code.write".to_string()],
            requested_ttl: 120,
            audience: vec![],
            parent_token: Some(root_result.token.clone()),
        };

        let delegated_result = issuer.mint(delegate_request).unwrap();
        assert_eq!(delegated_result.chain_depth, 2);

        ledger.record(AuditEvent::token_issued(
            "spiffe://sigil.mesh/agent/issuer/primary",
            "spiffe://sigil.mesh/agent/coder/inst-001",
            "task-build-feature-x",
            &delegated_result.token_hash,
        )).unwrap();

        // ── Step 5: Validate the delegated TBIT ──
        let del_validation = validator.validate(&delegated_result.token).unwrap();
        assert!(del_validation.checks_passed.contains(&"scope_narrowing".to_string()));
        assert_eq!(del_validation.chain_depth, 2);

        // ── Step 6: Verify delegation chain signatures ──
        let issuer_key = ChainSigningKey::generate(
            "spiffe://sigil.mesh/agent/issuer/primary",
        ).unwrap();
        let orch_key = ChainSigningKey::generate(
            "spiffe://sigil.mesh/agent/orchestrator/root",
        ).unwrap();

        let chain = ChainBuilder::new()
            .add_root(
                &issuer_key,
                "spiffe://sigil.mesh/agent/orchestrator/root",
                vec!["code.*".to_string(), "network.read".to_string()],
            )
            .unwrap()
            .add_delegation(
                &orch_key,
                "spiffe://sigil.mesh/agent/coder/inst-001",
                vec!["code.read".to_string(), "code.write".to_string()],
            )
            .unwrap()
            .build()
            .unwrap();

        let verifier = DelegationVerifier::new(10);
        let report = verifier.verify(&chain);
        assert!(report.valid, "chain verification failed: {:?}", report.error);
        assert_eq!(report.links_verified, 2);

        // ── Step 7: Create attestations ──
        let attest = attest_delegation(
            "spiffe://sigil.mesh/agent/issuer/primary",
            "spiffe://sigil.mesh/agent/orchestrator/root",
            "spiffe://sigil.mesh/agent/coder/inst-001",
            "task-build-feature-x",
            &["code.read".to_string(), "code.write".to_string()],
            &issuer_key,
        );
        assert!(attest.verify().unwrap());

        let tool_attest = attest_tool_invocation(
            "spiffe://sigil.mesh/agent/validator/v1",
            "spiffe://sigil.mesh/agent/coder/inst-001",
            "task-build-feature-x",
            "code.write",
            &delegated_result.token_hash,
            &issuer_key,
        );
        assert!(tool_attest.verify().unwrap());

        // Record attestation in audit
        ledger.record(AuditEvent::tool_authorized(
            "spiffe://sigil.mesh/agent/coder/inst-001",
            "code.write",
            &delegated_result.token_hash,
        )).unwrap();

        // ── Step 8: Test scope escalation rejection ──
        let bad_request = MintRequest {
            subject_spiffe_id: "spiffe://sigil.mesh/agent/coder/inst-002".to_string(),
            task_id: "task-build-feature-x".to_string(),
            tool_scope: vec![
                "code.read".to_string(),
                "admin.delete".to_string(), // NOT in parent scope
            ],
            requested_ttl: 60,
            audience: vec![],
            parent_token: Some(root_result.token.clone()),
        };

        let bad_result = issuer.mint(bad_request);
        assert!(bad_result.is_err(), "scope escalation should be rejected");

        // ── Step 9: Revoke a token ──
        issuer.revoke(&root_result.token_hash).unwrap();
        assert!(issuer.is_revoked(&root_result.token_hash).unwrap());

        ledger.record(AuditEvent::token_revoked(
            "spiffe://sigil.mesh/agent/issuer/primary",
            &root_result.token_hash,
        )).unwrap();

        // ── Step 10: Verify audit ledger integrity ──
        let integrity = ledger.verify_integrity().unwrap();
        assert!(integrity.valid, "ledger integrity check failed: {:?}", integrity.errors);

        // ── Step 11: Query audit ledger ──
        let issued_events = ledger
            .get_by_type(&audit_ledger::ledger::AuditEventType::TokenIssued)
            .unwrap();
        assert_eq!(issued_events.len(), 2);

        let task_events = ledger.get_by_task("task-build-feature-x").unwrap();
        assert!(task_events.len() >= 2);

        // ── Step 12: Compliance report ──
        let now = chrono::Utc::now();
        let report = generate_compliance_report(
            &ledger,
            now - chrono::Duration::hours(1),
            now + chrono::Duration::seconds(10),
        ).unwrap();
        assert!(report.total_events > 0);
        assert_eq!(report.revocations, 1);

        // ── Step 13: Merkle tree proof ──
        let proof = ledger.proof_for_entry(1).unwrap().unwrap();
        assert!(MerkleTree::verify_proof(&proof));
    }

    #[test]
    fn test_spiffe_id_lifecycle() {
        let id = SpiffeId::generate("sigil.mesh", AgentType::Coder).unwrap();
        let uri = id.to_uri();

        let parsed = SpiffeId::parse(&uri).unwrap();
        assert_eq!(parsed.trust_domain, "sigil.mesh");
        assert_eq!(parsed.agent_type, AgentType::Coder);
        assert_eq!(parsed.instance_id, id.instance_id);
    }

    #[test]
    fn test_standalone_merkle_tree() {
        let mut tree = MerkleTree::new();

        // Add 100 entries
        for i in 0..100 {
            tree.append(format!("audit-entry-{}", i).as_bytes());
        }

        assert_eq!(tree.len(), 100);
        assert!(tree.root().is_some());

        // Verify proof for entry 42
        let proof = tree.proof(42).unwrap();
        assert!(MerkleTree::verify_proof(&proof));

        // Verify proof for every entry
        for i in 0..100 {
            let p = tree.proof(i).unwrap();
            assert!(MerkleTree::verify_proof(&p), "proof failed for index {}", i);
        }
    }

    #[test]
    fn test_ed25519_round_trip() {
        let key = TbitSigningKey::generate().unwrap();

        let claims = TbitClaimsBuilder::new()
            .issuer("spiffe://sigil.mesh/agent/issuer/primary")
            .subject("spiffe://sigil.mesh/agent/coder/inst-001")
            .task_id("task-test")
            .tool_scope(vec!["code.read".to_string()])
            .max_ttl(60)
            .build()
            .unwrap();

        let token = key.sign_claims(&claims).unwrap();
        let verified = decode_and_verify(&token, key.public_key_bytes()).unwrap();

        assert_eq!(verified.task_id, "task-test");
        assert_eq!(verified.sub, "spiffe://sigil.mesh/agent/coder/inst-001");
        assert!(verified.is_tool_allowed("code.read"));
        assert!(!verified.is_tool_allowed("admin.delete"));
    }
}
