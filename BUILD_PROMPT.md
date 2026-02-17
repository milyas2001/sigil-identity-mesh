You are building SIGIL — AI Agent Identity & Authorization Mesh.
Build it in the current directory: /Users/cdmstudent/Documents/myprojects-cc/sigil/

A zero-trust identity mesh for AI agents implementing Task-Bound Identity Tokens (TBITs).

CREATE A COMPLETE, PRODUCTION-GRADE PROJECT with these components:

## Directory Structure
```
sigil/
├── README.md
├── Cargo.toml               # Rust workspace
├── tbit-issuer/             # Rust TBIT token issuer
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs          # gRPC service
│       ├── lib.rs
│       ├── token.rs         # TBIT JWT with Ed25519
│       ├── claims.rs        # Custom claims (task_id, tool_scope, delegation_chain)
│       ├── issuer.rs        # Token minting service
│       └── spiffe.rs        # SPIFFE ID integration
├── tbit-validator/          # Rust validation library
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs
│       ├── validator.rs     # Token validation
│       ├── chain.rs         # Delegation chain verification
│       └── cache.rs         # Token cache
├── policy-engine/           # Go OPA + LLM policy engine
│   ├── go.mod
│   ├── cmd/main.go
│   └── internal/
│       ├── opa/
│       │   ├── engine.go    # OPA integration
│       │   └── compiler.go  # NL-to-Rego compiler via Claude
│       ├── policy/
│       │   ├── manager.go
│       │   └── store.go
│       └── api/
│           ├── server.go
│           └── handlers.go
├── delegation-chain/        # Delegation chain verifier
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs
│       ├── chain.rs         # Ed25519 chain signing
│       ├── verifier.rs      # Chain walk + verification
│       └── attestation.rs   # Signed attestations
├── audit-ledger/            # Merkle tree audit log
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs
│       ├── merkle.rs        # Merkle tree implementation
│       ├── ledger.rs        # Append-only ledger
│       └── query.rs         # Compliance queries
├── envoy-filter/            # Envoy WASM filter
│   ├── Cargo.toml
│   └── src/
│       └── lib.rs           # WASM filter for TBIT validation
├── dashboard/
│   ├── package.json
│   ├── src/
│   │   ├── App.tsx
│   │   ├── main.tsx
│   │   └── components/
│   │       ├── DelegationGraph.tsx
│   │       ├── TokenInspector.tsx
│   │       ├── PolicyEditor.tsx
│   │       └── AuditTimeline.tsx
│   ├── tailwind.config.js
│   └── vite.config.ts
├── deploy/
│   ├── kubernetes/
│   │   ├── operator.yaml
│   │   ├── crd-tbit.yaml
│   │   └── rbac.yaml
│   └── docker/
│       └── Dockerfile
├── tests/
│   └── integration/
├── .github/workflows/ci.yml
├── .gitignore
├── LICENSE
└── Makefile
```

## Key Requirements:
1. Real Ed25519 signing in Rust using the `ring` crate
2. Proper JWT implementation with custom claims
3. Merkle tree implementation from scratch
4. OPA Rego integration in Go
5. Professional dashboard with delegation chain visualization
6. All code must be complete and functional
7. Dark-themed, visually stunning dashboard with animated delegation graphs
