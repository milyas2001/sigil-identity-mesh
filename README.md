<p align="center"><img src=".github/assets/logo.svg" width="120" height="120"/></p>
<h1 align="center">SIGIL</h1>
<p align="center"><strong>Zero-trust identity mesh for AI agents.</strong><br/>Task-Bound Identity Tokens, cryptographic delegation chains,<br/>and tamper-evident Merkle tree audit ledger.</p>
<p align="center">
<a href="#"><img src="https://img.shields.io/github/actions/workflow/status/milyas2001/sigil/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=Build" alt="Build"></a>
<a href="#"><img src="https://img.shields.io/github/v/release/milyas2001/sigil?style=flat" alt="Release"></a>
<a href="#"><img src="https://img.shields.io/github/stars/milyas2001/sigil?style=flat" alt="Stars"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-green?style=flat" alt="Apache-2.0"></a>
</p>
<p align="center">
<a href="#features">Features</a> · <a href="#architecture">Architecture</a> · <a href="#quick-start">Quick Start</a> · <a href="#security-model">Security Model</a> · <a href="CONTRIBUTING.md">Contributing</a>
</p>
<br/>
<p align="center"><img src=".github/assets/dashboard.svg" width="800"/></p>
<p align="center"><em>SIGIL — Zero-trust identity mesh monitoring and agent delegation dashboard</em></p>
---

## Table of Contents

- [Features](#features)
- [Architecture](#architecture)
- [Core Concepts](#core-concepts)
  - [Task-Bound Identity Tokens (TBITs)](#task-bound-identity-tokens-tbits)
  - [Delegation Chains](#delegation-chains)
  - [SPIFFE Integration](#spiffe-integration)
- [Components](#components)
- [Quick Start](#quick-start)
- [Security Model](#security-model)
- [Configuration](#configuration)
- [Contributing](#contributing)
- [License](#license)

---

## Features

- **Task-Bound Identity Tokens (TBITs)** -- short-lived, Ed25519-signed JWTs scoped to a single task
- **Cryptographic Delegation Chains** -- verifiable chain-of-custody for every agent-to-agent delegation
- **SPIFFE-Compatible Identity** -- every agent gets a standards-based SPIFFE ID
- **Merkle Tree Audit Ledger** -- tamper-evident, append-only log of all token operations
- **OPA Policy Engine** -- Rego-based authorization with natural-language policy compilation
- **Real-Time Dashboard** -- React + D3 visualization of delegation graphs, token inspection, and audit timelines

---

## Architecture

```
                            SIGIL Architecture
    +------------------------------------------------------------------+
    |                                                                    |
    |   Orchestrator / Human Operator                                   |
    |       |                                                            |
    |       v                                                            |
    |   +---------------------+       +-------------------------+       |
    |   |   TBIT Issuer       |       |   Policy Engine (Go)    |       |
    |   |   (Rust / gRPC)     |<----->|   OPA Rego + Claude NL  |       |
    |   |                     |       |   Policy Compiler       |       |
    |   |  - Ed25519 Signing  |       +-------------------------+       |
    |   |  - SPIFFE IDs       |               |                         |
    |   |  - JWT Minting      |               |                         |
    |   +--------+------------+               |                         |
    |            |                             |                         |
    |            v                             v                         |
    |   +---------------------+       +-------------------------+       |
    |   | Delegation Chain    |       |   TBIT Validator        |       |
    |   | (Rust)              |       |   (Rust Library)        |       |
    |   |                     |       |                         |       |
    |   | - Chain Signing     |------>|  - Signature Verify     |       |
    |   | - Attestations      |       |  - Chain Walk           |       |
    |   | - Parent Linking    |       |  - Scope Narrowing      |       |
    |   +--------+------------+       +-------------------------+       |
    |            |                             |                         |
    |            v                             v                         |
    |   +--------------------------------------------------+            |
    |   |              Audit Ledger (Rust)                  |            |
    |   |                                                    |           |
    |   |  - Merkle Tree (SHA-256)                          |           |
    |   |  - Append-Only Log                                |           |
    |   |  - Compliance Queries                             |           |
    |   +--------------------------------------------------+            |
    |            |                                                       |
    |            v                                                       |
    |   +--------------------------------------------------+            |
    |   |        Dashboard (React + D3 + TypeScript)        |           |
    |   |                                                    |           |
    |   |  - Delegation Graph Visualization                 |           |
    |   |  - Token Inspector                                |           |
    |   |  - Policy Editor                                  |           |
    |   |  - Audit Timeline                                 |           |
    |   +--------------------------------------------------+            |
    |                                                                    |
    +------------------------------------------------------------------+
```

---

## Core Concepts

### Task-Bound Identity Tokens (TBITs)

TBITs are short-lived, cryptographically signed JWTs that bind an AI agent's identity to a specific task. Unlike traditional API keys or OAuth tokens, TBITs encode:

- **task_id**: The specific task this token authorizes
- **tool_scope**: An allow-list of tools/APIs the agent can invoke
- **delegation_chain**: A cryptographic chain proving who delegated authority
- **max_ttl**: Maximum time-to-live, enforced at every hop

### Delegation Chains

When Agent A delegates work to Agent B, SIGIL creates a cryptographic chain:

```
sign(parent_hash || child_spiffe_id || timestamp || scope_narrowing)
```

Each delegation MUST narrow scope -- a child agent can never have more permissions than its parent.

### SPIFFE Integration

Every agent receives a SPIFFE ID following the format:

```
spiffe://sigil.mesh/agent/<agent-type>/<instance-id>
```

---

## Components

| Component | Language | Description |
|-----------|----------|-------------|
| `tbit-issuer` | Rust | gRPC service that mints Ed25519-signed TBITs |
| `tbit-validator` | Rust | Library for validating TBITs and delegation chains |
| `delegation-chain` | Rust | Ed25519 signature chaining and attestation |
| `audit-ledger` | Rust | Merkle tree append-only audit log |
| `policy-engine` | Go | OPA Rego evaluation + NL-to-Rego compiler |
| `dashboard` | TypeScript | React + D3 visualization dashboard |
| `deploy` | YAML | Kubernetes CRDs, operator, RBAC |

---

## Quick Start

```bash
# Build all Rust components
make build

# Run the TBIT issuer
make run-issuer

# Run the policy engine
make run-policy-engine

# Start the dashboard
make run-dashboard

# Run all tests
make test
```

---

## Security Model

1. **Zero Trust**: Every agent-to-agent call requires a valid TBIT
2. **Scope Narrowing**: Delegated tokens can only have equal or fewer permissions
3. **Cryptographic Audit**: Every token issuance and validation is Merkle-tree anchored
4. **Short-Lived Tokens**: TBITs have a maximum TTL of 300 seconds by default
5. **Ed25519 Signatures**: All tokens and delegation chains use Ed25519

> Found a security vulnerability? Please see our [Security Policy](SECURITY.md) for responsible disclosure instructions.

---

## Configuration

```yaml
sigil:
  issuer:
    max_ttl: 300
    key_rotation_interval: 3600
    spiffe_trust_domain: "sigil.mesh"
  validator:
    cache_ttl: 60
    max_chain_depth: 10
  audit:
    merkle_hash: "sha256"
    compaction_interval: 86400
```

---

## Contributing

We welcome contributions from the community! Please read our [Contributing Guide](CONTRIBUTING.md) before submitting pull requests.

- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security Policy](SECURITY.md)
- [Bug Reports](https://github.com/milyas2001/sigil/issues/new?template=bug_report.md)
- [Feature Requests](https://github.com/milyas2001/sigil/issues/new?template=feature_request.md)

---

## License

Apache License 2.0 -- See [LICENSE](LICENSE) for details.

```
Copyright 2025 SIGIL Contributors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
```
