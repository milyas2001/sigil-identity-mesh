# Contributing to SIGIL

Thank you for your interest in contributing to SIGIL! This document provides guidelines and instructions for contributing to the project.

## Table of Contents

- [Prerequisites](#prerequisites)
- [Development Setup](#development-setup)
- [Code Style](#code-style)
- [Commit Messages](#commit-messages)
- [Pull Request Process](#pull-request-process)
- [Issue Guidelines](#issue-guidelines)
- [License Agreement](#license-agreement)

---

## Prerequisites

Before you begin, ensure you have the following installed:

| Tool | Minimum Version | Purpose |
|------|----------------|---------|
| **Rust** | 1.75+ | Core services (TBIT issuer, validator, delegation chain, audit ledger) |
| **Go** | 1.22+ | Policy engine (OPA Rego evaluation, NL-to-Rego compiler) |
| **Node.js** | 20+ | Dashboard (React + D3 + TypeScript) |
| **Make** | 3.81+ | Build orchestration |
| **Docker** | 24+ | Container builds and local testing (optional) |
| **protoc** | 3.21+ | Protocol Buffer compilation (optional, for gRPC changes) |

---

## Development Setup

```bash
# Clone the repository
git clone https://github.com/milyas2001/sigil.git
cd sigil

# Build all components
make build

# Run the full test suite
make test

# Run individual components
make run-issuer          # Start the TBIT issuer (Rust/gRPC)
make run-policy-engine   # Start the policy engine (Go)
make run-dashboard       # Start the dashboard (TypeScript/React)
```

### Project Structure

```
sigil/
  tbit-issuer/         # Rust - gRPC TBIT minting service
  tbit-validator/      # Rust - TBIT validation library
  delegation-chain/    # Rust - Ed25519 signature chaining
  audit-ledger/        # Rust - Merkle tree audit log
  policy-engine/       # Go  - OPA policy evaluation
  dashboard/           # TypeScript - React + D3 visualization
  deploy/              # Kubernetes CRDs, operator, RBAC
  tests/               # Integration tests
```

---

## Code Style

### Rust

All Rust code must pass `rustfmt` and `clippy` with no warnings:

```bash
# Format code
cargo fmt --all

# Run clippy
cargo clippy --all-targets --all-features -- -D warnings
```

### Go

All Go code must pass `gofmt` and `golangci-lint`:

```bash
# Format code
gofmt -w .

# Run linter
golangci-lint run ./...
```

### TypeScript

All TypeScript code must pass ESLint with the project configuration:

```bash
cd dashboard
npm run lint
npm run lint:fix   # Auto-fix where possible
```

---

## Commit Messages

We follow the [Conventional Commits](https://www.conventionalcommits.org/) specification. Every commit message must follow this format:

```
<type>(<scope>): <description>

[optional body]

[optional footer(s)]
```

### Types

| Type | Description |
|------|-------------|
| `feat` | A new feature |
| `fix` | A bug fix |
| `docs` | Documentation changes only |
| `style` | Code style changes (formatting, semicolons, etc.) |
| `refactor` | Code change that neither fixes a bug nor adds a feature |
| `perf` | Performance improvement |
| `test` | Adding or updating tests |
| `build` | Build system or external dependency changes |
| `ci` | CI/CD configuration changes |
| `chore` | Other changes that do not modify source or test files |

### Scopes

Use the component name as the scope: `tbit-issuer`, `tbit-validator`, `delegation-chain`, `audit-ledger`, `policy-engine`, `dashboard`, `deploy`.

### Examples

```
feat(tbit-issuer): add Ed25519 key rotation support
fix(delegation-chain): prevent scope escalation in nested delegations
docs(readme): update architecture diagram
test(audit-ledger): add Merkle proof verification tests
```

---

## Pull Request Process

1. **Fork** the repository and create your branch from `main`.
2. **Name your branch** using the format: `<type>/<short-description>` (e.g., `feat/key-rotation`, `fix/chain-validation`).
3. **Write or update tests** for any changed functionality.
4. **Ensure all checks pass**:
   ```bash
   make fmt      # Format all code
   make lint     # Run all linters
   make test     # Run all tests
   ```
5. **Open a pull request** using the [PR template](/.github/PULL_REQUEST_TEMPLATE.md).
6. **Request review** from at least one maintainer.
7. **Address feedback** promptly. PRs with unresolved comments will not be merged.
8. Once approved, a maintainer will **squash and merge** your PR.

### PR Requirements

- All CI checks must pass
- At least one maintainer approval is required
- The PR description must clearly explain the change and its motivation
- Breaking changes must be clearly documented in the PR body

---

## Issue Guidelines

### Bug Reports

Use the [Bug Report template](https://github.com/milyas2001/sigil/issues/new?template=bug_report.md) to file bugs. Include:

- Clear description of the issue
- Steps to reproduce
- Expected vs. actual behavior
- Environment details (OS, Rust version, Go version)
- Relevant logs or error output

### Feature Requests

Use the [Feature Request template](https://github.com/milyas2001/sigil/issues/new?template=feature_request.md) to propose new features. Include:

- The problem you are trying to solve
- Your proposed solution
- Alternatives you have considered

---

## License Agreement

By contributing to SIGIL, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).

You certify that:

1. Your contribution is your original work, or you have the right to submit it under the Apache 2.0 license.
2. You understand and agree that your contribution and a record of it are public and that a record of the contribution (including your name and email address) is maintained indefinitely and may be redistributed consistent with the Apache 2.0 license.
3. You grant a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable license to use, reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute your contributions and any derivative works, under the terms of the Apache License 2.0.

---

Thank you for helping make SIGIL better! If you have questions, open a [Discussion](https://github.com/milyas2001/sigil/discussions) or reach out to the maintainers.
