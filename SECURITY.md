# Security Policy

SIGIL is a security-critical project that handles cryptographic identity and authorization for AI agents. We take all security reports seriously.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |
| < 0.1   | No        |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, use one of the following methods:

### Option 1: Email (Preferred)

Send an email to **security@sigil-project.dev** with the following information:

- Description of the vulnerability
- Steps to reproduce the issue
- Potential impact assessment
- Suggested fix (if you have one)

Encrypt your email using our PGP key if the vulnerability is critical (key available on request).

### Option 2: GitHub Security Advisories

Report through [GitHub Security Advisories](https://github.com/milyas2001/sigil/security/advisories/new). This provides a private channel for discussion and coordinated disclosure.

## Response Timeline

| Stage | Timeframe |
|-------|-----------|
| **Acknowledgment** | Within 48 hours of report |
| **Initial Assessment** | Within 5 business days |
| **Critical Severity Fix** | Within 7 days of confirmation |
| **High Severity Fix** | Within 14 days of confirmation |
| **Medium Severity Fix** | Within 30 days of confirmation |
| **Low Severity Fix** | Next scheduled release |

## Severity Classification

We use the following severity levels, consistent with [CVSS v3.1](https://www.first.org/cvss/):

- **Critical (9.0-10.0)**: Remote code execution, private key exposure, complete bypass of authentication or authorization
- **High (7.0-8.9)**: Privilege escalation, delegation chain bypass, TBIT forgery, scope escalation
- **Medium (4.0-6.9)**: Information disclosure, denial of service, audit ledger tampering
- **Low (0.1-3.9)**: Minor information leaks, non-exploitable edge cases

## Responsible Disclosure Policy

We follow a coordinated disclosure process:

1. **Reporter** submits vulnerability through a private channel (email or GitHub Security Advisory).
2. **SIGIL team** acknowledges receipt within 48 hours and begins assessment.
3. **SIGIL team** works with the reporter to understand the scope and severity of the issue.
4. **SIGIL team** develops and tests a fix.
5. **SIGIL team** prepares a security advisory and coordinates a release date with the reporter.
6. **Fix is released** along with a public security advisory crediting the reporter (unless anonymity is requested).
7. **Reporter** is free to publish their findings after the fix has been released.

We request that reporters:

- Give us reasonable time to address the issue before public disclosure
- Make a good-faith effort to avoid privacy violations, data destruction, and service disruption
- Do not access or modify data belonging to other users
- Do not exploit the vulnerability beyond what is necessary to demonstrate it

## Scope

The following are in scope for security reports:

- TBIT issuance, validation, and signature verification
- Delegation chain integrity and scope narrowing enforcement
- Merkle tree audit ledger tamper resistance
- SPIFFE ID assignment and trust domain validation
- Policy engine authorization bypass
- Cryptographic key management and rotation
- gRPC and API endpoint security

The following are out of scope:

- Vulnerabilities in third-party dependencies (report these upstream, but do let us know)
- Issues in the dashboard UI that do not affect security (e.g., cosmetic bugs)
- Denial of service through volumetric attacks (infrastructure-level concerns)

## Recognition

We gratefully acknowledge security researchers who report vulnerabilities responsibly. With your permission, we will credit you in:

- The security advisory for the fix
- The project CHANGELOG
- A dedicated security acknowledgments section (coming soon)

---

Thank you for helping keep SIGIL and its users secure.
