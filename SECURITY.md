# Security Policy

## Supported Versions

Security updates are currently provided for the following versions:

| Version |  Supported  |
| :------ | :---------: |
| `0.1.x` | ✅ Supported |

## Reporting a Vulnerability

If you discover a security vulnerability, **please do not report it through public GitHub Issues, Pull Requests, or public forums.** Instead, report it privately through one of the channels below:

- **Preferred:** Submit a private report via [GitHub Security Advisories](https://github.com/meowbutlerdev/rigproof/security/advisories/new)
- **Email:** `meowbutlerdev@gmail.com`

### What to Include

To help us investigate and resolve the issue quickly, please include as much of the following information as possible:

- Type of vulnerability (e.g., tamper-detection bypass, HMAC verification bypass, nonce forgery, AST guard evasion)
- Affected package(s), version(s), and environment (OS, runtime version, test runner version)
- Exact file path(s), branch, commit hash, or URL where the issue occurs
- Clear step-by-step instructions to reproduce the issue
- Proof-of-concept (PoC) code, screenshots, or relevant logs (if available)
- Potential impact and any suggested remediation (if applicable)

## Response & Disclosure Process

Once a vulnerability report is received, we follow this timeline:

1. **Acknowledgment:** We will acknowledge receipt of your report within **48 hours (2 business days)**.
2. **Triage & Assessment:** Within **7 days**, we will confirm whether the issue can be reproduced, assess its severity, and share next steps.
3. **Fix & Release:** Once confirmed, we will develop a patch and release a security update.
4. **Coordinated Disclosure:** We follow a coordinated disclosure timeline (typically **90 days**) to give users sufficient time to upgrade before publishing details publicly.
5. **Credit (Optional):** With your permission, we will credit you in the security advisory and release notes.

## Scope

### In Scope
- Source code in [meowbutlerdev/rigproof](https://github.com/meowbutlerdev/rigproof) and official release packages (`pytest-rigproof`, `@rigproof/vitest`, `@rigproof/jest`, `cargo-rigproof`, `RigProof` SwiftPM, `go-rigproof`)

### Out of Scope
- Vulnerabilities in third-party dependencies or external services (please report them directly to the respective maintainers)
- Automated scanner reports without a demonstrated, reproducible exploit or security impact
- Denial-of-Service (DoS/DDoS) attacks, spam, or social engineering (e.g., phishing)
- Issues affecting end-of-life (EOL) or unsupported versions

## Safe Harbor

We support safe and good-faith security research. We will not pursue legal action against researchers who follow this policy, avoid accessing or modifying other users' data, and refrain from disrupting service availability during testing.
