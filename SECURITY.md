# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` (`main` / `qa` / `dev`) | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in **GuardSec API**, please report it responsibly rather than opening a public issue:

- **Email:** `waltermauricioalfonso@gmail.com`
- **Subject:** `[SECURITY] GuardSec API Vulnerability Report`
- **Include:** A clear description of the issue, reproduction steps or proof-of-concept, and potential impact.

## Security Controls Built Into This Project
- **Encryption at Rest:** AES-256-GCM with fresh 12-byte `SecureRandom` IVs and 128-bit authentication tags.
- **Password Storage:** Argon2id via Spring Security `Argon2PasswordEncoder`.
- **Session Security:** Short-lived `HS256` JWT access tokens + opaque refresh-token rotation with reuse detection and family revocation.
- **Auditability:** Append-only SHA-256 hash-chain audit log with integrity verification endpoint.
- **Automated DevSecOps Gates:** Trivy filesystem scan, Semgrep (`p/java`, `p/owasp-top-ten`), CodeQL Java SAST, and Conventional Commit linting.
