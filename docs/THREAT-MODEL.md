# Threat Model — GuardSec API (STRIDE)

## 1. Protected Assets
1. **Vault Payloads (`segs.ciphertext_b64`, `segs.iv_b64`)**: Sensitive credentials encrypted at rest using AES-256-GCM.
2. **Cryptographic Keys (`VAULT_MASTER_KEY_B64`, `JWT_SECRET_B64`)**: Provided exclusively via runtime environment variables.
3. **User Credentials & Sessions (`users.password_hash`, `refresh_tokens.token_hash`)**: Argon2id password hashes and SHA-256 hashed opaque refresh tokens.
4. **Audit Trail (`audit_events`)**: Append-only SHA-256 hash-chain proving event integrity.

## 2. Trust Boundaries
- **TB-1 (Public Internet → `RateLimitFilter` / `JwtAuthenticationFilter`)**: Untrusted HTTP requests enter the API gateway layer.
- **TB-2 (API Layer → Service / Crypto Layer)**: Validated DTOs and authenticated principals (`AuthenticatedUser`) cross into business and cryptographic services.
- **TB-3 (Application → PostgreSQL)**: Parameterized SQL queries over an isolated Docker internal bridge network.

## 3. STRIDE Analysis & Mitigations

| Category | Threat Scenario | Mitigation & Control | Verification |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Forged or tampered JWT; brute-force password guessing | `HS256` signature verification (`JwtService`), Argon2id hashing, 5-attempt lockout (`423`), Bucket4j IP rate limit (`429`) | `SecurityIntegrationTest` |
| **Tampering** | Modifying encrypted vault ciphertext or altering historical audit rows | AES-256-GCM 128-bit auth tag (`CryptoException` on 1-bit flip); SHA-256 hash-chain verified via `/api/v1/audit/verify` | `AesGcmCryptoServiceTest`, `AuditServiceTest` |
| **Repudiation** | User or attacker denies revealing a secret or attempting token reuse | `AuditService.record(...)` runs in `Propagation.REQUIRES_NEW`, persisting `SEG_REVEALED` and `REFRESH_TOKEN_REUSE_DETECTED` even if caller fails | `AuditServiceTest`, `SecurityIntegrationTest` |
| **Information Disclosure** | IDOR access to another user's vault entry; stack traces or Swagger leaked in prod | Owner-scoped queries (`findByIdAndOwnerId`) returning `404`; sanitized `GlobalExceptionHandler`; `application-prod.yml` disables Swagger & error details | `SecurityIntegrationTest`, `application-prod.yml` |
| **Denial of Service** | Credential stuffing or auth endpoint flooding | `RateLimitFilter` (Bucket4j per IP) returning `429` + `Retry-After` | `SecurityIntegrationTest` |
| **Elevation of Privilege** | Self-registration as `ROLE_ADMIN` or calling admin/audit endpoints as `ROLE_OPERATOR` | `AuthService.register` hardcodes `ROLE_OPERATOR`; `@EnableMethodSecurity` + `@PreAuthorize` enforces role boundaries (`403`) | `SecurityIntegrationTest` |
