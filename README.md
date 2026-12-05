# GuardSec API (`guardsec-api`)

[![DevSecOps CI](https://github.com/WBOK-GM/guardsec-api/actions/workflows/ci-devsecops.yml/badge.svg)](https://github.com/WBOK-GM/guardsec-api/actions/workflows/ci-devsecops.yml)
![Java 21](https://img.shields.io/badge/Java-21-007396?logo=openjdk&logoColor=white)
![Spring Boot 3.4](https://img.shields.io/badge/Spring%20Boot-3.4.5-6DB33F?logo=springboot&logoColor=white)
![Spring Security 6](https://img.shields.io/badge/Spring%20Security-6-6DB33F?logo=springsecurity&logoColor=white)

Security-first **Java 21 + Spring Boot 3.4** secrets vault API implementing **AES-256-GCM** encryption at rest, **Argon2id** password hashing, **JWT (`HS256`)** with refresh-token rotation and **reuse detection**, **RBAC** (`ROLE_ADMIN`, `ROLE_OPERATOR`, `ROLE_AUDITOR`), **Bucket4j** per-IP rate limiting, a tamper-evident **SHA-256 hash-chain audit log**, and automated **DevSecOps** CI gates.

---

## Architecture Overview

```mermaid
flowchart LR
    Client["Client / API Consumer"] --> RL["RateLimitFilter (Bucket4j / IP)"]
    RL --> JWT["JwtAuthenticationFilter (HS256)"]
    JWT --> RBAC["SecurityConfig + @PreAuthorize RBAC"]
    RBAC --> Ctrl["REST Controllers (/api/v1/*)"]
    Ctrl --> AuthSvc["AuthService (Argon2id + Lockout + Rotation)"]
    Ctrl --> SegSvc["SegService (Owner Isolation + AES-256-GCM)"]
    Ctrl --> AuditSvc["AuditService (REQUIRES_NEW SHA-256 Hash-Chain)"]
    AuthSvc --> DB[("PostgreSQL 16 + Flyway")]
    SegSvc --> DB
    AuditSvc --> DB
```

---

## Environments & GitFlow Promotion

| Branch | Environment | Spring Profile | Swagger UI | Auth Rate Limit | Security Posture |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `dev` | Development | `dev` | Enabled | `30 req/min` | Verbose app logs (`DEBUG`), detailed health |
| `qa` | QA / Staging | `qa` | Enabled | `15 req/min` | Pre-production integration + CodeQL/Trivy/Semgrep |
| `main` | Production | `prod` | **Disabled** | `10 req/min` | Minimal error exposure, `health` details hidden (`never`) |

---

## Implemented OWASP Top 10 & API Security Controls

| OWASP Risk | Control Implemented | Implementation File |
| :--- | :--- | :--- |
| **A01: Broken Access Control** | Stateless RBAC (`@PreAuthorize`), strict owner-scoped queries (`findByIdAndOwnerId`) returning `404` to prevent IDOR enumeration | [SecurityConfig.java](src/main/java/com/wbok/guardsec/config/SecurityConfig.java), [SegService.java](src/main/java/com/wbok/guardsec/service/SegService.java) |
| **A02: Cryptographic Failures** | `AES/GCM/NoPadding` (256-bit key, fresh 12-byte `SecureRandom` IV per record, 128-bit auth tag) + `Argon2id` password hashing | [AesGcmCryptoService.java](src/main/java/com/wbok/guardsec/security/AesGcmCryptoService.java), [SecurityConfig.java](src/main/java/com/wbok/guardsec/config/SecurityConfig.java) |
| **A03: Injection** | Parameterized Spring Data JPA queries, Jakarta Bean Validation DTOs, Flyway versioned SQL | [V1__init_schema.sql](src/main/resources/db/migration/V1__init_schema.sql), [SegController.java](src/main/java/com/wbok/guardsec/web/SegController.java) |
| **A04: Insecure Design** | Refresh-token family rotation with immediate reuse detection & family revocation | [AuthService.java](src/main/java/com/wbok/guardsec/service/AuthService.java) |
| **A05: Security Misconfiguration** | Strict OWASP headers (`nosniff`, `DENY`, `CSP: default-src 'none'`, `no-referrer`, `no-store`), Swagger disabled in `prod`, non-root container | [SecurityConfig.java](src/main/java/com/wbok/guardsec/config/SecurityConfig.java), [application-prod.yml](src/main/resources/application-prod.yml), [Dockerfile](Dockerfile) |
| **A07: Authentication Failures** | 5-attempt account lockout (`423 Locked`), Bucket4j per-IP rate limiting (`429 Too Many Requests`), uniform `401 Invalid credentials` | [AuthService.java](src/main/java/com/wbok/guardsec/service/AuthService.java), [RateLimitFilter.java](src/main/java/com/wbok/guardsec/security/RateLimitFilter.java) |
| **A09: Logging & Monitoring Failures** | Append-only SHA-256 hash-chain audit log in `REQUIRES_NEW` transactions + `/api/v1/audit/verify` integrity check | [AuditService.java](src/main/java/com/wbok/guardsec/service/AuditService.java), [AuditController.java](src/main/java/com/wbok/guardsec/web/AuditController.java) |

---

## Quickstart (Docker Compose)

1. Generate strong local keys and configure `.env`:
   ```bash
   cp .env.example .env
   # Replace JWT_SECRET_B64 and VAULT_MASTER_KEY_B64 with: openssl rand -base64 32
   ```
2. Start PostgreSQL 16, Redis 7, and `guardsec-api`:
   ```bash
   docker compose up --build
   ```
3. Run the test suite locally (Java 21):
   ```bash
   JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 mvn test
   ```

---

## API Usage Examples

### Register & Login
```bash
curl -s -X POST http://localhost:8080/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"operator@guardsec.local","password":"Str0ng!Pass#2026"}'

curl -s -X POST http://localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"operator@guardsec.local","password":"Str0ng!Pass#2026"}'
```

### Store & Reveal an Encrypted Entry
```bash
curl -s -X POST http://localhost:8080/api/v1/segs \
  -H "Authorization: Bearer <ACCESS_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"name":"prod-db-password","description":"Primary DB credential","value":"s3cr3t-value"}'

curl -s http://localhost:8080/api/v1/segs/<SEG_ID>/reveal \
  -H "Authorization: Bearer <ACCESS_TOKEN>"
```

### Verify Audit Hash-Chain (`ROLE_AUDITOR` / `ROLE_ADMIN`)
```bash
curl -s http://localhost:8080/api/v1/audit/verify \
  -H "Authorization: Bearer <AUDITOR_OR_ADMIN_TOKEN>"
```

---

## Security Documentation
- [Threat Model (STRIDE)](docs/THREAT-MODEL.md)
- [Security Policy](SECURITY.md)
- [Contributing & GitFlow](CONTRIBUTING.md)
