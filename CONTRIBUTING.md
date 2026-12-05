# Contributing to GuardSec API

## GitFlow 3-Environment Branching Strategy

GuardSec API follows a strict 3-environment promotion flow:

| Branch / Prefix | Environment | Base Branch | Target PR | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `feat/<kebab-case>` | Local Feature | `dev` | `dev` | New API/domain features |
| `fix/<kebab-case>` | Local Bugfix | `dev` or `qa` | `dev` (and `qa` if raised in QA) | Defect fixes without breaking contracts |
| `sec/<kebab-case>` | Local Security | `dev` | `dev` | AppSec, cryptography, RBAC, hardening |
| `test/<kebab-case>` | Local Tests | `dev` | `dev` | Unit and integration test coverage |
| `ci/<kebab-case>` | Local DevSecOps | `dev` | `dev` | GitHub Actions, Docker, SAST/SCA gates |
| `docs/<kebab-case>` | Local Docs | `dev` | `dev` | Architecture, threat model, documentation |
| `chore/<kebab-case>` | Local Config | `dev` | `dev` | Build, dependencies, tooling |
| `hotfix/<kebab-case>` | Prod Emergency | `main` | `main` (+ back-merge `qa`, `dev`) | Critical production patches |
| `dev` | **Development** | — | `qa` | Continuous integration |
| `qa` | **QA / Staging** | `dev` | `main` | Pre-production validation + SAST/SCA gates |
| `main` | **Production** | `qa` | — (`vX.Y.Z` tag) | Stable hardened releases; no direct pushes (rule) |

## Spring Boot Environment Profiles

| Property | `dev` | `qa` | `prod` | `test` |
| :--- | :--- | :--- | :--- | :--- |
| `springdoc.api-docs.enabled` | `true` | `true` | `false` | `true` |
| `springdoc.swagger-ui.enabled` | `true` | `true` | `false` | `false` |
| `management.endpoint.health.show-details` | `always` | `when_authorized` | `never` | `never` |
| `server.error.include-message/stacktrace` | `never` | `never` | `never` | `never` |
| `guardsec.rate-limit.auth-capacity` | `30` | `15` | `10` | `20` |

## Conventional Commits Policy

Every commit message must match:

```text
^(feat|fix|sec|test|docs|ci|chore|refactor)(\([a-z0-9-]+\))?: .{5,100}$
```

Examples:
- `feat(crypto): add aes-256-gcm encryption service`
- `sec(auth): enforce refresh token reuse detection`
- `ci(devsecops): add trivy and semgrep pipeline gates`

## Recommended Branch Protection (GitHub Settings)

- **`main`:** Require PR from `qa`, require passing `commit-lint`, `build-and-test`, `trivy-scan`, `semgrep`, `codeql`, and `env-gate-check`; block direct pushes and force pushes.
- **`qa`:** Require PR from `dev` (or `fix/*`), require all CI security gates to pass.
- **`dev`:** Require PRs from working branches with passing `commit-lint` and `build-and-test`.
