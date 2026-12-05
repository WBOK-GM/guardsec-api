## Release / Change Summary
Describe the objective of this Pull Request.

## Branch Flow
- [ ] `feat/*` / `fix/*` / `sec/*` / `ci/*` / `docs/*` / `chore/*` → `dev`
- [ ] `dev` → `qa` (Pre-production validation)
- [ ] `qa` → `main` (Production release)
- [ ] `hotfix/*` → `main` (+ back-merge to `qa` and `dev`)

## Conventional Commits & Environment Checklist
- [ ] All commit messages follow `<type>(<scope>): <imperative summary>` (`feat`, `fix`, `sec`, `test`, `docs`, `ci`, `chore`, `refactor`)
- [ ] No real secrets, `.env` files, or private keys are included
- [ ] `application-prod.yml` keeps Swagger/OpenAPI disabled and minimal error exposure

## OWASP & Security Verification
- [ ] `mvn test` / `mvn verify` passes on Java 21
- [ ] Owner isolation (anti-IDOR), RBAC `@PreAuthorize`, and audit hash-chain integrity verified
- [ ] Trivy / Semgrep / CodeQL checks green
