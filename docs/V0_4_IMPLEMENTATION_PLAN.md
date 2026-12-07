# NEXUS AI — v0.4 Implementation Plan (Foundation Completion)

## Phase Order & Dependencies
1. **v0.4.1** — Audit & Plan docs (`docs/V0_4_REPOSITORY_AUDIT.md`, `docs/V0_4_IMPLEMENTATION_PLAN.md`)
2. **v0.4.2** — Database lifecycle & migration authority (remove `create_all()` from `lifespan()`, add `/api/v1/ready`, add `scripts/init_db.sh` & `scripts/backup_db.sh`, add fresh/upgrade/restore tests)
3. **v0.4.3** — Identity & authorization consistency (standardize `get_current_principal`, Vision size guard, `docs/SECURITY_MODEL.md`, negative auth tests)
4. **v0.4.4** — Conversation Management API (`/api/v1/conversations` & `/messages` CRUD, pagination, soft-delete, cross-user 404 tests)
5. **v0.4.5** — Memory Management API (`/api/v1/memory` CRUD, pagination, category/sensitivity filters, retrieval isolation tests)
6. **v0.4.6** — Contact Management API completion (`GET /{id}`, `PATCH /{id}`, `?q=` search, normalization & isolation tests)
7. **v0.4.7** — Flutter Mobile UI parity (modularize `core/api`, `core/auth`, `features/`; build Assistant, Conversations, Memory, Contacts, Tasks, and Settings screens + widget tests)
8. **v0.4.8** — Deployment & operations readiness (structured redacting logging, `Dockerfile`, `docs/DEPLOYMENT_GUIDE.md`, `docs/BACKUP_AND_RECOVERY.md`, `docs/API_SPECIFICATION.md`, release APK verification)

## Rollback Strategy
- No destructive schema migrations are planned in v0.4 (schema remains at `0005_contact_aliases`).
- Every phase is an isolated, test-verified commit revertible via `git revert <commit>`.
- `scripts/backup_db.sh` snapshots `nexus_dev.db` before any live DB operation.
