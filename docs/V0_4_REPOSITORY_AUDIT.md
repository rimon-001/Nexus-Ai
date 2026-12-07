# NEXUS AI — v0.4 Read-Only Repository Audit

**Baseline:** NEXUS AI v0.3 (`0005_contact_aliases`)  
**Audit Date:** 2026-12-08  
**Verified Baseline Checks:** 40/40 backend `pytest` tests passing; 2/2 Flutter widget tests passing; `flutter analyze` 0 issues.

## Findings by Area

### 1. Backend Architecture & Startup
- **Status:** Verified (with one risky startup conflict)
- **Files:** `backend/app/main.py`, `backend/app/api/v1/router.py`, `backend/app/api/v1/routes/tasks.py`
- **Current behavior:** Modular FastAPI app with `/health` and `/api/v1/health` liveness endpoints.
- **Gap / Risk:** No DB readiness endpoint (`/api/v1/ready`); no structured logging with redaction; `_run_planning()` in `tasks.py` is dense.

### 2. Database Lifecycle & Alembic Migrations
- **Status:** Risky
- **Files:** `backend/app/main.py`, `backend/alembic/env.py`, `backend/alembic/versions/0001`–`0005`
- **Current behavior:** `lifespan()` calls `Base.metadata.create_all()` before `ensure_default_principal()`.
- **Gap / Risk:** Competes with Alembic on empty databases (tables created without `alembic_version`). Must make Alembic the single schema authority and separate principal seeding from DDL.

### 3. Authentication, Identity & Authorization
- **Status:** Verified (single-owner scope)
- **Files:** `backend/app/core/security.py`, `backend/app/core/authorization.py`, `backend/app/db/models/identity.py`
- **Current behavior:** Fail-closed `X-NEXUS-KEY` maps to `DEFAULT_LOCAL_USER_ID` / `DEFAULT_LOCAL_DEVICE_ID`; `require_owned_task()` enforces owner isolation.
- **Gap / Risk:** `vision.py` and `tools.py` use `verify_api_key` while `tasks.py` and `contacts.py` use `get_current_principal`. Standardize on `get_current_principal` and document single-owner scope.

### 4. Task Execution & Permission System
- **Status:** Verified
- **Files:** `backend/app/core/state_machine.py`, `backend/app/core/policy.py`, `backend/app/execution/engine.py`
- **Current behavior:** Central risk policy, SHA-256 `approval_hash`, DAG cycle detection, prerequisite blocking, unresolved template guard, 30s step timeouts.
- **Gap / Risk:** `GET /api/v1/tasks` is hardcoded to `.limit(20)` without pagination.

### 5. Memory & Context Engine
- **Status:** Partial (internal retrieval complete; REST management missing)
- **Files:** `backend/app/db/models/memory.py`, `backend/app/context/memory_retrieval.py`, `backend/app/context/builder.py`
- **Current behavior:** User-scoped `memory_entries` with 30-day TTL for `temporary_fact`, bounded `MemoryRetrievalService`, `<untrusted_context_data>` prompt isolation.
- **Gap / Risk:** Missing `/api/v1/memory` CRUD endpoints for user inspection, editing, and deletion. Management reads must remain strictly separate from automatic retrieval so `PRIVATE` memories never leak into prompts.

### 6. Conversation Management
- **Status:** Partial (DB & context manager complete; REST API missing)
- **Files:** `backend/app/db/models/conversation.py`, `backend/app/context/conversation_context.py`
- **Current behavior:** `conversations` and `conversation_messages` tables exist and record turns for linked tasks.
- **Gap / Risk:** Missing `/api/v1/conversations` and `/messages` CRUD endpoints. Deletion must use soft-delete (`deleted_at`) to preserve `agent_tasks.conversation_id` FK integrity.

### 7. Contact Management & Alias Resolution
- **Status:** Partial (Create/List/Delete exist; Get/Update/Search missing)
- **Files:** `backend/app/db/models/contact.py`, `backend/app/context/contact_resolver.py`, `backend/app/api/v1/routes/contacts.py`
- **Current behavior:** `POST`, `GET`, `DELETE /api/v1/contacts` and deterministic `ContactAliasResolver` (`resolved`/`ambiguous`/`not_found`/`unauthorized`).
- **Gap / Risk:** Missing `GET /api/v1/contacts/{id}`, `PATCH /api/v1/contacts/{id}` (must recompute `alias_normalized`), and `?q=` search.

### 8. Flutter Mobile Application
- **Status:** Partial (v0.3 single-screen dashboard works; v0.4 screens missing)
- **Files:** `mobile/lib/main.dart`, `mobile/test/widget_test.dart`
- **Current behavior:** Secure storage for `X-NEXUS-KEY`, voice, vision, exact-payload confirmation dialog, `/clarify` reply UI.
- **Gap / Risk:** Single ~750-line `main.dart` monolith; missing Conversations, Memory, Contacts, expanded Tasks, and Settings screens.

### 9. Android Network Security & Release Build
- **Status:** Verified for debug; release build unverified
- **Files:** `mobile/android/app/src/main/res/xml/network_security_config.xml`, `mobile/android/app/src/debug/res/xml/network_security_config.xml`
- **Current behavior:** Release enforces HTTPS (loopback only); debug permits LAN HTTP.
- **Gap / Risk:** `flutter build apk --release` has not been verified yet.

### 10. Deployment & Operations Readiness
- **Status:** Missing
- **Files:** `backend/.env.example`, `backend/app/api/v1/routes/vision.py`
- **Gap / Risk:** No `Dockerfile`/HTTPS deployment guide, no tested backup/restore script, no payload size cap on `/vision/analyze`, no structured redacting logger.
