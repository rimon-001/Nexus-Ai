# NEXUS AI — Security & Identity Model (v0.4)

## 1. Authentication Scope (Single-Owner Mode)
NEXUS AI v0.4 operates in **single-owner authentication mode** backed by **multi-user-ready, owner-scoped data structures**:
- Clients send `X-NEXUS-KEY` on every protected API request.
- Validation in `backend/app/core/security.py` is **fail-closed**:
  - If `NEXUS_API_KEY` is unset, protected routes return `503 Service Unavailable`.
  - If `X-NEXUS-KEY` is missing or invalid, protected routes return `401 Unauthorized`.
- A valid key resolves to `AuthenticatedPrincipal(user_id=DEFAULT_LOCAL_USER_ID, device_id=DEFAULT_LOCAL_DEVICE_ID)`.
- All protected routes use `Depends(get_current_principal)`.

## 2. Test-Only Bypass Guard
- `allow_insecure_test_auth` is strictly gated on `app_env == "test"`.
- In `development`, `staging`, or `production`, `allow_insecure_test_auth=True` is ignored and requests fail closed.

## 3. Resource Ownership & Isolation
Every user-owned resource (`agent_tasks`, `memory_entries`, `conversations`, `conversation_messages`, `contact_aliases`, `devices`) is scoped server-side to `principal.user_id`:
- Client-supplied `user_id` fields are ignored.
- Cross-owner resource lookups return `404 Not Found` (preventing resource existence disclosure).
- `MemoryRetrievalService` excludes `PRIVATE`, soft-deleted, and expired entries from automatic planner context.
- Retrieved context is wrapped in `<untrusted_context_data>` tags and never overrides `app/core/policy.py` risk levels or `approval_hash` verification.

## 4. Secret Handling & Network Boundaries
- Secrets (`NEXUS_API_KEY`, `GEMINI_API_KEY`) are loaded via environment variables and never committed to Git or logged in audit events.
- Mobile credentials are stored in `flutter_secure_storage`.
- Android release builds enforce HTTPS via `main/res/xml/network_security_config.xml`; LAN HTTP is permitted only in debug builds via `debug/res/xml/network_security_config.xml`.

## 5. Future Multi-User / Multi-Device Migration Path (v0.8+)
Because `users`, `devices`, and all `owner_user_id` / `user_id` foreign keys are already enforced:
1. Replace the static `X-NEXUS-KEY` lookup in `get_current_principal()` with per-device bearer tokens or signed JWTs tied to `devices.id` and `users.id`.
2. Add device registration, token rotation, and revocation checks against `devices.is_active`.
3. Existing route handlers and ownership queries require zero structural rewrites.


## Known Limitations (v0.5 – v0.6)
- **Single Static API Key (`SEC-05`):** Authentication currently validates a single configured `X-NEXUS-KEY` using constant-time comparison (`secrets.compare_digest`) and maps all authenticated callers to `DEFAULT_LOCAL_USER_ID`. While all resource routes enforce owner-scoped authorization (`user_id == principal.user_id`), this model is intended strictly for trusted single-user local deployments. Per-user and per-device cryptographic tokens are scheduled for **v0.9.0**.
