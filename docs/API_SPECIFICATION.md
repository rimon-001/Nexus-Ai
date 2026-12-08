# NEXUS AI — v0.4 API Specification

All protected routes require header `X-NEXUS-KEY` and return `401` on invalid/missing keys or `503` if `NEXUS_API_KEY` is unconfigured. All user-owned resources are scoped to the authenticated principal and return `404` on cross-owner access.

## System (Public)
- `GET /health` — Liveness check (`{"status": "ok"}`)
- `GET /api/v1/health` — Liveness check (`{"status": "ok", "service": "NEXUS AI"}`)
- `GET /api/v1/ready` — Readiness check verifying DB connectivity and `alembic_version` (`200` or `503`)

## Tasks (`/api/v1/tasks`)
- `POST /api/v1/tasks` — Create task (`instruction`, `input_mode`, `language`, `execution_mode`, optional `conversation_id`)
- `GET /api/v1/tasks` — List recent owned tasks
- `GET /api/v1/tasks/{task_id}` — Get task details
- `GET /api/v1/tasks/{task_id}/steps` — List planned steps
- `GET /api/v1/tasks/{task_id}/events` — List audit events
- `POST /api/v1/tasks/{task_id}/plan` — Generate/validate plan (returns `approval_hash` or enters `awaiting_clarification`)
- `POST /api/v1/tasks/{task_id}/clarify` — Submit clarification answer and re-plan
- `POST /api/v1/tasks/{task_id}/approve` — Approve and execute (validates `approval_hash`; `409` on mismatch)
- `POST /api/v1/tasks/{task_id}/reject` — Reject task
- `POST /api/v1/tasks/{task_id}/cancel` — Cancel task

## Conversations (`/api/v1/conversations`)
- `GET /api/v1/conversations?limit=20&offset=0` — List owned active conversations
- `POST /api/v1/conversations` — Create conversation (`title` optional, defaults to `"New Conversation"`)
- `GET /api/v1/conversations/{conversation_id}` — Get conversation metadata and `message_count`
- `PATCH /api/v1/conversations/{conversation_id}` — Rename conversation
- `DELETE /api/v1/conversations/{conversation_id}` — Soft-delete conversation (`204`)
- `GET /api/v1/conversations/{conversation_id}/messages?limit=50&offset=0` — Chronological messages
- `POST /api/v1/conversations/{conversation_id}/messages` — Append user message (max 4,000 chars)

## Memory (`/api/v1/memory`)
- `GET /api/v1/memory?limit=20&offset=0&category=&sensitivity=&q=` — List owned active non-expired memories
- `POST /api/v1/memory` — Create memory (`title`, `content`, `category`, `sensitivity`, `tags`, optional `ttl_days`)
- `GET /api/v1/memory/{memory_id}` — Get single memory
- `PATCH /api/v1/memory/{memory_id}` — Update memory fields
- `DELETE /api/v1/memory/{memory_id}` — Soft-delete memory (`204`; excluded from retrieval immediately)

## Contacts (`/api/v1/contacts`)
- `GET /api/v1/contacts?q=` — List/search owned contact aliases
- `POST /api/v1/contacts` — Create contact alias
- `GET /api/v1/contacts/{contact_id}` — Get single contact alias
- `PATCH /api/v1/contacts/{contact_id}` — Update alias (recomputes `alias_normalized`), display name, phone, relationship, notes
- `DELETE /api/v1/contacts/{contact_id}` — Soft-delete contact alias (`204`)

## Tools & Vision
- `GET /api/v1/tools` — List registered tools and authoritative risk levels
- `POST /api/v1/vision/analyze` — Analyze base64 image (`image_base64` capped at 6,000,000 chars)
