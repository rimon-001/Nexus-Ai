# NEXUS AI — v0.5 Implementation Plan (Intelligent Assistant Core)

Baseline: v0.4.0 (Alembic 0005_contact_aliases, 48 backend tests, 3 Flutter tests).
Database impact: Zero destructive migrations. New dependencies: None.

## Phases
- **v0.5.1 — Typed Tool Contracts & ToolRegistry:** Pydantic v2 input/output models (`extra="forbid"`), required permissions, side-effect classification, per-tool timeouts, output byte caps, and fail-closed validation in `registry.py` and `engine.py`.
- **v0.5.2 — Input Normalization & Intent Classifier:** English/Bangla/Banglish normalization and structured intent classification with calibrated confidence and uncertainty handling.
- **v0.5.3 — Central Assistant Orchestrator:** Extract orchestration from `routes/tasks.py` into `app/assistant/orchestrator.py` and add `/api/v1/assistant/turn` so ordinary conversations bypass task creation while actionable tasks remain approval-gated.
- **v0.5.4 — Clarification Continuity & Bilingual Responder:** Preserve original intent and constraints across `/clarify` turns with loop protection and bilingual EN/BN/Banglish replies.
- **v0.5.5 — Pre-Execution Policy Re-Check, Result Verification & Release Gate:** Re-verify policy and `approval_hash` immediately before tool execution, distinguish `submitted` / `verified_completed` / `partially_completed` / `failed` / `unknown`, update Flutter badges, and tag `v0.5.0`.
