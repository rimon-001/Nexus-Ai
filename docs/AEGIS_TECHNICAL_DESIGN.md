# NEXUS AI — Aegis Technical Design (v0.6 – v0.7)

## 1. Source Code Privacy
- **Local-Only (Default):** Deterministic static, AST, dependency, and config checks; zero source code leaves the host.
- **Cloud-AI (Opt-In):** Requires both project-level enablement and per-run informed consent (`cloud_ai_consent=true`).
- **Secret Redaction Gate:** Strips secrets before cloud transmission and before storing/rendering findings or reports. `.env`, keys, and local DBs are excluded by default.

## 2. Sandbox Security (v0.7)
- Ephemeral non-root container (`--read-only`, `--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, CPU/memory/PID/time caps).
- No host credential mounts, no Docker socket, no access to unrelated projects.

## 3. Audit Accuracy
- Findings classify into `confirmed_vulnerability`, `probable_issue`, and `informational` with `severity`, `confidence`, `verification_method`, redacted `evidence`, and `false_positive_status`.
- Automated scans never claim a project is 100% secure.

## 4. State-Bound Patch Approval & Git Safety (v0.7)
- `approval_hash` binds `project_id`, target branch, base commit SHA, pre-patch file hashes, and canonical unified diff.
- Any drift invalidates approval (`409 APPROVAL_INVALIDATED`). Patches apply only on isolated `nexus/repair-*` branches with rollback support.

## 5. Least-Privilege Agents & Data Isolation
- Hub-and-spoke orchestration only; Aegis is strictly read-only; agents cannot grant permissions or loop unbounded.
- Audit tables (`engineering_projects`, `audit_sessions`, `audit_findings`) are owner-scoped and completely separate from personal `memory_entries`.
