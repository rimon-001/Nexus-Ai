# NEXUS AI — Deployment & Operations Guide (v0.4)

## 1. Environment Configuration
Set these environment variables via your host secret manager (never commit `.env`):

| Variable | Dev | Test | Production |
| :--- | :--- | :--- | :--- |
| `APP_ENV` | `development` | `test` | `production` |
| `NEXUS_API_KEY` | local random key | test key | 32+ byte random secret |
| `GEMINI_API_KEY` | personal key | mocked | production secret |
| `DATABASE_URL` | `sqlite+aiosqlite:///./nexus_dev.db` | temp sqlite | persistent volume SQLite or Postgres |
| `CORS_ORIGINS` | `http://localhost:3000` | `http://localhost:3000` | explicit HTTPS client origin(s) |
| `ALLOW_INSECURE_TEST_AUTH` | `false` | `false` (or `true` in isolated unit tests) | `false` (enforced by code) |

## 2. Database Initialization & Upgrades
Alembic is the sole schema authority. Always run migrations before starting Uvicorn:
```bash
./scripts/init_db.sh
```
Verify readiness after startup:
```bash
curl -fsS https://your-nexus-host/api/v1/ready
```

## 3. Production Deployment (HTTPS)
1. Build and run `backend/Dockerfile` behind a TLS-terminating reverse proxy (Caddy, Nginx, Cloud Run, Fly.io, or Render).
2. Mount a persistent volume for the database and workspace directory.
3. Enforce HTTPS on the public endpoint; never expose plain HTTP on the public internet.
4. Android release APKs (`flutter build apk --release`) use `mobile/android/app/src/main/res/xml/network_security_config.xml`, which rejects arbitrary cleartext HTTP traffic.

## 4. API Key Rotation
1. Generate a new 32+ byte random key (`openssl rand -hex 32`).
2. Update `NEXUS_API_KEY` in the backend secret manager and restart the service.
3. Open **Settings & Security** in the NEXUS Android app, enter the new key, tap **Save**, and verify with **Test Connection**.

## 5. Rollback Procedure
1. Stop the new backend container/process.
2. Restore the pre-upgrade database backup (see `docs/BACKUP_AND_RECOVERY.md`) if a schema migration was applied.
3. Redeploy the previous Git commit / container image and verify `GET /api/v1/ready`.
