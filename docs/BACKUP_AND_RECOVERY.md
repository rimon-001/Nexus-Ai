# NEXUS AI — Backup & Recovery Guide (v0.4)

## 1. Creating a Verified Backup
Run the SQLite online backup script (safe while the database is in use):
```bash
./scripts/backup_db.sh backend/nexus_dev.db backups
```
The script runs `PRAGMA integrity_check` and `PRAGMA foreign_key_check` on the resulting snapshot before reporting success.

## 2. Recommended Schedule & Retention
- **Daily:** Automated backup to encrypted off-machine storage (retain 14 daily snapshots).
- **Pre-Upgrade:** Mandatory manual backup immediately before running `alembic upgrade head`.

## 3. Restore Procedure
1. Stop the running Uvicorn / backend service.
2. Preserve the current DB file as a safety copy:
```bash
cp backend/nexus_dev.db backend/nexus_dev.db.pre_restore
```
3. Copy the verified backup into place:
```bash
cp backups/nexus_dev_TIMESTAMP.db backend/nexus_dev.db
```
4. Verify integrity and migration revision:
```bash
sqlite3 backend/nexus_dev.db "PRAGMA integrity_check; PRAGMA foreign_key_check; SELECT version_num FROM alembic_version;"
```
5. Restart the backend and confirm `GET /api/v1/ready` returns `200`.
