import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from app.db.models.identity import DEFAULT_LOCAL_DEVICE_ID, DEFAULT_LOCAL_USER_ID

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _run_alembic(args: list[str], db_path: Path) -> None:
    env = os.environ.copy()
    env["ALEMBIC_DATABASE_URL"] = f"sqlite+aiosqlite:///{db_path}"
    alembic_bin = Path(sys.executable).parent / "alembic"
    res = subprocess.run(
        [str(alembic_bin), *args],
        cwd=str(BACKEND_DIR),
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, f"Alembic failed: {res.stdout}\n{res.stderr}"


def test_alembic_fresh_install_upgrade_head(tmp_path):
    db_path = tmp_path / "fresh.db"
    _run_alembic(["upgrade", "head"], db_path)

    conn = sqlite3.connect(db_path)
    tables = {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    assert {"users", "devices", "agent_tasks", "task_steps", "task_events", "memory_entries", "conversations", "conversation_messages", "contact_aliases", "alembic_version"} <= tables

    users = conn.execute("SELECT id FROM users").fetchall()
    devices = conn.execute("SELECT id, user_id FROM devices").fetchall()
    assert users == [(DEFAULT_LOCAL_USER_ID,)]
    assert devices == [(DEFAULT_LOCAL_DEVICE_ID, DEFAULT_LOCAL_USER_ID)]

    conn.execute("PRAGMA foreign_keys = ON")
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    conn.close()


def test_alembic_upgrades_existing_v02_data_preserves_rows_and_rolls_back(tmp_path):
    db_path = tmp_path / "existing_v02.db"
    _run_alembic(["upgrade", "0001_baseline_v02"], db_path)

    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        INSERT INTO agent_tasks (id, user_id, device_id, instruction, objective, status, plan_version, created_at, updated_at, completed_at)
        VALUES ('task-legacy-1', NULL, NULL, 'Legacy instruction', 'Legacy objective', 'completed', 1, '2026-12-07 10:00:00', '2026-12-07 10:00:00', '2026-12-07 10:01:00')
        """
    )
    conn.execute(
        """
        INSERT INTO task_steps (id, task_id, step_key, description, tool_id, arguments_json, depends_on_json, status, risk_level)
        VALUES ('step-legacy-1', 'task-legacy-1', 'step_1', 'List files', 'filesystem.list_dir', '{"path":"."}', '[]', 'succeeded', 'low')
        """
    )
    conn.execute(
        """
        INSERT INTO task_events (id, task_id, event_type, actor, details_json, created_at)
        VALUES ('evt-legacy-1', 'task-legacy-1', 'task.completed', 'execution_engine', '{"succeeded":1}', '2026-12-07 10:01:00')
        """
    )
    conn.commit()
    conn.close()

    # Upgrade to head: verify backfill and zero row loss
    _run_alembic(["upgrade", "head"], db_path)

    conn = sqlite3.connect(db_path)
    row = conn.execute(
        "SELECT id, user_id, device_id, instruction FROM agent_tasks WHERE id = 'task-legacy-1'"
    ).fetchone()
    assert row == (
        "task-legacy-1",
        DEFAULT_LOCAL_USER_ID,
        DEFAULT_LOCAL_DEVICE_ID,
        "Legacy instruction",
    )
    assert conn.execute("SELECT count(*) FROM task_steps").fetchone()[0] == 1
    assert conn.execute("SELECT count(*) FROM task_events").fetchone()[0] == 1
    conn.execute("PRAGMA foreign_keys = ON")
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    conn.close()

    # Rollback to 0001_baseline_v02: verify legacy rows survive downgrade cleanly
    _run_alembic(["downgrade", "0001_baseline_v02"], db_path)
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT count(*) FROM agent_tasks").fetchone()[0] == 1
    assert conn.execute("SELECT count(*) FROM task_steps").fetchone()[0] == 1
    assert conn.execute("SELECT count(*) FROM task_events").fetchone()[0] == 1
    conn.close()

    # Re-upgrade to head cleanly
    _run_alembic(["upgrade", "head"], db_path)


def test_repeated_upgrade_and_backup_restore(tmp_path):
    db_path = tmp_path / "restore_src.db"
    backup_path = tmp_path / "restore_copy.db"

    _run_alembic(["upgrade", "head"], db_path)
    # Re-running upgrade head must be idempotent
    _run_alembic(["upgrade", "head"], db_path)

    src_conn = sqlite3.connect(db_path)
    src_conn.execute(
        "INSERT INTO contact_aliases (id, owner_user_id, alias, alias_normalized, display_name, phone_number, created_at, updated_at) "
        "VALUES ('c-restore-1', :uid, 'Panda', 'panda', 'Nowshin', '+8801711111111', '2026-12-08T00:00:00+00:00', '2026-12-08T00:00:00+00:00')",
        {"uid": DEFAULT_LOCAL_USER_ID},
    )
    src_conn.commit()
    src_conn.backup(sqlite3.connect(backup_path))
    src_conn.close()

    restored_conn = sqlite3.connect(backup_path)
    restored_conn.execute("PRAGMA foreign_keys = ON")
    assert restored_conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert restored_conn.execute("PRAGMA foreign_key_check").fetchall() == []
    assert restored_conn.execute("SELECT display_name FROM contact_aliases WHERE id = 'c-restore-1'").fetchone() == ("Nowshin",)
    restored_conn.close()
