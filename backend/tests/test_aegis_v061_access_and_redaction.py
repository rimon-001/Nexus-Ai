import asyncio
import os
from pathlib import Path
import uuid
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.aegis.bridge_contract import (
    BridgeAuthError,
    BridgeTokenVerifier,
    mint_bridge_capability_token,
)
from app.aegis.privacy import AegisPrivacyGate, CloudConsentRequest, PrivacyPolicyError
from app.aegis.redactor import REDACTED_TOKEN, RedactionError, secret_redactor
from app.aegis.repo_access import LocalRepoReader, RepoAccessError, RepoLimits, validate_project_root_path
from app.core.config import settings
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.db.base import Base
from app.db.models.aegis import AuditConsentRecord, AuditSession, EngineeringProject
from app.db.models.identity import Device, User
from app.db.session import get_db
from app.main import app
from app.schemas.aegis import AnalysisMode


def test_repo_reader_toctou_symlinks_special_files_denylist_and_unreadable(tmp_path):
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")

    repo = tmp_path / "sample_repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hello')\n", encoding="utf-8")
    (repo / "sub").mkdir()
    (repo / "sub" / ".env.local").write_text("API_KEY=1234567890\n", encoding="utf-8")
    (repo / ".env").write_text("GEMINI_API_KEY=AIzaSy12345678901234567890123456789012345\n", encoding="utf-8")
    (repo / "private.key").write_text("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n", encoding="utf-8")
    (repo / "local.db").write_bytes(b"SQLite format 3\x00dummy")
    (repo / "bin.dat").write_bytes(b"\x00\x01\x02\x03")
    (repo / "escape_link.txt").symlink_to(outside)
    (repo / "inroot_link.txt").symlink_to(repo / "app.py")
    os.mkfifo(repo / "pipe.fifo")

    # Confirm no write methods exist on LocalRepoReader
    reader = LocalRepoReader(repo)
    for forbidden_attr in ("write_file", "delete_file", "rename_file", "chmod"):
        assert not hasattr(reader, forbidden_attr)

    files = [f.relative_path for f in reader.list_files()]
    assert "app.py" in files
    for excluded in (".env", "sub/.env.local", "private.key", "local.db", "escape_link.txt", "inroot_link.txt", "pipe.fifo"):
        assert excluded not in files

    assert reader.read_file("app.py") == "print('hello')\n"

    for bad_path, expected_code in [
        ("../outside_secret.txt", "PATH_ESCAPE_DENIED"),
        ("/etc/passwd", "ABSOLUTE_PATH_DENIED"),
        ("escape_link.txt", "SYMLINK_DENIED"),
        ("inroot_link.txt", "SYMLINK_DENIED"),
        (".env", "FILE_EXCLUDED"),
        ("sub/.env.local", "FILE_EXCLUDED"),
        ("private.key", "FILE_EXCLUDED"),
        ("local.db", "FILE_EXCLUDED"),
        ("bin.dat", "BINARY_FILE_DENIED"),
        ("pipe.fifo", "SPECIAL_FILE_DENIED"),
    ]:
        with pytest.raises(RepoAccessError) as exc_info:
            reader.read_file(bad_path)
        assert exc_info.value.code == expected_code

    # Unreadable file fails safely
    locked = repo / "locked.txt"
    locked.write_text("secret", encoding="utf-8")
    os.chmod(locked, 0o000)
    try:
        with pytest.raises(RepoAccessError) as exc_info:
            reader.read_file("locked.txt")
        assert exc_info.value.code in ("FILE_UNREADABLE", "FILE_OPEN_FAILED")
    finally:
        os.chmod(locked, 0o600)


def test_repo_reader_limits_and_safe_git_revision_and_root_rules(tmp_path):
    repo = tmp_path / "capped_repo"
    repo.mkdir()
    (repo / "a.py").write_text("a" * 80, encoding="utf-8")
    (repo / "b.py").write_text("b" * 80, encoding="utf-8")
    (repo / "big.py").write_text("x" * 200, encoding="utf-8")

    git_refs = repo / ".git" / "refs" / "heads"
    git_refs.mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git_refs / "main").write_text("e3482b0123456789abcdef0123456789abcdef01\n", encoding="utf-8")

    # Narrow project under temp/home is allowed; broad roots rejected
    assert validate_project_root_path(str(repo)) == repo.resolve()
    for bad_root in ("/", str(Path.home())):
        with pytest.raises(RepoAccessError) as exc_info:
            validate_project_root_path(bad_root)
        assert exc_info.value.code == "FORBIDDEN_PROJECT_ROOT"

    # File-count cap enforced
    count_reader = LocalRepoReader(repo, limits=RepoLimits(max_files=1, max_file_bytes=100, max_total_bytes=500))
    assert len(count_reader.list_files()) == 1

    # Per-file and total-session caps enforced
    reader = LocalRepoReader(repo, limits=RepoLimits(max_files=10, max_file_bytes=100, max_total_bytes=120))
    assert reader.get_source_revision() == "e3482b0123456789abcdef0123456789abcdef01"
    assert "big.py" not in [f.relative_path for f in reader.list_files()]

    assert len(reader.read_file("a.py")) == 80
    with pytest.raises(RepoAccessError) as exc_info:
        reader.read_file("b.py")
    assert exc_info.value.code == "SESSION_BYTE_LIMIT_EXCEEDED"


def test_secret_redactor_patterns_and_fail_closed():
    sample = (
        "AWS=AKIAIOSFODNN7EXAMPLE\n"
        "GEMINI=AIzaSyD-1234567890abcdefghijklmnopqrstuvw\n"
        "GH=ghp_1234567890abcdefghijklmnop123456\n"
        "AUTH=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\n"
        "DB=postgresql://admin:SuperSecretPass99@db.local:5432/nexus\n"
        "password = \"my_super_secret_pw\"\n"
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----\n"
    )
    res = secret_redactor.redact(sample)
    assert res.redacted_count >= 6
    for leaked in (
        "AKIAIOSFODNN7EXAMPLE",
        "AIzaSyD-1234567890abcdefghijklmnopqrstuvw",
        "ghp_1234567890abcdefghijklmnop123456",
        "SuperSecretPass99",
        "my_super_secret_pw",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
    ):
        assert leaked not in res.text
    assert REDACTED_TOKEN in res.text

    # Fail-closed on invalid input; exception never leaks secret payload
    with pytest.raises(RedactionError) as exc_info:
        secret_redactor.redact(None)  # type: ignore[arg-type]
    assert "SuperSecret" not in str(exc_info.value)


def test_privacy_modes_and_durable_consent_gate(tmp_path):
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'privacy_v061.db'}"
    eng = create_async_engine(db_url, echo=False, poolclass=NullPool)
    factory = async_sessionmaker(bind=eng, class_=AsyncSession, expire_on_commit=False)

    u1 = str(uuid.uuid4())
    repo_dir = tmp_path / "proj"
    repo_dir.mkdir()

    async def _run():
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with factory() as db:
            db.add(User(id=u1, display_name="Owner"))
            proj = EngineeringProject(
                user_id=u1,
                name="P1",
                root_path=str(repo_dir),
                cloud_ai_enabled=False,
            )
            db.add(proj)
            await db.flush()
            sess = AuditSession(
                project_id=proj.id,
                user_id=u1,
                analysis_mode="deterministic_local",
                selected_agents_json=[],
                dedup_key="abc123",
                agent_statuses_json={},
                summary_json={},
            )
            db.add(sess)
            await db.commit()

            cloud_calls = []
            local_calls = []

            async def mock_cloud(provider, text, model):
                # Verify consent record is ALREADY committed in DB before cloud call fires
                recs = (await db.execute(select(AuditConsentRecord).where(AuditConsentRecord.session_id == sess.id))).scalars().all()
                assert len(recs) >= 1
                cloud_calls.append((provider, text, model))
                return {"ok": True}

            async def mock_local(endpoint, text):
                local_calls.append((endpoint, text))
                return {"ok": True}

            gate = AegisPrivacyGate(local_ai_endpoint=None)
            secret_text = "GEMINI_API_KEY=AIzaSyD-1234567890abcdefghijklmnopqrstuvw"

            # 1. deterministic_local -> 0 network calls
            r1 = await gate.execute_analysis_call(
                mode=AnalysisMode.DETERMINISTIC_LOCAL,
                project=proj,
                session_id=sess.id,
                user_id=u1,
                raw_excerpt=secret_text,
                db=db,
                cloud_ai_transport=mock_cloud,
            )
            assert r1["network_called"] is False
            assert len(cloud_calls) == 0

            # 2. local_ai unconfigured -> fails closed, never falls back to cloud
            with pytest.raises(PrivacyPolicyError) as exc_info:
                await gate.execute_analysis_call(
                    mode=AnalysisMode.LOCAL_AI,
                    project=proj,
                    session_id=sess.id,
                    user_id=u1,
                    raw_excerpt=secret_text,
                    db=db,
                    cloud_ai_transport=mock_cloud,
                )
            assert exc_info.value.code == "LOCAL_AI_UNAVAILABLE"
            assert len(cloud_calls) == 0

            # 3. local_ai configured -> calls local endpoint only with redacted text
            local_gate = AegisPrivacyGate(local_ai_endpoint="http://127.0.0.1:11434")
            await local_gate.execute_analysis_call(
                mode=AnalysisMode.LOCAL_AI,
                project=proj,
                session_id=sess.id,
                user_id=u1,
                raw_excerpt=secret_text,
                db=db,
                local_ai_transport=mock_local,
                cloud_ai_transport=mock_cloud,
            )
            assert len(local_calls) == 1
            assert "AIzaSyD" not in local_calls[0][1]
            assert len(cloud_calls) == 0

            # 4. opt_in_cloud_ai denied when project.cloud_ai_enabled is False
            with pytest.raises(PrivacyPolicyError) as exc_info:
                await gate.execute_analysis_call(
                    mode=AnalysisMode.OPT_IN_CLOUD_AI,
                    project=proj,
                    session_id=sess.id,
                    user_id=u1,
                    raw_excerpt=secret_text,
                    db=db,
                    consent=CloudConsentRequest(cloud_ai_consent=True, provider="gemini"),
                    cloud_ai_transport=mock_cloud,
                )
            assert exc_info.value.code == "CLOUD_AI_DISABLED_FOR_PROJECT"
            assert len(cloud_calls) == 0

            # 5. Enable project cloud AI, still denied without per-audit consent
            proj.cloud_ai_enabled = True
            await db.commit()
            with pytest.raises(PrivacyPolicyError) as exc_info:
                await gate.execute_analysis_call(
                    mode=AnalysisMode.OPT_IN_CLOUD_AI,
                    project=proj,
                    session_id=sess.id,
                    user_id=u1,
                    raw_excerpt=secret_text,
                    db=db,
                    consent=CloudConsentRequest(cloud_ai_consent=False, provider="gemini"),
                    cloud_ai_transport=mock_cloud,
                )
            assert exc_info.value.code == "CLOUD_CONSENT_REQUIRED"
            assert len(cloud_calls) == 0

            # 6. Dual consent granted -> persists consent BEFORE cloud call and sends redacted data only
            res = await gate.execute_analysis_call(
                mode=AnalysisMode.OPT_IN_CLOUD_AI,
                project=proj,
                session_id=sess.id,
                user_id=u1,
                raw_excerpt=secret_text,
                db=db,
                consent=CloudConsentRequest(cloud_ai_consent=True, provider="gemini", model="gemini-2.5-flash"),
                cloud_ai_transport=mock_cloud,
            )
            assert len(cloud_calls) == 1
            assert "AIzaSyD" not in cloud_calls[0][1]
            assert REDACTED_TOKEN in cloud_calls[0][1]
            assert res["consent_record_id"]

            # 7. Revoking project cloud enablement blocks future cloud calls
            proj.cloud_ai_enabled = False
            await db.commit()
            with pytest.raises(PrivacyPolicyError) as exc_info:
                await gate.execute_analysis_call(
                    mode=AnalysisMode.OPT_IN_CLOUD_AI,
                    project=proj,
                    session_id=sess.id,
                    user_id=u1,
                    raw_excerpt=secret_text,
                    db=db,
                    consent=CloudConsentRequest(cloud_ai_consent=True, provider="gemini"),
                    cloud_ai_transport=mock_cloud,
                )
            assert exc_info.value.code == "CLOUD_AI_DISABLED_FOR_PROJECT"
            assert len(cloud_calls) == 1

            # 8. Consent persistence failure aborts cloud transmission
            proj.cloud_ai_enabled = True
            await db.commit()
            orig_commit = db.commit

            async def _failing_commit():
                raise RuntimeError("simulated DB failure")

            db.commit = _failing_commit  # type: ignore[method-assign]
            try:
                with pytest.raises(PrivacyPolicyError) as exc_info:
                    await gate.execute_analysis_call(
                        mode=AnalysisMode.OPT_IN_CLOUD_AI,
                        project=proj,
                        session_id=sess.id,
                        user_id=u1,
                        raw_excerpt=secret_text,
                        db=db,
                        consent=CloudConsentRequest(cloud_ai_consent=True, provider="gemini"),
                        cloud_ai_transport=mock_cloud,
                    )
                assert exc_info.value.code == "CONSENT_PERSISTENCE_FAILED"
                assert len(cloud_calls) == 1
            finally:
                db.commit = orig_commit  # type: ignore[method-assign]

    try:
        asyncio.run(_run())
    finally:
        asyncio.run(eng.dispose())


def test_bridge_capability_token_verification_and_replay_protection():
    secret = "test-bridge-signing-secret"
    verifier = BridgeTokenVerifier(secret)

    tok = mint_bridge_capability_token(
        signing_secret=secret,
        user_id="u1",
        project_id="proj-1",
        root_path="/Users/dev/app",
        allowed_operations=("list_files", "read_file"),
        ttl_seconds=60,
    )
    claims = verifier.verify(tok, expected_project_id="proj-1", operation="read_file", consume_replay_nonce=True)
    assert claims.project_id == "proj-1"
    assert claims.read_only is True

    # Replay rejected
    with pytest.raises(BridgeAuthError) as exc_info:
        verifier.verify(tok, expected_project_id="proj-1", operation="read_file", consume_replay_nonce=True)
    assert exc_info.value.code == "TOKEN_REPLAYED"

    # Unsupported RPC operation rejected
    with pytest.raises(BridgeAuthError) as exc_info:
        verifier.verify(tok, expected_project_id="proj-1", operation="write_file")
    assert exc_info.value.code == "UNSUPPORTED_RPC_OPERATION"

    # Wrong project rejected
    with pytest.raises(BridgeAuthError) as exc_info:
        verifier.verify(tok, expected_project_id="proj-2", operation="read_file")
    assert exc_info.value.code == "PROJECT_SCOPE_MISMATCH"

    # Expired token rejected
    expired = mint_bridge_capability_token(
        signing_secret=secret,
        user_id="u1",
        project_id="proj-1",
        root_path="/Users/dev/app",
        ttl_seconds=-5,
    )
    with pytest.raises(BridgeAuthError) as exc_info:
        verifier.verify(expired, expected_project_id="proj-1", operation="read_file")
    assert exc_info.value.code == "TOKEN_EXPIRED"

    # Wrong audience rejected
    wrong_aud = mint_bridge_capability_token(
        signing_secret=secret,
        user_id="u1",
        project_id="proj-1",
        root_path="/Users/dev/app",
        audience="other-service",
    )
    with pytest.raises(BridgeAuthError) as exc_info:
        verifier.verify(wrong_aud, expected_project_id="proj-1", operation="read_file")
    assert exc_info.value.code == "INVALID_TOKEN_AUDIENCE"


def test_aegis_projects_crud_and_owner_isolation(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "app_env", "test")
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'aegis_v061.db'}"
    eng = create_async_engine(db_url, echo=False, poolclass=NullPool)
    factory = async_sessionmaker(bind=eng, class_=AsyncSession, expire_on_commit=False)

    u1, d1 = str(uuid.uuid4()), str(uuid.uuid4())
    u2, d2 = str(uuid.uuid4()), str(uuid.uuid4())
    p1 = AuthenticatedPrincipal(user_id=u1, device_id=d1, auth_method="test")
    p2 = AuthenticatedPrincipal(user_id=u2, device_id=d2, auth_method="test")
    active = {"principal": p1}

    async def _init():
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with factory() as db:
            db.add_all([
                User(id=u1, display_name="User 1"),
                Device(id=d1, user_id=u1, name="D1", platform="test"),
                User(id=u2, display_name="User 2"),
                Device(id=d2, user_id=u2, name="D2", platform="test"),
            ])
            await db.commit()

    asyncio.run(_init())

    async def _override_db():
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_principal] = lambda: active["principal"]

    repo_dir = tmp_path / "my_project"
    repo_dir.mkdir()
    try:
        client = TestClient(app)

        bad = client.post("/api/v1/aegis/projects", json={"name": "Root", "root_path": "/"})
        assert bad.status_code == 400
        assert bad.json()["detail"]["code"] == "FORBIDDEN_PROJECT_ROOT"

        created = client.post("/api/v1/aegis/projects", json={"name": "Nexus Repo", "root_path": str(repo_dir)})
        assert created.status_code == 201
        proj_id = created.json()["project_id"]
        assert created.json()["default_analysis_mode"] == "deterministic_local"
        assert created.json()["cloud_ai_enabled"] is False

        # Cross-user IDOR returns 404
        active["principal"] = p2
        assert client.get(f"/api/v1/aegis/projects/{proj_id}").status_code == 404
        assert client.patch(f"/api/v1/aegis/projects/{proj_id}", json={"name": "Hijacked"}).status_code == 404
        assert client.delete(f"/api/v1/aegis/projects/{proj_id}").status_code == 404
        assert client.get("/api/v1/aegis/projects").json() == []

        active["principal"] = p1
        assert client.delete(f"/api/v1/aegis/projects/{proj_id}").status_code == 204
    finally:
        app.dependency_overrides.clear()
        asyncio.run(eng.dispose())
