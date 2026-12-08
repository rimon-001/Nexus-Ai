from fastapi.testclient import TestClient

from app.core.config import Settings, settings
from app.db.session import get_db
from app.main import app


class _EmptyScalars:
    def all(self):
        return []


class _EmptyResult:
    def scalars(self):
        return _EmptyScalars()


class _FakeAsyncSession:
    async def execute(self, *_args, **_kwargs):
        return _EmptyResult()


async def _override_get_db():
    yield _FakeAsyncSession()


def test_health_endpoint_is_public_and_secret_free():
    client = TestClient(app)
    root_res = client.get("/health")
    assert root_res.status_code == 200
    assert root_res.json() == {"status": "ok"}

    v1_res = client.get("/api/v1/health")
    assert v1_res.status_code == 200
    assert v1_res.json()["status"] == "ok"


def test_missing_and_invalid_api_key_rejected_without_leaking_secrets(monkeypatch):
    secret = "super-secret-nexus-key-123"
    wrong = "wrong-supplied-key-999"
    monkeypatch.setattr(settings, "nexus_api_key", secret)
    monkeypatch.setattr(settings, "app_env", "development")
    monkeypatch.setattr(settings, "allow_insecure_test_auth", False)

    client = TestClient(app)
    for method, path, kwargs in [
        ("GET", "/api/v1/tools", {}),
        ("GET", "/api/v1/tasks", {}),
        ("POST", "/api/v1/vision/analyze", {"json": {"image_base64": "0123456789abcdef"}}),
    ]:
        missing_res = client.request(method, path, **kwargs)
        assert missing_res.status_code == 401
        assert secret not in missing_res.text

        bad_res = client.request(method, path, headers={"X-NEXUS-KEY": wrong}, **kwargs)
        assert bad_res.status_code == 401
        assert secret not in bad_res.text
        assert wrong not in bad_res.text


def test_empty_api_key_fails_closed_outside_explicit_test_mode(monkeypatch):
    monkeypatch.setattr(settings, "nexus_api_key", "")
    monkeypatch.setattr(settings, "app_env", "production")
    monkeypatch.setattr(settings, "allow_insecure_test_auth", True)

    client = TestClient(app)
    res = client.get("/api/v1/tools")
    assert res.status_code == 503
    assert res.json()["detail"]["code"] == "AUTH_NOT_CONFIGURED"


def test_explicit_isolated_test_bypass_only_works_when_app_env_is_test(monkeypatch):
    monkeypatch.setattr(settings, "nexus_api_key", "")
    monkeypatch.setattr(settings, "app_env", "test")
    monkeypatch.setattr(settings, "allow_insecure_test_auth", True)

    client = TestClient(app)
    res = client.get("/api/v1/tools")
    assert res.status_code == 200
    assert "tools" in res.json()


def test_valid_api_key_grants_access_to_tools_and_tasks(monkeypatch):
    secret = "valid-test-key-456"
    monkeypatch.setattr(settings, "nexus_api_key", secret)
    monkeypatch.setattr(settings, "app_env", "development")
    monkeypatch.setattr(settings, "allow_insecure_test_auth", False)

    app.dependency_overrides[get_db] = _override_get_db
    try:
        client = TestClient(app)
        tools_res = client.get("/api/v1/tools", headers={"X-NEXUS-KEY": secret})
        assert tools_res.status_code == 200
        assert isinstance(tools_res.json()["tools"], list)

        tasks_res = client.get("/api/v1/tasks", headers={"X-NEXUS-KEY": secret})
        assert tasks_res.status_code == 200
        assert tasks_res.json() == []
    finally:
        app.dependency_overrides.clear()


def test_settings_loads_api_key_from_dotenv_without_os_environ(tmp_path, monkeypatch):
    monkeypatch.delenv("NEXUS_API_KEY", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("NEXUS_API_KEY=from-dotenv-789\nCORS_ALLOWED_ORIGINS=*,http://localhost:5173\n", encoding="utf-8")

    loaded = Settings(_env_file=str(env_file))
    assert loaded.nexus_api_key == "from-dotenv-789"
    assert loaded.cors_origins_list == ["http://localhost:5173"]


def test_cors_blocks_unlisted_origins_and_never_allows_wildcard():
    client = TestClient(app)

    disallowed = client.options(
        "/health",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert disallowed.headers.get("access-control-allow-origin") is None

    allowed = client.options(
        "/health",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert allowed.headers.get("access-control-allow-credentials") != "true"


def test_insecure_test_auth_flag_is_ignored_outside_test_env(monkeypatch):
    monkeypatch.setattr(settings, "app_env", "production")
    monkeypatch.setattr(settings, "allow_insecure_test_auth", True)
    monkeypatch.setattr(settings, "nexus_api_key", "prod-secret-key")

    client = TestClient(app)
    resp = client.get("/api/v1/tools")
    assert resp.status_code == 401


def test_vision_rejects_oversized_base64_payload(monkeypatch):
    monkeypatch.setattr(settings, "app_env", "test")
    monkeypatch.setattr(settings, "nexus_api_key", "test-secret-key")

    client = TestClient(app)
    oversized = "A" * 6_000_001
    resp = client.post(
        "/api/v1/vision/analyze",
        headers={"X-NEXUS-KEY": "test-secret-key"},
        json={"image_base64": oversized, "prompt": "Describe this"},
    )
    assert resp.status_code == 422
