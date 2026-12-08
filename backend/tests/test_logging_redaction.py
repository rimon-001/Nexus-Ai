import io
import json
import logging

from app.core.config import settings
from app.core.logging import JsonLogFormatter, SecretRedactingFilter, redact_text


def test_secret_redaction_strips_env_secrets_and_auth_headers(monkeypatch):
    monkeypatch.setattr(settings, "nexus_api_key", "super-secret-nexus-key-123")
    monkeypatch.setattr(settings, "gemini_api_key", "AIzaSyTestSecretGeminiKey999")

    raw = (
        "Failed request X-NEXUS-KEY: super-secret-nexus-key-123 "
        "Authorization: Bearer tok_abcdef123456 "
        "gemini=AIzaSyTestSecretGeminiKey999 password=myPass123"
    )
    cleaned = redact_text(raw)

    assert "super-secret-nexus-key-123" not in cleaned
    assert "AIzaSyTestSecretGeminiKey999" not in cleaned
    assert "tok_abcdef123456" not in cleaned
    assert "myPass123" not in cleaned
    assert "[REDACTED]" in cleaned


def test_json_log_formatter_emits_structured_redacted_json(monkeypatch):
    monkeypatch.setattr(settings, "nexus_api_key", "live-key-987654")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonLogFormatter())
    handler.addFilter(SecretRedactingFilter())

    test_logger = logging.getLogger("nexus.test_redaction")
    test_logger.handlers.clear()
    test_logger.addHandler(handler)
    test_logger.setLevel(logging.INFO)
    test_logger.propagate = False

    test_logger.info(
        "auth check for key live-key-987654",
        extra={"method": "GET", "path": "/api/v1/ready", "status_code": 200},
    )
    parsed = json.loads(stream.getvalue().strip())
    assert parsed["level"] == "INFO"
    assert parsed["path"] == "/api/v1/ready"
    assert parsed["status_code"] == 200
    assert "live-key-987654" not in parsed["message"]
    assert "[REDACTED]" in parsed["message"]
