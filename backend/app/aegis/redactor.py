"""Mandatory pattern-based secret redaction gate for Aegis.

IMPORTANT LIMITATION:
Pattern-based secret redaction is strictly best-effort and CANNOT guarantee
detection of every possible secret, custom token format, or obfuscated credential.
Aegis treats redaction as defense-in-depth alongside file denylists and local-first
defaults, and fails closed if redaction encounters an error.
"""
from dataclasses import dataclass
import re

REDACTED_TOKEN = "[REDACTED_SECRET]"


class RedactionError(RuntimeError):
    """Raised when secret redaction fails; never includes raw input text."""

    def __init__(self, code: str = "REDACTION_FAILED") -> None:
        self.code = code
        super().__init__("Secret redaction failed; raw content withheld.")


_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
    ),
    ("base64_pem_header", re.compile(r"\bLS0tLS1CRUdJTi[A-Za-z0-9+/=]{16,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("bearer_header", re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._\-]{16,}")),
    (
        "db_url_credentials",
        re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:)([^@\s/]+)(@)"),
    ),
    (
        "secret_assignment",
        re.compile(
            r"(?i)(\b(?:api_key|apikey|secret_key|access_token|auth_token|private_key|password|passwd|nexus_api_key|gemini_api_key|client_secret)\b\s*[:=]\s*['\"]?)([^\s'\",;]{8,})(['\"]?)"
        ),
    ),
)


@dataclass(frozen=True)
class RedactionResult:
    text: str
    redacted_count: int
    matched_rules: tuple[str, ...]


class SecretRedactor:
    """Fail-closed best-effort secret redaction gate."""

    def redact(self, text: str, *, max_length: int | None = None) -> RedactionResult:
        if text == "":
            return RedactionResult(text="", redacted_count=0, matched_rules=())
        if not isinstance(text, str):
            raise RedactionError("REDACTION_INVALID_INPUT")

        try:
            current = text
            total_redactions = 0
            matched: list[str] = []

            for rule_name, pattern in _SECRET_PATTERNS:
                if rule_name == "bearer_header":
                    current, n = pattern.subn(rf"\1{REDACTED_TOKEN}", current)
                elif rule_name in ("db_url_credentials", "secret_assignment"):
                    current, n = pattern.subn(rf"\1{REDACTED_TOKEN}\3", current)
                else:
                    current, n = pattern.subn(REDACTED_TOKEN, current)
                if n > 0:
                    total_redactions += n
                    matched.append(rule_name)

            if max_length is not None and len(current) > max_length:
                current = current[: max(0, max_length - 3)] + "..."

            return RedactionResult(
                text=current,
                redacted_count=total_redactions,
                matched_rules=tuple(matched),
            )
        except RedactionError:
            raise
        except Exception as exc:
            # Fail closed; never re-expose input text in exception details
            raise RedactionError("REDACTION_ENGINE_ERROR") from None


secret_redactor = SecretRedactor()
