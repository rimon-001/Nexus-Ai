from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"


class Settings(BaseSettings):
    nexus_api_key: str = ""
    app_name: str = "NEXUS AI"
    app_env: str = "development"
    database_url: str = "sqlite+aiosqlite:///./nexus_dev.db"
    workspace_root: str = "../workspace/sandbox"
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-2.5-flash"
    cors_allowed_origins: str = (
        "http://localhost:3000,http://127.0.0.1:3000,"
        "http://localhost:8080,http://127.0.0.1:8080"
    )
    allow_insecure_test_auth: bool = False

    model_config = SettingsConfigDict(
        env_file=str(_ENV_FILE),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origins_list(self) -> list[str]:
        origins = [o.strip() for o in self.cors_allowed_origins.split(",") if o.strip()]
        return [o for o in origins if o != "*"]

    @property
    def is_test_auth_bypass_enabled(self) -> bool:
        return self.app_env.strip().lower() == "test" and self.allow_insecure_test_auth


settings = Settings()
