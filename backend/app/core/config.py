from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    nexus_api_key: str = ""
    app_name: str = "NEXUS AI"
    app_env: str = "development"
    database_url: str = "sqlite+aiosqlite:///./nexus_dev.db"
    workspace_root: str = "../workspace/sandbox"
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-2.5-flash"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")


settings = Settings()
