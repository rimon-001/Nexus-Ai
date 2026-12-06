from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "NEXUS AI"
    app_env: str = "development"
    database_url: str = "sqlite+aiosqlite:///./nexus_dev.db"
    workspace_root: str = "../workspace/sandbox"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")


settings = Settings()
