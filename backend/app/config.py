from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "AEGIS Security Gateway"
    app_env: str = "development"
    database_path: str = "./data/aegis.db"
    allowed_origins: str = "http://localhost:5173,https://aegis-frontend-tau-ruby.vercel.app"
    mcp_api_key: str = ""
    mcp_service_actor: str = "kavach-mcp"
    session_secret: str = ""
    session_cookie_name: str = "kavach_session"
    session_max_age_seconds: int = 28800
    session_cookie_secure: bool = False


    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @property
    def cors_origins(self) -> list[str]:
        return [x.strip() for x in self.allowed_origins.split(",") if x.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
