from functools import lru_cache
from pathlib import Path

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_BACKEND_ENV_PATH = Path(__file__).resolve().parents[2] / ".env"


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=(str(_BACKEND_ENV_PATH), ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "AI Scam Shield"
    app_env: str = "development"
    log_level: str = "INFO"
    cors_allow_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Security & Hashing
    content_hmac_secret: str = "dev-insecure-hmac-secret-change-in-production"  # noqa: S105

    # Limits
    trusted_proxies: str = ""
    guest_rate_limit_per_hour: int = 5
    auth_rate_limit_per_hour: int = 60
    max_text_length: int = 5000
    min_text_length: int = 10
    max_request_body_bytes: int = 65536

    @property
    def trusted_proxies_set(self) -> set[str]:
        return {p.strip() for p in self.trusted_proxies.split(",") if p.strip()}

    @model_validator(mode="after")
    def _validate_security_settings(self) -> "Settings":
        if "*" in self.cors_origins_list:
            raise ValueError("Wildcard '*' in CORS_ALLOW_ORIGINS is not allowed with credentialed requests.")
        if self.app_env.lower() == "production":
            if (
                len(self.content_hmac_secret) < 32
                or self.content_hmac_secret.startswith("dev-")
                or self.content_hmac_secret.startswith("change-me")
            ):
                raise ValueError("CONTENT_HMAC_SECRET must be a strong 32+ char secret in production.")
        return self

    # Providers (backend only)
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"
    llm_timeout_seconds: int = 20

    safe_browsing_api_key: str = ""
    urlhaus_auth_key: str = ""
    reputation_timeout_seconds: int = 5
    rdap_timeout_seconds: int = 5
    enable_isolated_fetch: bool = False

    # Supabase & DB
    supabase_url: str = ""
    supabase_anon_key: str = ""
    supabase_jwt_aud: str = "authenticated"
    database_url: str = "sqlite+aiosqlite:///./scam_shield.db"

    # Retention & Cache
    default_retention_days: int = 90
    cache_ttl_seconds: int = 600

    # Versions
    scoring_version: str = "s1.1"
    rules_version: str = "r1.0"
    prompt_version: str = "p1.0"

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.cors_allow_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
