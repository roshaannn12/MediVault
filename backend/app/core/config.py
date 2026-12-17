from pathlib import Path
import secrets
from typing import List, Literal, Optional
from urllib.parse import urlencode, urlparse
from pydantic import PrivateAttr, computed_field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL

# Locate the root .env file from backend/app/core/config.py
ROOT_DIR = Path(__file__).resolve().parents[3]
ENV_FILE = ROOT_DIR / ".env"


class Settings(BaseSettings):
    PROJECT_NAME: str = "MediVault API"
    PROJECT_DESCRIPTION: str = "Unified Medical Records Platform"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"

    ENVIRONMENT: Literal["development", "test", "staging", "production"] = "development"

    # PostgreSQL Database Credentials
    POSTGRES_DB: str
    POSTGRES_USER: str
    POSTGRES_PASSWORD: str
    POSTGRES_HOST: str = "127.0.0.1"
    POSTGRES_PORT: int = 5432

    # CORS allowed origins
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    # Frontend & Verification / Password Reset URL Settings
    FRONTEND_URL: str = "http://localhost:5173"
    EMAIL_VERIFICATION_PATH: str = "/verify-email"
    PASSWORD_RESET_PATH: str = "/reset-password"

    # Email Service Settings
    EMAIL_BACKEND: Literal["local", "provider"] = "local"
    EMAIL_FROM: str = "no-reply@medivault.local"
    EMAIL_DEV_CAPTURE_ENABLED: bool = True

    # Authentication & Security Settings (Batch 2)
    PASSWORD_MIN_LENGTH: int = 12
    PASSWORD_MAX_LENGTH: int = 128
    ARGON2_TIME_COST: int = 3
    ARGON2_MEMORY_COST: int = 65536
    ARGON2_PARALLELISM: int = 4
    EMAIL_VERIFICATION_TOKEN_EXPIRE_HOURS: int = 24
    RESEND_VERIFICATION_RATE_LIMIT_MAX_REQUESTS: int = 3
    RESEND_VERIFICATION_RATE_LIMIT_WINDOW_SECONDS: int = 900

    # JWT, Session, Cookie & CSRF Settings (Batch 3)
    JWT_SECRET_KEY: Optional[str] = None
    JWT_ALGORITHM: Literal["HS256"] = "HS256"
    JWT_ISSUER: str = "medivault-api"
    JWT_AUDIENCE: str = "medivault-web"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    SESSION_LIFETIME_DAYS: int = 30

    LOGIN_RATE_LIMIT_MAX_ATTEMPTS: int = 5
    LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = 300

    # Password Reset & Change Settings (Batch 5)
    PASSWORD_RESET_TOKEN_EXPIRE_MINUTES: int = 30
    FORGOT_PASSWORD_RATE_LIMIT_MAX_REQUESTS: int = 3
    FORGOT_PASSWORD_RATE_LIMIT_WINDOW_SECONDS: int = 900
    RESET_PASSWORD_RATE_LIMIT_MAX_ATTEMPTS: int = 10
    RESET_PASSWORD_RATE_LIMIT_WINDOW_SECONDS: int = 900
    CHANGE_PASSWORD_RATE_LIMIT_MAX_ATTEMPTS: int = 5
    CHANGE_PASSWORD_RATE_LIMIT_WINDOW_SECONDS: int = 900

    CSRF_SECRET_KEY: Optional[str] = None
    CSRF_TOKEN_EXPIRE_SECONDS: int = 43200  # 12 hours
    CSRF_HEADER_NAME: str = "X-CSRF-Token"

    ACCESS_COOKIE_NAME: str = "mv_access_token"
    REFRESH_COOKIE_NAME: str = "mv_refresh_token"
    CSRF_COOKIE_NAME: str = "mv_csrf_token"
    ACCESS_COOKIE_PATH: str = "/api/v1"
    REFRESH_COOKIE_PATH: str = "/api/v1/auth"
    CSRF_COOKIE_PATH: str = "/"
    COOKIE_SECURE: Optional[bool] = None
    COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"

    _ephemeral_jwt_secret: str = PrivateAttr(default_factory=lambda: secrets.token_urlsafe(48))
    _ephemeral_csrf_secret: str = PrivateAttr(default_factory=lambda: secrets.token_urlsafe(48))

    @computed_field
    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT == "production"

    @property
    def effective_jwt_secret(self) -> str:
        return self.JWT_SECRET_KEY if self.JWT_SECRET_KEY else self._ephemeral_jwt_secret

    @property
    def effective_csrf_secret(self) -> str:
        return self.CSRF_SECRET_KEY if self.CSRF_SECRET_KEY else self._ephemeral_csrf_secret

    @computed_field
    @property
    def cookie_secure(self) -> bool:
        if self.COOKIE_SECURE is not None:
            return self.COOKIE_SECURE
        return self.ENVIRONMENT in ("production", "staging")

    @computed_field
    @property
    def allowed_origins(self) -> set[str]:
        origins = {o.rstrip("/") for o in self.CORS_ORIGINS if o}
        parsed = urlparse(self.FRONTEND_URL)
        if parsed.scheme and parsed.netloc:
            origins.add(f"{parsed.scheme}://{parsed.netloc}")
        return origins

    @computed_field
    @property
    def SQLALCHEMY_DATABASE_URI(self) -> str:
        url = URL.create(
            drivername="postgresql+psycopg",
            username=self.POSTGRES_USER,
            password=self.POSTGRES_PASSWORD,
            host=self.POSTGRES_HOST,
            port=self.POSTGRES_PORT,
            database=self.POSTGRES_DB,
        )
        return url.render_as_string(hide_password=False)

    @model_validator(mode="after")
    def validate_production_safety(self) -> "Settings":
        if self.ENVIRONMENT == "production":
            if self.EMAIL_BACKEND == "local" or self.EMAIL_DEV_CAPTURE_ENABLED:
                raise ValueError(
                    "Development email backend and local token capture must be disabled in production."
                )
            if not self.JWT_SECRET_KEY or len(self.JWT_SECRET_KEY) < 32:
                raise ValueError(
                    "JWT_SECRET_KEY must be configured with at least 32 characters in production."
                )
            if not self.CSRF_SECRET_KEY or len(self.CSRF_SECRET_KEY) < 32:
                raise ValueError(
                    "CSRF_SECRET_KEY must be configured with at least 32 characters in production."
                )
            if self.JWT_SECRET_KEY == self.CSRF_SECRET_KEY:
                raise ValueError(
                    "JWT_SECRET_KEY and CSRF_SECRET_KEY must be distinct in production."
                )
            if self.COOKIE_SECURE is False:
                raise ValueError("COOKIE_SECURE cannot be disabled in production.")
        return self

    def build_verification_url(self, raw_token: str) -> str:
        base = self.FRONTEND_URL.rstrip("/")
        path = "/" + self.EMAIL_VERIFICATION_PATH.lstrip("/")
        query = urlencode({"token": raw_token})
        return f"{base}{path}?{query}"

    def build_password_reset_url(self, raw_token: str) -> str:
        base = self.FRONTEND_URL.rstrip("/")
        path = "/" + self.PASSWORD_RESET_PATH.lstrip("/")
        query = urlencode({"token": raw_token})
        return f"{base}{path}?{query}"

    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE) if ENV_FILE.exists() else ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
