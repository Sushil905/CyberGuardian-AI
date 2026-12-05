from functools import lru_cache

from pydantic import EmailStr, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", env_ignore_empty=True, extra="ignore"
    )

    app_name: str = "CyberGuardian AI API"
    api_v1_prefix: str = "/api/v1"
    database_url: str = "mysql+pymysql://cyberguardian:replace-with-local-db-password@127.0.0.1:3306/prjects?charset=utf8mb4"
    redis_url: str | None = None
    jwt_secret_key: SecretStr = SecretStr("")
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 7
    alert_risk_threshold: int = 60
    upload_max_bytes: int = 10 * 1024 * 1024
    upload_max_records: int = 10_000
    log_bulk_max_records: int = 500
    log_max_json_bytes: int = 16 * 1024
    brute_force_window_minutes: int = 10
    brute_force_threshold: int = 5
    port_scan_window_minutes: int = 5
    port_scan_threshold: int = 20
    suspicious_login_window_minutes: int = 10
    suspicious_login_threshold: int = 3
    detection_context_max_logs: int = 1000
    ai_provider: str = "ollama"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = ""
    ai_request_timeout_seconds: float = 30.0
    ai_output_tokens: int = 1024
    cors_origins: list[str] = ["http://localhost:5173"]
    bootstrap_admin_email: EmailStr | None = None
    bootstrap_admin_password: SecretStr | None = None
    public_registration_enabled: bool = False

    @field_validator("access_token_expire_minutes")
    @classmethod
    def validate_token_expiry(cls, value: int) -> int:
        if value < 1:
            raise ValueError("access token expiry must be at least one minute")
        return value

    @field_validator("refresh_token_expire_days")
    @classmethod
    def validate_refresh_expiry(cls, value: int) -> int:
        if value < 1:
            raise ValueError("refresh token expiry must be at least one day")
        return value

    @field_validator("jwt_algorithm")
    @classmethod
    def validate_jwt_algorithm(cls, value: str) -> str:
        if value not in {"HS256", "HS384", "HS512"}:
            raise ValueError("JWT_ALGORITHM must be one of HS256, HS384, or HS512")
        return value

    @field_validator("alert_risk_threshold")
    @classmethod
    def validate_alert_threshold(cls, value: int) -> int:
        if not 0 <= value <= 100:
            raise ValueError("alert risk threshold must be between 0 and 100")
        return value

    @field_validator(
        "upload_max_bytes", "upload_max_records", "log_bulk_max_records", "log_max_json_bytes"
    )
    @classmethod
    def validate_upload_limits(cls, value: int) -> int:
        if value < 1:
            raise ValueError("upload limits must be positive")
        return value

    @field_validator("log_bulk_max_records")
    @classmethod
    def validate_log_bulk_max_records(cls, value: int) -> int:
        if not 1 <= value <= 10_000:
            raise ValueError("LOG_BULK_MAX_RECORDS must be between 1 and 10000")
        return value

    @field_validator(
        "brute_force_window_minutes",
        "port_scan_window_minutes",
        "suspicious_login_window_minutes",
    )
    @classmethod
    def validate_detection_windows(cls, value: int) -> int:
        if not 1 <= value <= 1440:
            raise ValueError("detection windows must be between 1 and 1440 minutes")
        return value

    @field_validator(
        "brute_force_threshold",
        "port_scan_threshold",
        "suspicious_login_threshold",
    )
    @classmethod
    def validate_detection_thresholds(cls, value: int) -> int:
        if not 1 <= value <= 10_000:
            raise ValueError("detection thresholds must be between 1 and 10000")
        return value

    @field_validator("detection_context_max_logs")
    @classmethod
    def validate_detection_context_limit(cls, value: int) -> int:
        if not 100 <= value <= 10_000:
            raise ValueError("DETECTION_CONTEXT_MAX_LOGS must be between 100 and 10000")
        return value

    @field_validator("ai_provider")
    @classmethod
    def validate_ai_provider(cls, value: str) -> str:
        provider = value.strip().lower()
        if provider not in {"ollama"}:
            raise ValueError("AI_PROVIDER currently supports only 'ollama'")
        return provider

    @field_validator("ollama_base_url")
    @classmethod
    def validate_ollama_base_url(cls, value: str) -> str:
        url = value.strip().rstrip("/")
        if not url.startswith(("http://", "https://")):
            raise ValueError("OLLAMA_BASE_URL must be an http or https URL")
        return url

    @field_validator("ollama_model")
    @classmethod
    def normalize_ollama_model(cls, value: str) -> str:
        return value.strip()

    @field_validator("ai_request_timeout_seconds")
    @classmethod
    def validate_ai_request_timeout(cls, value: float) -> float:
        if not 1 <= value <= 120:
            raise ValueError("AI_REQUEST_TIMEOUT_SECONDS must be between 1 and 120")
        return value

    @field_validator("ai_output_tokens")
    @classmethod
    def validate_ai_output_tokens(cls, value: int) -> int:
        if not 128 <= value <= 2048:
            raise ValueError("AI_OUTPUT_TOKENS must be between 128 and 2048")
        return value

    @model_validator(mode="after")
    def validate_security_settings(self):
        secret = self.jwt_secret_key.get_secret_value()
        minimum_secret_bytes = {"HS256": 32, "HS384": 48, "HS512": 64}[self.jwt_algorithm]
        if len(secret.encode("utf-8")) < minimum_secret_bytes:
            raise ValueError(
                f"JWT_SECRET_KEY must contain at least {minimum_secret_bytes} bytes "
                f"for {self.jwt_algorithm}"
            )
        if bool(self.bootstrap_admin_email) != bool(self.bootstrap_admin_password):
            raise ValueError("Set both BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD")
        if (
            self.bootstrap_admin_password
            and len(self.bootstrap_admin_password.get_secret_value()) < 12
        ):
            raise ValueError("BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters")
        if (
            self.bootstrap_admin_password
            and len(self.bootstrap_admin_password.get_secret_value().encode("utf-8")) > 72
        ):
            raise ValueError("BOOTSTRAP_ADMIN_PASSWORD must be at most 72 UTF-8 bytes for bcrypt")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
