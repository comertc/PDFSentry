from dataclasses import dataclass
from functools import lru_cache
import os
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    database_url: str = os.getenv(
        "DATABASE_URL", "postgresql+psycopg://pdfsentry:change-me@postgres:5432/pdfsentry"
    )
    jwt_secret: str = os.getenv("JWT_SECRET", "development-only-secret-change-me-32-chars")
    jwt_expire_minutes: int = int(os.getenv("JWT_EXPIRE_MINUTES", "30"))
    cors_origins: tuple[str, ...] = tuple(
        item.strip()
        for item in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",")
        if item.strip()
    )
    max_upload_bytes: int = int(os.getenv("MAX_UPLOAD_BYTES", str(15 * 1024 * 1024)))
    quarantine_dir: Path = Path(os.getenv("QUARANTINE_DIR", "/data/quarantine"))
    analysis_dir: Path = Path(os.getenv("ANALYSIS_DIR", "/data/analysis"))
    clamav_host: str = os.getenv("CLAMAV_HOST", "clamav")
    clamav_port: int = int(os.getenv("CLAMAV_PORT", "3310"))
    clamav_timeout_seconds: float = float(os.getenv("CLAMAV_TIMEOUT_SECONDS", "30"))
    analysis_timeout_seconds: int = int(os.getenv("ANALYSIS_TIMEOUT_SECONDS", "45"))
    max_job_attempts: int = int(os.getenv("MAX_JOB_ATTEMPTS", "3"))
    worker_poll_seconds: float = float(os.getenv("WORKER_POLL_SECONDS", "2"))


@lru_cache
def get_settings() -> Settings:
    return Settings()

