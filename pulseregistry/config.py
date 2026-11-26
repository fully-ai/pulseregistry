"""Configuration and environment settings for PulseRegistry."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Settings:
    """Runtime settings loaded from environment variables or explicit overrides."""

    db_path: Path
    blob_dir: Path
    api_token: str
    rate_limit: int
    rate_window_seconds: int
    seed_demo: bool
    host: str
    port: int
    max_blob_size_bytes: int = 50 * 1024 * 1024  # 50 MB default max artifact payload

    @classmethod
    def from_env(cls) -> "Settings":
        base_dir = Path(os.environ.get("PULSEREGISTRY_DATA_DIR", "./data")).resolve()
        db_path = Path(
            os.environ.get("PULSEREGISTRY_DB_PATH", str(base_dir / "pulseregistry.db"))
        ).resolve()
        blob_dir = Path(
            os.environ.get("PULSEREGISTRY_BLOB_DIR", str(base_dir / "blobs"))
        ).resolve()
        api_token = os.environ.get("PULSEREGISTRY_API_TOKEN", "").strip()
        rate_limit = int(os.environ.get("PULSEREGISTRY_RATE_LIMIT", "180"))
        rate_window_seconds = int(os.environ.get("PULSEREGISTRY_RATE_WINDOW", "60"))
        seed_raw = os.environ.get("PULSEREGISTRY_SEED_DEMO", "true").strip().lower()
        seed_demo = seed_raw in {"1", "true", "yes", "on"}
        host = os.environ.get("PULSEREGISTRY_HOST", "0.0.0.0")
        port = int(os.environ.get("PULSEREGISTRY_PORT", "8090"))
        return cls(
            db_path=db_path,
            blob_dir=blob_dir,
            api_token=api_token,
            rate_limit=rate_limit,
            rate_window_seconds=rate_window_seconds,
            seed_demo=seed_demo,
            host=host,
            port=port,
        )
