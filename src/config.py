"""
config.py — all configuration loaded from environment variables.

Identical in local and Lambda execution: Lambda just sets env vars at deploy time.
Call load_settings() once at startup and pass the Settings object everywhere.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    # Semgrep
    semgrep_token: str
    semgrep_deployment_slug: str
    semgrep_base_url: str = "https://semgrep.dev/api/v1"
    semgrep_page_size: int = 100

    # Vanta
    vanta_client_id: str = ""
    vanta_client_secret: str = ""
    vanta_source_id: str = ""
    vanta_base_url: str = "https://api.vanta.com/v1"

    # Filtering
    severity_threshold: frozenset[str] = field(
        default_factory=lambda: frozenset({"critical", "high"})
    )
    min_confidence: frozenset[str] = field(
        default_factory=lambda: frozenset({"high"})
    )

    # Preflight guard: abort sync if new payload is this fraction smaller than current count.
    # E.g. 0.70 means abort if new count < 70% of current Vanta count.
    preflight_min_ratio: float = 0.70
    # Do not apply the guard until Vanta has at least this many records (avoids false alarms on first run).
    preflight_min_records: int = 10


def load_settings() -> Settings:
    """Load settings from environment. Raises ValueError for missing required vars."""

    def _require(key: str) -> str:
        val = os.environ.get(key, "").strip()
        if not val:
            raise ValueError(f"Required environment variable {key!r} is not set.")
        return val

    def _optional(key: str, default: str = "") -> str:
        return os.environ.get(key, default).strip()

    raw_severity = _optional("SEVERITY_THRESHOLD", "critical,high")
    raw_confidence = _optional("MIN_CONFIDENCE", "high")

    return Settings(
        semgrep_token=_require("SEMGREP_APP_TOKEN"),
        semgrep_deployment_slug=_require("SEMGREP_DEPLOYMENT_SLUG"),
        vanta_client_id=_require("VANTA_CLIENT_ID"),
        vanta_client_secret=_require("VANTA_CLIENT_SECRET"),
        vanta_source_id=_require("VANTA_SOURCE_ID"),
        severity_threshold=frozenset(s.strip() for s in raw_severity.split(",") if s.strip()),
        min_confidence=frozenset(s.strip() for s in raw_confidence.split(",") if s.strip()),
    )
