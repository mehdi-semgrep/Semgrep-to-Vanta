"""
handler.py — AWS Lambda entry point.

This is intentionally thin. All logic lives in sync.py.
Lambda just provides the trigger; the function doesn't use the event payload.

Deploy target:
  Runtime:  python3.12
  Handler:  src.handler.handler
  Memory:   256 MB
  Timeout:  300 s

Environment variables: see .env.example (set via Lambda console or Terraform).
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any

# In Lambda, dotenv is not installed — that's intentional, env vars come from the runtime.
# Locally, load_dotenv() is called before invoking handler() directly.

from .config import load_settings
from .sync import run_sync_cycle

# Configure logging once at cold-start. Lambda captures stdout.
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)-8s %(name)s  %(message)s",
)
log = logging.getLogger(__name__)

# Cache settings across warm invocations.
_settings = None


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """Lambda entry point. Triggered by EventBridge cron."""
    global _settings
    try:
        if _settings is None:
            _settings = load_settings()
        summary = run_sync_cycle(_settings)
        return {"statusCode": 200, "body": json.dumps(summary)}
    except Exception as exc:
        log.exception("Sync cycle failed: %s", exc)
        return {"statusCode": 500, "body": json.dumps({"error": str(exc)})}
