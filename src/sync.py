"""
sync.py — orchestrates one complete sync cycle.

This is the core business logic. It has no knowledge of how it was triggered
(cron, Lambda event, CLI). Call run_sync_cycle() from handler.py (Lambda)
or from the smoke test CLI.
"""
from __future__ import annotations

import logging
from typing import Any

from .config import Settings
from .filter import apply_filters
from .mapper import build_component_records, build_vuln_records
from .semgrep_client import fetch_open_findings
from .vanta_client import run_sync

log = logging.getLogger(__name__)


def run_sync_cycle(settings: Settings) -> dict[str, Any]:
    """
    Execute one full sync cycle:
      1. Fetch open findings from Semgrep.
      2. Apply reachability + AI verdict filters.
      3. Map to Vanta component and vulnerability records.
      4. Push to Vanta via two-phase sync_all.

    Returns a summary dict suitable for logging or Lambda response body.
    """
    log.info("── Sync cycle start ──────────────────────────────────────")

    # 1. Fetch
    raw = fetch_open_findings(settings)

    # 2. Filter
    qualified = apply_filters(raw, settings)

    # 3. Map
    components        = build_component_records(qualified)
    sast_records, sca_records = build_vuln_records(qualified)

    # 4. Push
    counts = run_sync(settings, components, sast_records, sca_records)

    summary = {
        "fetched":    len(raw),
        "qualified":  len(qualified),
        "dropped":    len(raw) - len(qualified),
        **counts,
    }
    log.info("── Sync cycle complete: %s ───────────────────────────────", summary)
    return summary
