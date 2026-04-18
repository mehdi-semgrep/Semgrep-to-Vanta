"""
semgrep_client.py — thin wrapper around the Semgrep public API.

Only the two operations the middleware needs:
  - fetch_open_findings()  : paginated GET /findings
  - triage_findings()      : POST /findings/triage  (used by smoke test cleanup only)
"""
from __future__ import annotations

import logging
from typing import Any, Iterator

import httpx

from .config import Settings

log = logging.getLogger(__name__)

# Triage states that indicate a finding no longer needs action.
_CLOSED_STATES = {"ignored", "fixed", "removed"}

# Reachability values to forward to Vanta for SCA findings.
_REACHABLE = {"always_reachable", "conditionally_reachable", "needs_review", "no_reachability_analysis"}

# AI verdict values to drop before pushing to Vanta.
_AI_DROP = {"false_positive"}


def _normalize_finding(raw: dict[str, Any]) -> dict[str, Any]:
    """
    Normalize a raw Semgrep API v1 finding to the internal field schema.

    The v1 API uses field names that differ from our internal representation:

      API field                        → internal field
      ─────────────────────────────────────────────────
      "id"                             → "issue_id"
      "created_at"                     → "first_seen_scan_at"
      top-level "confidence" (str)     → "metadata": {"confidence": str.upper()}
      "assistant.autotriage.verdict"   → "assistant_decision"
      presence of "dependency" key     → "issue_type" ("sca" or "sast")

    All original keys are preserved so callers can inspect raw fields if needed.
    Normalized keys overwrite originals where there is a collision (there isn't
    one in practice — the API never uses "issue_id" or "assistant_decision").
    """
    assistant  = raw.get("assistant") or {}
    autotriage = assistant.get("autotriage") or {}
    confidence = raw.get("confidence")

    return {
        **raw,
        "issue_id":           raw["id"],
        "issue_type":         "sca" if "dependency" in raw else "sast",
        "first_seen_scan_at": raw.get("created_at", ""),
        "assistant_decision": autotriage.get("verdict"),
        "metadata":           {"confidence": confidence.upper() if confidence else None},
    }


def fetch_open_findings(settings: Settings) -> list[dict[str, Any]]:
    """
    Return all open SAST + SCA findings that pass the pre-filter.

    Pre-filter (applied here, before the domain filter in filter.py):
      - triage_state: open, fixing, reviewing only
      - severity: from settings.severity_threshold

    Fully paginates. With 100-item pages and a typical enterprise deployment
    this runs in seconds. The domain filter in filter.py then handles
    reachability and AI verdict.

    Each finding is passed through _normalize_finding() to map the v1 API
    field names to the internal schema expected by filter.py and mapper.py.
    """
    headers = {"Authorization": f"Bearer {settings.semgrep_token}"}
    base = f"{settings.semgrep_base_url}/deployments/{settings.semgrep_deployment_slug}/findings"
    params = {
        "triage_state": "open,fixing,reviewing",
        "severity": ",".join(settings.severity_threshold),
        "page_size": settings.semgrep_page_size,
        "page": 0,
    }

    all_findings: list[dict[str, Any]] = []

    with httpx.Client(timeout=30) as client:
        while True:
            log.debug("Fetching findings page %d", params["page"])
            resp = client.get(base, headers=headers, params=params)
            resp.raise_for_status()
            page = resp.json().get("findings", [])
            all_findings.extend(_normalize_finding(f) for f in page)

            if len(page) < settings.semgrep_page_size:
                break  # last page
            params["page"] += 1

    log.info("Fetched %d open findings from Semgrep", len(all_findings))
    return all_findings


def triage_findings(
    settings: Settings,
    issue_ids: list[int],
    triage_state: str,
    reason: str = "",
) -> None:
    """
    Bulk-update the triage state of a list of findings.

    Used by the smoke test to close then re-open a test finding.
    Not called during normal sync operation.
    """
    if not issue_ids:
        return

    headers = {
        "Authorization": f"Bearer {settings.semgrep_token}",
        "Content-Type": "application/json",
    }
    url = f"{settings.semgrep_base_url}/deployments/{settings.semgrep_deployment_slug}/findings/triage"
    body: dict[str, Any] = {
        "issue_ids": issue_ids,
        "new_triage_state": triage_state,
    }
    if reason:
        body["reason"] = reason

    with httpx.Client(timeout=30) as client:
        resp = client.post(url, headers=headers, json=body)
        resp.raise_for_status()

    log.info("Triaged %d findings → %s", len(issue_ids), triage_state)
