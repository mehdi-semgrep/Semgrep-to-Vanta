"""
smoke_test.py — local two-cycle smoke test for the Semgrep → Vanta integration.

What it tests
─────────────
Cycle 1  Fetch real findings from Semgrep, apply filters, push to Vanta.
         Assert: qualified findings appear in Vanta. Filtered-out findings do not.

Cycle 2  Triage the first qualified finding as "ignored" in Semgrep.
         Run the sync again.
         Assert: that specific Vanta record is now gone (state-of-the-world delete).

Cleanup  Re-open the finding in Semgrep so the test leaves no permanent side effects.
         Clear the Vanta test integration.
         Cleanup runs unconditionally via try/finally — even if assertions fail mid-test.
         sys.exit(1) raises SystemExit (BaseException), so finally always executes.

Finding identification
──────────────────────
Vanta's GET /vulnerabilities response does not include an externalVulnerabilityId
field in its documented schema. Findings are identified via the externalURL field,
which the mapper sets to:
  https://semgrep.dev/orgs/{org}/findings/{issue_id}
The issue_id is extracted from the URL tail for assertions.

If Vanta does return externalVulnerabilityId in practice (it may — the field exists
as a filter parameter), switch get_vanta_vuln_ids to use that field instead for
cleaner assertions.

Prerequisites
─────────────
  1. Copy .env.example → .env and fill in real credentials.
  2. VANTA_SOURCE_ID must be a dedicated test integration — do NOT point at production.
  3. The Semgrep deployment must have at least one open critical/high finding.

Run
───
  cd semgrep-vanta-sync
  pip install -r requirements.txt
  python -m smoke_test.smoke_test

Exits 0 on success, 1 on any assertion failure or API error.
"""
from __future__ import annotations

import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

# Load .env before importing src (src reads os.environ at import time).
from dotenv import load_dotenv
load_dotenv(Path(__file__).parent.parent / ".env")

# Add project root to path so `src` is importable without install.
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.config import load_settings
from src.filter import apply_filters
from src.semgrep_client import fetch_open_findings, triage_findings
from src.sync import run_sync_cycle
from src.vanta_client import get_token, get_current_vuln_count, _sync_all

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)-8s %(name)s  %(message)s",
)
log = logging.getLogger("smoke_test")


# ── Assertion helpers ─────────────────────────────────────────────────────────

def assert_true(condition: bool, message: str) -> None:
    if not condition:
        log.error("FAIL  %s", message)
        sys.exit(1)
    log.info("PASS  %s", message)


def assert_false(condition: bool, message: str) -> None:
    assert_true(not condition, message)


# ── Vanta query helpers ───────────────────────────────────────────────────────

def get_vanta_vuln_ids(settings: Any, token: str) -> set[str]:
    """
    Return the set of Semgrep issue IDs currently tracked in Vanta for this source.

    Vanta's GET /vulnerabilities uses cursor-based pagination
    (pageCursor / pageInfo.endCursor / pageInfo.hasNextPage).
    Response shape (confirmed against Vanta OpenAPI spec):
        {"data": [...], "pageInfo": {"endCursor": ..., "hasNextPage": bool}}

    Finding identification strategy (in priority order):
      1. externalVulnerabilityId — confirmed in the Vanta OpenAPI spec response schema.
      2. externalURL tail — fallback; the mapper sets this to
         https://semgrep.dev/orgs/{org}/findings/{issue_id}.
    """
    import httpx
    from src.vanta_client import _parse_vuln_page

    ids: set[str] = set()
    page_cursor: str | None = None

    with httpx.Client(timeout=30) as client:
        while True:
            params: dict[str, Any] = {
                "sourceId": settings.vanta_source_id,
                "pageSize": 100,
            }
            if page_cursor:
                params["pageCursor"] = page_cursor

            resp = client.get(
                f"{settings.vanta_base_url}/vulnerabilities",
                headers={"Authorization": f"Bearer {token}"},
                params=params,
            )
            resp.raise_for_status()
            page_data, page_info = _parse_vuln_page(resp.json())

            for v in page_data:
                # Primary: externalVulnerabilityId (confirmed in OpenAPI spec)
                ext_id = v.get("externalVulnerabilityId", "")
                if not ext_id:
                    # Fallback: extract issue_id from externalURL tail
                    ext_url = v.get("externalURL", "") or v.get("externalUrl", "")
                    ext_id  = ext_url.rstrip("/").split("/")[-1] if ext_url else ""
                if ext_id:
                    ids.add(str(ext_id))

            if not page_info.get("hasNextPage"):
                break
            page_cursor = page_info["endCursor"]

    return ids


# ── Main smoke test ───────────────────────────────────────────────────────────

def main() -> None:
    log.info("══════════════════════════════════════════════════")
    log.info(" Semgrep → Vanta smoke test")
    log.info("══════════════════════════════════════════════════")

    settings = load_settings()
    token    = get_token(settings)

    # ── Pre-flight: put test integration in a known blank state ──────────────
    log.info("")
    log.info("── Pre-flight: clearing Vanta test integration ───")
    _sync_all(settings, token, "vuln-component",       [])
    _sync_all(settings, token, "static-analysis-vuln", [])
    _sync_all(settings, token, "package-vuln",         [])
    time.sleep(2)

    count_before = get_current_vuln_count(settings, token)
    assert_true(count_before == 0, f"Vanta test integration is empty before test (got {count_before})")

    # ── Fetch and filter findings from Semgrep ────────────────────────────────
    log.info("")
    log.info("── Fetching findings from Semgrep ────────────────")
    raw_findings = fetch_open_findings(settings)
    assert_true(len(raw_findings) > 0, f"Semgrep returned at least one open finding ({len(raw_findings)} total)")

    qualified = apply_filters(raw_findings, settings)
    assert_true(
        len(qualified) > 0,
        f"At least one finding passes filters ({len(qualified)}/{len(raw_findings)} qualified)",
    )

    dropped = [f for f in raw_findings if f not in qualified]

    # ── Cycle 1: push qualified findings to Vanta ─────────────────────────────
    log.info("")
    log.info("── Cycle 1: sync qualified findings ─────────────")
    # run_sync_cycle internally calls verify_sync, which waits for Vanta to
    # confirm the count before returning. The extra sleep below is belt-and-
    # suspenders for slow Vanta environments.
    summary_1 = run_sync_cycle(settings)
    time.sleep(3)

    token = get_token(settings)
    vanta_ids_after_cycle1 = get_vanta_vuln_ids(settings, token)

    test_finding  = qualified[0]
    test_id       = str(test_finding["issue_id"])
    test_issue_id = int(test_finding["issue_id"])

    assert_true(
        test_id in vanta_ids_after_cycle1,
        f"Cycle 1: finding {test_id} appears in Vanta after sync",
    )
    assert_true(
        len(vanta_ids_after_cycle1) == len(qualified),
        f"Cycle 1: Vanta record count matches qualified count "
        f"(expected {len(qualified)}, got {len(vanta_ids_after_cycle1)})",
    )

    if dropped:
        dropped_ids = {str(f["issue_id"]) for f in dropped}
        leaked      = dropped_ids & vanta_ids_after_cycle1
        assert_true(
            len(leaked) == 0,
            f"Cycle 1: filtered findings do not appear in Vanta (leaked: {leaked or 'none'})",
        )

    log.info("Cycle 1 complete: %s", summary_1)

    # ── Mutation + Cycle 2 wrapped in try/finally ─────────────────────────────
    # try/finally guarantees cleanup even on assertion failure. sys.exit(1) raises
    # SystemExit (BaseException) — finally always runs for BaseException.
    # Each cleanup step is individually guarded so one failure does not skip the rest.
    try:
        log.info("")
        log.info("── Mutating: triaging finding %s as ignored ──────", test_id)
        triage_findings(settings, [test_issue_id], triage_state="ignored", reason="acceptable_risk")
        log.info("Finding %s marked ignored. Waiting 3s before cycle 2…", test_id)
        time.sleep(3)

        log.info("")
        log.info("── Cycle 2: sync after triage ────────────────────")
        summary_2 = run_sync_cycle(settings)
        time.sleep(3)

        token = get_token(settings)
        vanta_ids_after_cycle2 = get_vanta_vuln_ids(settings, token)

        assert_false(
            test_id in vanta_ids_after_cycle2,
            f"Cycle 2: finding {test_id} is gone from Vanta after being ignored in Semgrep",
        )
        assert_true(
            len(vanta_ids_after_cycle2) == len(qualified) - 1,
            f"Cycle 2: Vanta count decreased by exactly 1 "
            f"(expected {len(qualified) - 1}, got {len(vanta_ids_after_cycle2)})",
        )

        log.info("Cycle 2 complete: %s", summary_2)

    finally:
        log.info("")
        log.info("── Cleanup ───────────────────────────────────────")

        try:
            triage_findings(settings, [test_issue_id], triage_state="open")
            log.info("Finding %s restored to open in Semgrep", test_id)
        except Exception as exc:
            log.error("Failed to restore finding %s in Semgrep: %s", test_id, exc)

        try:
            token = get_token(settings)
            _sync_all(settings, token, "vuln-component",       [])
            _sync_all(settings, token, "static-analysis-vuln", [])
            _sync_all(settings, token, "package-vuln",         [])
            log.info("Vanta test integration cleared")
        except Exception as exc:
            log.error("Failed to clear Vanta test integration: %s", exc)

    # Reached only if no assertion fired (SystemExit would have bypassed this).
    log.info("")
    log.info("══════════════════════════════════════════════════")
    log.info(" ALL ASSERTIONS PASSED ✓")
    log.info("══════════════════════════════════════════════════")


if __name__ == "__main__":
    main()
