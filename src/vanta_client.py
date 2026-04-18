"""
vanta_client.py — Vanta integration API client.

Handles:
  - Token management: one active token at a time. In-memory cache for local
    execution. Swap _load_token / _save_token for SSM-backed versions in Lambda
    (see comments marked LAMBDA).
  - Per-type sync count tracking: persists SAST and SCA counts from the last
    successful sync to detect type-level drainage across runs. Same LAMBDA swap
    pattern as the token cache — _load_sync_counts / _save_sync_counts.
  - Three preflight guards:
      1. Unconditional zero-record check (always active, including first run).
      2. Total-count ratio guard vs. current Vanta state.
      3. Per-type ratio guard vs. previous successful sync counts.
  - Two-phase sync: component records first, then vuln records.
    No rollback on Phase 2 failure — partial state is repaired by the next
    scheduled cycle, which is preferable to rolling back and creating a coverage gap.
  - Post-sync verification: re-queries Vanta after sync to confirm records were
    processed. Raises SyncVerificationError on persistent mismatch.

Note on Vanta API pagination:
  Vanta uses cursor-based pagination. The response structure is:
    {"results": {"data": [...], "pageInfo": {"endCursor": ..., "hasNextPage": bool}}}
  There is no top-level "total" field.
"""
from __future__ import annotations

import logging
import time
from typing import Any

import httpx

from .config import Settings

log = logging.getLogger(__name__)

# ── In-memory stores (local execution) ───────────────────────────────────────
# In Lambda: replace the bodies of the _load_* / _save_* functions below with
# SSM Parameter Store reads/writes. Keep the function signatures identical —
# only those four function bodies change between local and Lambda.
_token_cache: dict[str, Any] = {}        # {"token": str, "expires_at": float}
_sync_counts_cache: dict[str, Any] = {}  # {"sast": int, "sca": int, "synced_at": float}


def _load_token() -> dict[str, Any]:
    """LAMBDA: replace body with ssm.get_parameter(Name="/semgrep-vanta/vanta_token")."""
    return _token_cache.copy()


def _save_token(token: str, expires_at: float) -> None:
    """LAMBDA: replace body with ssm.put_parameter(Name="/semgrep-vanta/vanta_token", ...)."""
    _token_cache["token"] = token
    _token_cache["expires_at"] = expires_at


def _load_sync_counts() -> dict[str, Any]:
    """LAMBDA: replace body with ssm.get_parameter(Name="/semgrep-vanta/last_sync_counts")."""
    return _sync_counts_cache.copy()


def _save_sync_counts(sast: int, sca: int) -> None:
    """LAMBDA: replace body with ssm.put_parameter(Name="/semgrep-vanta/last_sync_counts", ...)."""
    _sync_counts_cache["sast"] = sast
    _sync_counts_cache["sca"] = sca
    _sync_counts_cache["synced_at"] = time.time()


def get_token(settings: Settings) -> str:
    """
    Return a valid Vanta bearer token. Reuses cached token if it has > 5 min
    remaining. Fetches a new one otherwise (invalidating the previous token).
    """
    cached = _load_token()
    if cached.get("token") and cached.get("expires_at", 0) > time.time() + 300:
        log.debug("Reusing cached Vanta token (expires in %.0fs)", cached["expires_at"] - time.time())
        return cached["token"]

    log.debug("Fetching new Vanta token")
    with httpx.Client(timeout=15) as client:
        resp = client.post(
            # removesuffix performs an exact suffix match — rstrip would strip
            # individual characters, which is wrong and fragile.
            f"{settings.vanta_base_url.removesuffix('/v1')}/oauth/token",
            json={
                "client_id":     settings.vanta_client_id,
                "client_secret": settings.vanta_client_secret,
                "grant_type":    "client_credentials",
            },
        )
        resp.raise_for_status()
        data = resp.json()

    token      = data["access_token"]
    expires_in = data.get("expires_in", 3600)
    _save_token(token, time.time() + expires_in)
    log.info("New Vanta token acquired (expires in %ds)", expires_in)
    return token


def _parse_vuln_page(body: dict[str, Any]) -> tuple[list[dict], dict]:
    """
    Extract (data, pageInfo) from a Vanta GET /vulnerabilities response.

    Vanta response shape (confirmed against OpenAPI spec):
        {"data": [...], "pageInfo": {"endCursor": ..., "hasNextPage": bool, ...}}

    Raises ValueError with a clear description when the shape is unexpected,
    so API contract regressions are caught at the boundary rather than as
    cryptic KeyError/TypeError failures deep inside business logic.
    """
    try:
        data      = body["data"]
        page_info = body["pageInfo"]
    except (KeyError, TypeError) as exc:
        actual_keys = list(body.keys()) if isinstance(body, dict) else repr(body)
        raise ValueError(
            f"Unexpected Vanta /vulnerabilities response shape. "
            f"Expected top-level 'data' and 'pageInfo' keys, got: {actual_keys}. "
            "Check https://developer.vanta.com/reference/listvulnerabilities for the "
            "current schema."
        ) from exc

    if not isinstance(data, list):
        raise ValueError(
            f"Vanta /vulnerabilities 'data' field should be a list, got {type(data).__name__}."
        )
    if not isinstance(page_info, dict):
        raise ValueError(
            f"Vanta /vulnerabilities 'pageInfo' field should be a dict, "
            f"got {type(page_info).__name__}."
        )
    return data, page_info


def get_current_vuln_count(settings: Settings, token: str) -> int:
    """
    Query Vanta for how many vulnerability records this integration currently has.

    Vanta uses cursor-based pagination with no total count field. We paginate
    through all pages accumulating len(data) per page. Uses pageSize=100 to
    minimise round trips.
    """
    total       = 0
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
            total += len(page_data)

            if not page_info.get("hasNextPage"):
                break
            page_cursor = page_info["endCursor"]

    return total


def verify_sync(
    settings:       Settings,
    token:          str,
    expected_count: int,
    retries:        int   = 3,
    delay:          float = 5.0,
) -> None:
    """
    Confirm Vanta has processed the sync by checking the live record count
    matches expected_count.

    Vanta may process sync_all asynchronously. Retries up to `retries` times
    with `delay` seconds between attempts. Raises SyncVerificationError if
    the count never matches, indicating silent processing failure.
    """
    time.sleep(delay)   # initial wait for Vanta to process

    actual = 0
    for attempt in range(retries):
        actual = get_current_vuln_count(settings, token)
        if actual == expected_count:
            log.info("Sync verification passed: %d records confirmed in Vanta", actual)
            return
        if attempt < retries - 1:
            log.warning(
                "Sync verification attempt %d/%d: expected %d, found %d — retrying in %.0fs",
                attempt + 1, retries, expected_count, actual, delay,
            )
            time.sleep(delay)

    raise SyncVerificationError(
        f"Sync verification failed after {retries} attempts: "
        f"expected {expected_count} records in Vanta, found {actual}. "
        "The sync_all payload may be queued or processing may have failed silently."
    )


def run_sync(
    settings:          Settings,
    component_records: list[dict[str, Any]],
    sast_records:      list[dict[str, Any]],
    sca_records:       list[dict[str, Any]],
) -> dict[str, int]:
    """
    Execute the two-phase sync against Vanta.

    Three preflight guards run before any writes:
      1. Zero-record guard — always active, catches broken syncs on first run.
      2. Total-count ratio — compares new payload against current Vanta state.
      3. Per-type ratio   — compares new per-type counts against the last
                            successful sync (stored by _save_sync_counts).

    Phase 1: sync VulnerableComponent records.
    Phase 2: sync StaticAnalysisCode + Package vulnerability records.

    The if-guards in Phase 2 are intentional: sending an empty sync_all deletes
    all records of that type. The guards remain until the per-type preflight
    tracking (Guard 3) has enough history to reliably distinguish a legitimate
    zero from a fetch failure. Until then, the conservative behaviour is to
    leave stale records in Vanta rather than risk a silent delete.

    No rollback on Phase 2 failure. Partial state (SAST in Vanta, SCA missing)
    is repaired by the next scheduled cycle. Rolling back would delete
    successfully-synced records, creating a security coverage gap.

    Returns counts pushed: {"components": N, "sast": N, "sca": N}.

    Raises SyncAbortedError if any preflight guard triggers.
    Raises SyncVerificationError if the post-sync count check fails.
    Raises httpx.HTTPStatusError on Vanta API errors.
    """
    token     = get_token(settings)
    new_total = len(sast_records) + len(sca_records)

    # ── Guard 1: unconditional zero-record check ──────────────────────────────
    # Applied regardless of current Vanta count or preflight_min_records.
    # Catches first-run failures and total fetch failures.
    if new_total == 0:
        raise SyncAbortedError(
            "Preflight guard: sync would push zero vulnerability records. "
            "Aborting to prevent clearing all Vanta findings. "
            "Check Semgrep API connectivity and filter configuration."
        )

    # ── Guard 2: total-count ratio vs current Vanta state ────────────────────
    current = get_current_vuln_count(settings, token)
    if current >= settings.preflight_min_records:
        ratio = new_total / current
        if ratio < settings.preflight_min_ratio:
            raise SyncAbortedError(
                f"Preflight guard: new count {new_total} is {ratio:.0%} of current "
                f"Vanta count {current} (threshold {settings.preflight_min_ratio:.0%}). "
                "Sync aborted. Check for a Semgrep API error or filter misconfiguration."
            )
    else:
        log.info(
            "Preflight ratio check skipped: current Vanta count %d is below "
            "min_records threshold %d",
            current, settings.preflight_min_records,
        )

    # ── Guard 3: per-type ratio vs previous successful sync ──────────────────
    prev = _load_sync_counts()
    if prev:
        for type_key, new_count in [("sast", len(sast_records)), ("sca", len(sca_records))]:
            prev_count = prev.get(type_key, 0)
            if prev_count < settings.preflight_min_records:
                continue
            if new_count == 0:
                raise SyncAbortedError(
                    f"Per-type preflight: {type_key.upper()} count dropped from "
                    f"{prev_count} to 0. This may indicate a fetch failure or "
                    "filter misconfiguration. Sync aborted to protect Vanta records."
                )
            ratio = new_count / prev_count
            if ratio < settings.preflight_min_ratio:
                raise SyncAbortedError(
                    f"Per-type preflight: {type_key.upper()} count {new_count} is "
                    f"{ratio:.0%} of previous {prev_count} "
                    f"(threshold {settings.preflight_min_ratio:.0%}). Sync aborted."
                )

    log.info(
        "Preflight OK — current Vanta: %d, new payload: %d components, %d SAST, %d SCA",
        current, len(component_records), len(sast_records), len(sca_records),
    )

    # ── Phase 1: VulnerableComponent ─────────────────────────────────────────
    _sync_all(settings, token, "vuln-component", component_records)
    log.info("Phase 1 done: %d components synced", len(component_records))

    # ── Phase 2: Vulnerability records ───────────────────────────────────────
    # No rollback on failure — see docstring for rationale.
    sast_pushed = False
    sca_pushed  = False
    try:
        if sast_records:
            _sync_all(settings, token, "static-analysis-vuln", sast_records)
            sast_pushed = True
            log.info("Phase 2a done: %d SAST records synced", len(sast_records))
        if sca_records:
            _sync_all(settings, token, "package-vuln", sca_records)
            sca_pushed = True
            log.info("Phase 2b done: %d SCA records synced", len(sca_records))
    except Exception as exc:
        log.error(
            "Phase 2 failed: %s. "
            "SAST pushed=%s (%d records), SCA pushed=%s (%d records). "
            "Vanta has partial state — next scheduled cycle will repair.",
            exc, sast_pushed, len(sast_records), sca_pushed, len(sca_records),
        )
        raise

    # ── Post-sync verification ────────────────────────────────────────────────
    verify_sync(settings, token, new_total)

    # ── Persist per-type counts for Guard 3 on next run ──────────────────────
    _save_sync_counts(len(sast_records), len(sca_records))

    return {
        "components": len(component_records),
        "sast":       len(sast_records),
        "sca":        len(sca_records),
    }


# ── Internal helpers ──────────────────────────────────────────────────────────

def _sync_all(
    settings: Settings,
    token:    str,
    resource: str,
    records:  list[dict[str, Any]],
) -> None:
    url = (
        f"{settings.vanta_base_url}/integrations/"
        f"{settings.vanta_source_id}/{resource}/sync_all"
    )
    with httpx.Client(timeout=60) as client:
        resp = client.put(
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type":  "application/json",
            },
            json={"resources": records},
        )
        resp.raise_for_status()


class SyncAbortedError(RuntimeError):
    """Raised by preflight guards when the payload looks dangerously small."""


class SyncVerificationError(RuntimeError):
    """Raised when the post-sync Vanta record count does not match expected."""
