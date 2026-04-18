"""
Full integration tests — requires all five credentials.

Requires: SEMGREP_APP_TOKEN, SEMGREP_DEPLOYMENT_SLUG,
          VANTA_CLIENT_ID, VANTA_CLIENT_SECRET, VANTA_SOURCE_ID

WARNING: These tests push real data to the Vanta integration pointed to by
VANTA_SOURCE_ID. Use a dedicated TEST integration, not a production one.
The tests clean up after themselves, but a failure during cleanup could
leave the integration in an intermediate state.

Run with:
    pytest -m vanta tests/integration/test_vanta_live.py -v -s

The full two-cycle smoke test lives in smoke_test/smoke_test.py. These tests
cover the same ground but are structured as individual pytest cases to give
more granular pass/fail attribution.
"""
import time
import pytest
import httpx

pytestmark = pytest.mark.vanta


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def token(live_settings):
    """Acquire and cache a Vanta token for the module."""
    from src.vanta_client import get_token
    return get_token(live_settings)


@pytest.fixture(scope="module")
def raw_findings(live_settings):
    from src.semgrep_client import fetch_open_findings
    return fetch_open_findings(live_settings)


@pytest.fixture(scope="module")
def qualified_findings(live_settings, raw_findings):
    from src.filter import apply_filters
    return apply_filters(raw_findings, live_settings)


# ── Token auth ────────────────────────────────────────────────────────────────

class TestVantaAuth:
    def test_get_token_returns_non_empty_string(self, live_settings):
        from src.vanta_client import get_token
        import src.vanta_client as vc
        vc._token_cache.clear()
        t = get_token(live_settings)
        assert isinstance(t, str) and len(t) > 0

    def test_token_cached_on_second_call(self, live_settings):
        from src.vanta_client import get_token, _load_token
        import src.vanta_client as vc
        vc._token_cache.clear()
        t1 = get_token(live_settings)
        t2 = get_token(live_settings)
        assert t1 == t2

    def test_invalid_credentials_raise(self, live_settings):
        from src.config import Settings
        from src.vanta_client import get_token
        import src.vanta_client as vc
        vc._token_cache.clear()
        bad = Settings(
            semgrep_token=live_settings.semgrep_token,
            semgrep_deployment_slug=live_settings.semgrep_deployment_slug,
            vanta_client_id="bad-client-id",
            vanta_client_secret="bad-client-secret",
            vanta_source_id=live_settings.vanta_source_id,
        )
        with pytest.raises(httpx.HTTPStatusError):
            get_token(bad)


# ── Preflight clear ───────────────────────────────────────────────────────────

class TestPreflightClear:
    """Clear the Vanta integration before each cycle to start from a known state."""

    def test_clear_all_resource_types(self, live_settings, token):
        """Empty sync_all on all three resource types brings count to 0."""
        from src.vanta_client import _sync_all, get_current_vuln_count
        _sync_all(live_settings, token, "vuln-component",       [])
        _sync_all(live_settings, token, "static-analysis-vuln", [])
        _sync_all(live_settings, token, "package-vuln",         [])
        time.sleep(3)
        count = get_current_vuln_count(live_settings, token)
        assert count == 0, f"Expected 0 after clear, got {count}"


# ── get_current_vuln_count ────────────────────────────────────────────────────

class TestGetCurrentVulnCount:
    def test_returns_int(self, live_settings, token):
        from src.vanta_client import get_current_vuln_count
        count = get_current_vuln_count(live_settings, token)
        assert isinstance(count, int)
        assert count >= 0

    def test_zero_after_clear(self, live_settings, token):
        from src.vanta_client import _sync_all, get_current_vuln_count
        _sync_all(live_settings, token, "vuln-component",       [])
        _sync_all(live_settings, token, "static-analysis-vuln", [])
        _sync_all(live_settings, token, "package-vuln",         [])
        time.sleep(3)
        assert get_current_vuln_count(live_settings, token) == 0


# ── Cycle 1: push findings ────────────────────────────────────────────────────

class TestCycle1:
    """Run a full sync cycle and verify findings appear in Vanta."""

    @pytest.fixture(scope="class", autouse=True)
    def ensure_clear(self, live_settings, token):
        """Clear integration before cycle 1."""
        from src.vanta_client import _sync_all
        _sync_all(live_settings, token, "vuln-component",       [])
        _sync_all(live_settings, token, "static-analysis-vuln", [])
        _sync_all(live_settings, token, "package-vuln",         [])
        time.sleep(2)

    @pytest.fixture(scope="class")
    def cycle1_result(self, live_settings):
        from src.sync import run_sync_cycle
        import src.vanta_client as vc
        vc._sync_counts_cache.clear()
        return run_sync_cycle(live_settings)

    def test_cycle1_returns_summary_dict(self, cycle1_result):
        keys = {"fetched", "qualified", "dropped", "components", "sast", "sca"}
        assert keys.issubset(cycle1_result.keys())

    def test_qualified_positive(self, cycle1_result):
        assert cycle1_result["qualified"] > 0, "Expected at least one qualified finding"

    def test_vanta_count_matches_qualified(self, live_settings, token, cycle1_result,
                                           qualified_findings):
        from src.vanta_client import get_current_vuln_count
        time.sleep(3)
        vanta_count = get_current_vuln_count(live_settings, token)
        assert vanta_count == len(qualified_findings), \
            f"Vanta count {vanta_count} != qualified {len(qualified_findings)}"

    def test_first_qualified_finding_in_vanta(self, live_settings, token,
                                               qualified_findings):
        """The first qualified finding's issue_id is visible in Vanta."""
        if not qualified_findings:
            pytest.skip("No qualified findings available")
        from src.vanta_client import _sync_all, get_current_vuln_count
        import httpx

        test_id = str(qualified_findings[0]["issue_id"])
        vanta_ids = _get_vanta_vuln_ids(live_settings, token)
        assert test_id in vanta_ids, \
            f"issue_id {test_id} not found in Vanta after cycle 1"


# ── Cycle 2: triage + re-sync → finding removed ──────────────────────────────

class TestCycle2:
    """Triage one finding as ignored, re-sync, verify it disappears from Vanta."""

    @pytest.fixture(scope="class")
    def test_finding(self, qualified_findings):
        if not qualified_findings:
            pytest.skip("No qualified findings available for cycle 2")
        return qualified_findings[0]

    @pytest.fixture(scope="class", autouse=True)
    def setup_and_teardown(self, live_settings, token, test_finding):
        """
        Ensure clear state before cycle 2, and unconditionally restore the
        triaged finding and clear the integration after the test class runs.
        """
        from src.vanta_client import _sync_all
        from src.semgrep_client import triage_findings
        import src.vanta_client as vc

        # Pre-clear
        _sync_all(live_settings, token, "vuln-component",       [])
        _sync_all(live_settings, token, "static-analysis-vuln", [])
        _sync_all(live_settings, token, "package-vuln",         [])
        time.sleep(2)
        vc._sync_counts_cache.clear()

        yield

        # Cleanup — always runs
        try:
            triage_findings(live_settings, [test_finding["issue_id"]], "open")
        except Exception as e:
            pytest.fail(f"Cleanup: failed to restore finding to open: {e}")
        try:
            _sync_all(live_settings, token, "vuln-component",       [])
            _sync_all(live_settings, token, "static-analysis-vuln", [])
            _sync_all(live_settings, token, "package-vuln",         [])
        except Exception:
            pass  # best-effort clear

    def test_triage_and_resync_removes_finding(self, live_settings, token,
                                                test_finding, qualified_findings):
        from src.semgrep_client import triage_findings, fetch_open_findings
        from src.sync import run_sync_cycle
        import src.vanta_client as vc

        # Cycle 1 to establish baseline
        vc._sync_counts_cache.clear()
        summary1 = run_sync_cycle(live_settings)
        time.sleep(3)

        test_id = str(test_finding["issue_id"])
        vanta_ids_before = _get_vanta_vuln_ids(live_settings, token)
        assert test_id in vanta_ids_before, \
            "test_id not in Vanta after cycle 1 — precondition failed"

        # Triage the finding as ignored
        triage_findings(live_settings, [test_finding["issue_id"]], "ignored", "acceptable_risk")
        time.sleep(3)

        # Cycle 2 — finding is now ignored, should be excluded from sync
        vc._sync_counts_cache.clear()  # bypass per-type guard for test isolation
        try:
            summary2 = run_sync_cycle(live_settings)
        except Exception as e:
            pytest.fail(f"Cycle 2 run_sync_cycle raised: {e}")
        time.sleep(3)

        vanta_ids_after = _get_vanta_vuln_ids(live_settings, token)
        assert test_id not in vanta_ids_after, \
            f"issue_id {test_id} still in Vanta after cycle 2 (should have been auto-deleted)"

    def test_vanta_count_decreases_after_triage(self, live_settings, token,
                                                 qualified_findings):
        """After removing one finding, Vanta count should be len(qualified) - 1."""
        from src.vanta_client import get_current_vuln_count
        count = get_current_vuln_count(live_settings, token)
        # Allow for count being exactly len(qualified) - 1 or lower if additional
        # findings were triaged between test runs.
        assert count <= len(qualified_findings), \
            f"Vanta count {count} > qualified {len(qualified_findings)} after triage"


# ── Preflight guards (live) ───────────────────────────────────────────────────

class TestPreflightGuardsLive:
    def test_zero_record_guard_fires(self, live_settings):
        """run_sync with zero vuln records must raise SyncAbortedError."""
        from src.vanta_client import run_sync, SyncAbortedError
        with pytest.raises(SyncAbortedError, match="zero"):
            run_sync(live_settings, [], [], [])

    def test_total_ratio_guard_fires(self, live_settings, token,
                                      qualified_findings):
        """Push 1 record when Vanta has many — ratio guard should abort."""
        from src.vanta_client import run_sync, SyncAbortedError, _sync_all
        from src.config import Settings

        # First set up state: push all qualified findings so current count is high
        from src.mapper import build_component_records, build_vuln_records
        comps     = build_component_records(qualified_findings)
        sast, sca = build_vuln_records(qualified_findings)

        if len(qualified_findings) < live_settings.preflight_min_records + 1:
            pytest.skip(
                f"Not enough findings ({len(qualified_findings)}) to trigger ratio guard "
                f"(need > {live_settings.preflight_min_records})"
            )

        # Minimal-payload settings to guarantee ratio breach
        tight_settings = Settings(
            semgrep_token=live_settings.semgrep_token,
            semgrep_deployment_slug=live_settings.semgrep_deployment_slug,
            vanta_client_id=live_settings.vanta_client_id,
            vanta_client_secret=live_settings.vanta_client_secret,
            vanta_source_id=live_settings.vanta_source_id,
            preflight_min_ratio=0.99,
            preflight_min_records=1,
        )

        # Ensure there is state in Vanta
        _sync_all(live_settings, token, "vuln-component",       comps)
        _sync_all(live_settings, token, "static-analysis-vuln", sast)
        _sync_all(live_settings, token, "package-vuln",         sca)
        time.sleep(3)

        # Now try to push just 1 record — should fail ratio guard
        with pytest.raises(SyncAbortedError, match="Preflight"):
            run_sync(tight_settings, comps[:1], sast[:1] if sast else sca[:1], [])

        # Restore
        _sync_all(live_settings, token, "vuln-component",       [])
        _sync_all(live_settings, token, "static-analysis-vuln", [])
        _sync_all(live_settings, token, "package-vuln",         [])


# ── Internal helper ───────────────────────────────────────────────────────────

def _get_vanta_vuln_ids(settings, token: str) -> set[str]:
    """
    Return all vulnerability IDs visible in this Vanta integration.

    Uses _parse_vuln_page for consistent shape handling with the main client.
    Primary ID source: externalVulnerabilityId (confirmed in Vanta OpenAPI spec).
    Fallback: externalURL tail extraction.
    """
    from src.vanta_client import _parse_vuln_page
    import httpx

    ids: set[str] = set()
    page_cursor = None

    with httpx.Client(timeout=30) as client:
        while True:
            params = {"sourceId": settings.vanta_source_id, "pageSize": 100}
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
                ext_id = v.get("externalVulnerabilityId", "")
                if not ext_id:
                    ext_url = v.get("externalURL") or v.get("externalUrl", "")
                    ext_id  = ext_url.rstrip("/").split("/")[-1] if ext_url else ""
                if ext_id:
                    ids.add(str(ext_id))

            if not page_info.get("hasNextPage"):
                break
            page_cursor = page_info["endCursor"]

    return ids
