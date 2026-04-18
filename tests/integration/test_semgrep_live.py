"""
Semgrep live integration tests.

Requires: SEMGREP_APP_TOKEN + SEMGREP_DEPLOYMENT_SLUG

These tests hit the real Semgrep API. They verify:
  - API connectivity and auth
  - Response shapes match what the rest of the pipeline expects
  - Pagination returns a flat list (not a list of pages)
  - Filters and mapper run correctly on live data without crashing
  - run_sync_cycle dry run (no Vanta push) assembles the right records

Run with:
    pytest -m semgrep tests/integration/test_semgrep_live.py -v
"""
import pytest
import httpx

from src.semgrep_client import fetch_open_findings
from src.filter import apply_filters
from src.mapper import build_component_records, build_vuln_records


pytestmark = pytest.mark.semgrep


# ── API connectivity ──────────────────────────────────────────────────────────

class TestSemgrepConnectivity:
    def test_fetch_returns_list(self, semgrep_settings):
        """fetch_open_findings returns a plain list (not paginated dicts)."""
        findings = fetch_open_findings(semgrep_settings)
        assert isinstance(findings, list)

    def test_unauthorized_token_raises(self, semgrep_settings):
        """An invalid token must raise HTTPStatusError (not silently return empty)."""
        from src.config import Settings
        bad_settings = Settings(
            semgrep_token="invalid-token-xyz",
            semgrep_deployment_slug=semgrep_settings.semgrep_deployment_slug,
            vanta_client_id="x",
            vanta_client_secret="x",
            vanta_source_id="x",
        )
        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            fetch_open_findings(bad_settings)
        assert exc_info.value.response.status_code in (401, 403)


# ── Finding shape ─────────────────────────────────────────────────────────────

class TestFindingShape:
    """Each finding must have the fields the pipeline reads downstream."""

    @pytest.fixture(scope="class")
    def live_findings(self, semgrep_settings):
        return fetch_open_findings(semgrep_settings)

    def test_findings_are_dicts(self, live_findings):
        for f in live_findings:
            assert isinstance(f, dict), f"Expected dict, got {type(f)}"

    def test_issue_id_present_and_int(self, live_findings):
        for f in live_findings:
            assert "issue_id" in f, "Missing issue_id"
            assert isinstance(f["issue_id"], int), f"issue_id not int: {f['issue_id']}"

    def test_issue_type_is_sast_or_sca(self, live_findings):
        for f in live_findings:
            assert f.get("issue_type") in ("sast", "sca"), \
                f"Unexpected issue_type: {f.get('issue_type')}"

    def test_severity_is_known_value(self, live_findings):
        known = {"critical", "high", "medium", "low", "warning", "info"}
        for f in live_findings:
            sev = (f.get("severity") or "").lower()
            assert sev in known or sev == "", \
                f"Unexpected severity: {f.get('severity')}"

    def test_sast_findings_have_location(self, live_findings):
        sast = [f for f in live_findings if f.get("issue_type") == "sast"]
        for f in sast:
            assert "location" in f, f"SAST finding {f['issue_id']} missing location"
            assert "file_path" in f["location"], \
                f"SAST finding {f['issue_id']} location missing file_path"

    def test_sca_findings_have_dependency(self, live_findings):
        sca = [f for f in live_findings if f.get("issue_type") == "sca"]
        for f in sca:
            assert "dependency" in f, f"SCA finding {f['issue_id']} missing dependency"
            dep = f["dependency"]
            assert "package" in dep, f"SCA finding {f['issue_id']} dep missing package"

    def test_sca_findings_have_cve_ids_field(self, live_findings):
        """cve_ids must be present (may be empty list or None, but the key must exist)."""
        sca = [f for f in live_findings if f.get("issue_type") == "sca"]
        for f in sca:
            assert "cve_ids" in f, f"SCA finding {f['issue_id']} missing cve_ids"

    def test_findings_have_first_seen_scan_at(self, live_findings):
        for f in live_findings:
            assert "first_seen_scan_at" in f, \
                f"Finding {f['issue_id']} missing first_seen_scan_at"


# ── Pagination ────────────────────────────────────────────────────────────────

class TestPagination:
    def test_result_is_flat_list_not_pages(self, semgrep_settings):
        """Pagination must be transparent — caller always gets a flat list."""
        findings = fetch_open_findings(semgrep_settings)
        # Every element is a finding dict, not a page dict
        for item in findings:
            assert "issue_id" in item, "Pagination returned a page dict instead of a finding"

    def test_no_duplicate_issue_ids(self, semgrep_settings):
        """Pagination must not return the same finding twice."""
        findings = fetch_open_findings(semgrep_settings)
        ids = [f["issue_id"] for f in findings]
        assert len(ids) == len(set(ids)), \
            f"Duplicate issue_ids found: pagination overlap"


# ── Filter + Mapper on live data ─────────────────────────────────────────────

class TestFilterMapperOnLiveData:
    """Smoke test the full filter → map pipeline with real Semgrep data."""

    @pytest.fixture(scope="class")
    def pipeline_output(self, semgrep_settings):
        raw       = fetch_open_findings(semgrep_settings)
        qualified = apply_filters(raw, semgrep_settings)
        comps     = build_component_records(qualified)
        sast, sca = build_vuln_records(qualified)
        return raw, qualified, comps, sast, sca

    def test_filter_does_not_crash(self, pipeline_output):
        raw, qualified, *_ = pipeline_output
        assert len(qualified) <= len(raw)

    def test_qualified_is_subset_of_raw(self, pipeline_output):
        raw, qualified, *_ = pipeline_output
        raw_ids = {f["issue_id"] for f in raw}
        for f in qualified:
            assert f["issue_id"] in raw_ids

    def test_component_records_are_valid(self, pipeline_output):
        _, _, comps, _, _ = pipeline_output
        for c in comps:
            assert "uniqueId" in c
            assert "displayName" in c
            assert c["componentType"] == "CODE_REPOSITORY"
            assert isinstance(c["uniqueId"], str)

    def test_no_duplicate_component_unique_ids(self, pipeline_output):
        _, _, comps, _, _ = pipeline_output
        ids = [c["uniqueId"] for c in comps]
        assert len(ids) == len(set(ids)), "Duplicate component uniqueIds after deduplication"

    def test_sast_records_have_required_fields(self, pipeline_output):
        _, _, _, sast, _ = pipeline_output
        required = {"uniqueId", "componentUniqueId", "severity", "discoveredAt",
                    "externalUrl", "title", "description", "affectedFilePath"}
        for r in sast:
            missing = required - r.keys()
            assert not missing, f"SAST record missing fields: {missing}"

    def test_sca_records_have_required_fields(self, pipeline_output):
        _, _, _, _, sca = pipeline_output
        required = {"uniqueId", "componentUniqueId", "severity", "discoveredAt",
                    "externalUrl", "cveId", "packageName", "packageVersion", "fixedVersion"}
        for r in sca:
            missing = required - r.keys()
            assert not missing, f"SCA record missing fields: {missing}"

    def test_severity_values_are_uppercase(self, pipeline_output):
        _, _, _, sast, sca = pipeline_output
        valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        for r in sast + sca:
            assert r["severity"] in valid, f"Invalid severity: {r['severity']}"

    def test_unique_ids_are_strings(self, pipeline_output):
        _, _, _, sast, sca = pipeline_output
        for r in sast + sca:
            assert isinstance(r["uniqueId"], str)

    def test_sast_affected_file_path_not_empty(self, pipeline_output):
        _, _, _, sast, _ = pipeline_output
        for r in sast:
            assert r["affectedFilePath"], "affectedFilePath is empty"


# ── Triage state filter ───────────────────────────────────────────────────────

class TestTriageStateFilter:
    def test_only_open_findings_returned(self, semgrep_settings):
        """
        The API is queried with triage_state=open,fixing,reviewing.
        All returned findings should be in one of those states or "untriaged"
        (which the v1 API uses for findings that have not been manually triaged —
        these are effectively open findings).
        """
        findings = fetch_open_findings(semgrep_settings)
        # States the v1 API can return for "open" findings:
        #   "untriaged"            — no human triage yet (most common)
        #   "open"/"fixing"/       — explicit human triage states
        #   "reviewing"
        #   "provisionally_ignored" — AI suggested ignore, human not confirmed yet;
        #                            our _ai_verdict_gate in filter.py handles these
        open_states = {"open", "fixing", "reviewing", "untriaged", "provisionally_ignored"}
        for f in findings:
            state = f.get("triage_state")
            if state is not None:
                assert state in open_states, \
                    f"Unexpected triage_state: {state} for finding {f['issue_id']}"
