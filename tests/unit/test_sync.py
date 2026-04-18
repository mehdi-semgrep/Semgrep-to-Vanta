"""
Unit tests for src/sync.py

All I/O is mocked. run_sync_cycle() is the only public surface; tests verify
it correctly orchestrates the four underlying functions and builds the right
summary dict.
"""
import pytest
from unittest.mock import patch, MagicMock


# ── Helpers ───────────────────────────────────────────────────────────────────

def _make_sast(issue_id: int) -> dict:
    return {
        "issue_id": issue_id,
        "issue_type": "sast",
        "severity": "high",
        "assistant_decision": "true_positive",
        "rule_name": "sqli",
        "rule_message": "SQL injection",
        "location": {"file_path": "app/db.py", "line": 1},
        "repository": {"name": "org/repo"},
        "first_seen_scan_at": "2026-01-01T00:00:00Z",
        "metadata": {"confidence": "HIGH"},
    }


def _make_sca(issue_id: int) -> dict:
    return {
        "issue_id": issue_id,
        "issue_type": "sca",
        "severity": "critical",
        "reachability": "always_reachable",
        "assistant_decision": None,
        "dependency": {"package": "axios", "version": "0.21.0", "safe_version": "1.6.0"},
        "cve_ids": ["CVE-2021-1234"],
        "repository": {"name": "org/repo"},
        "first_seen_scan_at": "2026-01-01T00:00:00Z",
    }


# ── TestRunSyncCycle — orchestration ─────────────────────────────────────────

class TestRunSyncCycle:
    """run_sync_cycle calls each dependency in order and returns correct summary."""

    def test_calls_fetch_open_findings(self, settings):
        with patch("src.sync.fetch_open_findings", return_value=[]) as mock_fetch, \
             patch("src.sync.apply_filters",        return_value=[]), \
             patch("src.sync.build_component_records", return_value=[]), \
             patch("src.sync.build_vuln_records",   return_value=([], [])), \
             patch("src.sync.run_sync",             return_value={"components": 0, "sast": 0, "sca": 0}):
            from src.sync import run_sync_cycle
            run_sync_cycle(settings)
        mock_fetch.assert_called_once_with(settings)

    def test_passes_raw_findings_to_apply_filters(self, settings):
        raw = [_make_sast(1), _make_sca(2)]
        with patch("src.sync.fetch_open_findings", return_value=raw), \
             patch("src.sync.apply_filters",        return_value=raw) as mock_filter, \
             patch("src.sync.build_component_records", return_value=[]), \
             patch("src.sync.build_vuln_records",   return_value=([], [])), \
             patch("src.sync.run_sync",             return_value={"components": 0, "sast": 0, "sca": 0}):
            from src.sync import run_sync_cycle
            run_sync_cycle(settings)
        mock_filter.assert_called_once_with(raw, settings)

    def test_passes_qualified_to_build_component_records(self, settings):
        qualified = [_make_sast(1)]
        with patch("src.sync.fetch_open_findings", return_value=qualified), \
             patch("src.sync.apply_filters",        return_value=qualified), \
             patch("src.sync.build_component_records", return_value=[]) as mock_comp, \
             patch("src.sync.build_vuln_records",   return_value=([], [])), \
             patch("src.sync.run_sync",             return_value={"components": 0, "sast": 0, "sca": 0}):
            from src.sync import run_sync_cycle
            run_sync_cycle(settings)
        mock_comp.assert_called_once_with(qualified)

    def test_passes_qualified_to_build_vuln_records(self, settings):
        qualified = [_make_sca(2)]
        with patch("src.sync.fetch_open_findings", return_value=qualified), \
             patch("src.sync.apply_filters",        return_value=qualified), \
             patch("src.sync.build_component_records", return_value=[]), \
             patch("src.sync.build_vuln_records",   return_value=([], [])) as mock_vuln, \
             patch("src.sync.run_sync",             return_value={"components": 0, "sast": 0, "sca": 0}):
            from src.sync import run_sync_cycle
            run_sync_cycle(settings)
        mock_vuln.assert_called_once_with(qualified)

    def test_passes_records_to_run_sync(self, settings):
        comps = [{"uniqueId": "c1"}]
        sast  = [{"uniqueId": "s1"}]
        sca   = [{"uniqueId": "sc1"}]
        with patch("src.sync.fetch_open_findings", return_value=[_make_sast(1)]), \
             patch("src.sync.apply_filters",        return_value=[_make_sast(1)]), \
             patch("src.sync.build_component_records", return_value=comps), \
             patch("src.sync.build_vuln_records",   return_value=(sast, sca)), \
             patch("src.sync.run_sync",             return_value={"components": 1, "sast": 1, "sca": 1}) as mock_sync:
            from src.sync import run_sync_cycle
            run_sync_cycle(settings)
        mock_sync.assert_called_once_with(settings, comps, sast, sca)


# ── TestRunSyncCycle — summary dict ──────────────────────────────────────────

class TestRunSyncCycleSummary:
    """The returned dict contains the right keys with consistent values."""

    def _run(self, settings, raw, qualified, sync_counts):
        comps, sast, sca = [], [], []
        with patch("src.sync.fetch_open_findings", return_value=raw), \
             patch("src.sync.apply_filters",        return_value=qualified), \
             patch("src.sync.build_component_records", return_value=comps), \
             patch("src.sync.build_vuln_records",   return_value=(sast, sca)), \
             patch("src.sync.run_sync",             return_value=sync_counts):
            from src.sync import run_sync_cycle
            return run_sync_cycle(settings)

    def test_summary_has_all_required_keys(self, settings):
        result = self._run(settings, [], [], {"components": 0, "sast": 0, "sca": 0})
        assert set(result.keys()) == {"fetched", "qualified", "dropped", "components", "sast", "sca"}

    def test_fetched_equals_len_raw(self, settings):
        raw = [_make_sast(i) for i in range(7)]
        result = self._run(settings, raw, raw, {"components": 7, "sast": 7, "sca": 0})
        assert result["fetched"] == 7

    def test_qualified_equals_len_qualified(self, settings):
        raw       = [_make_sast(i) for i in range(10)]
        qualified = raw[:6]
        result = self._run(settings, raw, qualified, {"components": 6, "sast": 5, "sca": 1})
        assert result["qualified"] == 6

    def test_dropped_equals_raw_minus_qualified(self, settings):
        raw       = [_make_sast(i) for i in range(10)]
        qualified = raw[:6]
        result = self._run(settings, raw, qualified, {"components": 6, "sast": 5, "sca": 1})
        assert result["dropped"] == 4

    def test_dropped_zero_when_all_qualify(self, settings):
        raw = [_make_sast(1), _make_sca(2)]
        result = self._run(settings, raw, raw, {"components": 2, "sast": 1, "sca": 1})
        assert result["dropped"] == 0

    def test_sync_counts_merged_into_summary(self, settings):
        sync_counts = {"components": 3, "sast": 2, "sca": 1}
        result = self._run(settings, [], [], sync_counts)
        assert result["components"] == 3
        assert result["sast"] == 2
        assert result["sca"] == 1

    def test_run_sync_exception_propagates(self, settings):
        with patch("src.sync.fetch_open_findings", return_value=[_make_sast(1)]), \
             patch("src.sync.apply_filters",        return_value=[_make_sast(1)]), \
             patch("src.sync.build_component_records", return_value=[]), \
             patch("src.sync.build_vuln_records",   return_value=([], [])), \
             patch("src.sync.run_sync",             side_effect=RuntimeError("boom")):
            from src.sync import run_sync_cycle
            with pytest.raises(RuntimeError, match="boom"):
                run_sync_cycle(settings)

    def test_fetch_exception_propagates(self, settings):
        import httpx
        with patch("src.sync.fetch_open_findings", side_effect=httpx.HTTPStatusError(
            "403", request=MagicMock(), response=MagicMock()
        )):
            from src.sync import run_sync_cycle
            with pytest.raises(httpx.HTTPStatusError):
                run_sync_cycle(settings)
