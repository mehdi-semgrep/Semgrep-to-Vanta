"""
Unit tests for src/filter.py

Pure functions — no credentials, no network, no I/O.
"""
import pytest
from src.config import Settings
from src.filter import apply_filters, _reachability_gate, _confidence_gate, _ai_verdict_gate


@pytest.fixture
def default_settings():
    return Settings(
        semgrep_token="x", semgrep_deployment_slug="y",
        vanta_client_id="a", vanta_client_secret="b", vanta_source_id="c",
    )


@pytest.fixture
def empty_confidence_settings():
    return Settings(
        semgrep_token="x", semgrep_deployment_slug="y",
        vanta_client_id="a", vanta_client_secret="b", vanta_source_id="c",
        min_confidence=frozenset(),
    )


# ── Reachability gate ─────────────────────────────────────────────────────────

class TestReachabilityGate:
    def test_drops_unreachable_sca(self):
        findings = [{"issue_id": 1, "issue_type": "sca", "reachability": "unreachable"}]
        assert _reachability_gate(findings) == []

    def test_keeps_always_reachable_sca(self):
        f = {"issue_id": 1, "issue_type": "sca", "reachability": "always_reachable"}
        assert _reachability_gate([f]) == [f]

    def test_keeps_conditionally_reachable_sca(self):
        f = {"issue_id": 1, "issue_type": "sca", "reachability": "conditionally_reachable"}
        assert _reachability_gate([f]) == [f]

    def test_keeps_no_reachability_analysis_sca(self):
        f = {"issue_id": 1, "issue_type": "sca", "reachability": "no_reachability_analysis"}
        assert _reachability_gate([f]) == [f]

    def test_keeps_sca_with_missing_reachability_field(self):
        # Absent reachability → defaults to no_reachability_analysis → kept
        f = {"issue_id": 1, "issue_type": "sca"}
        assert _reachability_gate([f]) == [f]

    def test_keeps_sast_regardless_of_reachability(self):
        f = {"issue_id": 1, "issue_type": "sast", "reachability": "unreachable"}
        assert _reachability_gate([f]) == [f]

    def test_keeps_sast_with_no_reachability(self):
        f = {"issue_id": 1, "issue_type": "sast"}
        assert _reachability_gate([f]) == [f]

    def test_mixed_findings_only_drops_unreachable_sca(self):
        reachable_sca  = {"issue_id": 1, "issue_type": "sca",  "reachability": "always_reachable"}
        unreachable_sca = {"issue_id": 2, "issue_type": "sca", "reachability": "unreachable"}
        sast           = {"issue_id": 3, "issue_type": "sast"}
        result = _reachability_gate([reachable_sca, unreachable_sca, sast])
        assert len(result) == 2
        ids = {f["issue_id"] for f in result}
        assert ids == {1, 3}

    def test_empty_input(self):
        assert _reachability_gate([]) == []


# ── Confidence gate ───────────────────────────────────────────────────────────

class TestConfidenceGate:
    def test_drops_low_confidence_when_min_is_high(self, default_settings):
        # default min_confidence = {"high"}
        f = {"issue_id": 1, "metadata": {"confidence": "LOW"}}
        assert _confidence_gate([f], default_settings) == []

    def test_drops_medium_confidence_when_min_is_high(self, default_settings):
        f = {"issue_id": 1, "metadata": {"confidence": "MEDIUM"}}
        assert _confidence_gate([f], default_settings) == []

    def test_keeps_high_confidence_when_min_is_high(self, default_settings):
        f = {"issue_id": 1, "metadata": {"confidence": "HIGH"}}
        assert _confidence_gate([f], default_settings) == [f]

    def test_case_insensitive_api_uppercase_config_lowercase(self, default_settings):
        # API returns uppercase, config stores lowercase — must normalise both sides
        f = {"issue_id": 1, "metadata": {"confidence": "HIGH"}}
        assert _confidence_gate([f], default_settings) == [f]

    def test_none_confidence_passes_through(self, default_settings):
        f = {"issue_id": 1, "metadata": {"confidence": None}}
        assert _confidence_gate([f], default_settings) == [f]

    def test_absent_metadata_passes_through(self, default_settings):
        f = {"issue_id": 1}
        assert _confidence_gate([f], default_settings) == [f]

    def test_absent_confidence_key_passes_through(self, default_settings):
        f = {"issue_id": 1, "metadata": {}}
        assert _confidence_gate([f], default_settings) == [f]

    def test_empty_min_confidence_passes_all(self, empty_confidence_settings):
        findings = [
            {"issue_id": 1, "metadata": {"confidence": "LOW"}},
            {"issue_id": 2, "metadata": {"confidence": "HIGH"}},
        ]
        assert _confidence_gate(findings, empty_confidence_settings) == findings

    def test_multi_value_threshold(self):
        settings = Settings(
            semgrep_token="x", semgrep_deployment_slug="y",
            vanta_client_id="a", vanta_client_secret="b", vanta_source_id="c",
            min_confidence=frozenset({"high", "medium"}),
        )
        low    = {"issue_id": 1, "metadata": {"confidence": "LOW"}}
        medium = {"issue_id": 2, "metadata": {"confidence": "MEDIUM"}}
        high   = {"issue_id": 3, "metadata": {"confidence": "HIGH"}}
        result = _confidence_gate([low, medium, high], settings)
        assert {f["issue_id"] for f in result} == {2, 3}


# ── AI verdict gate ───────────────────────────────────────────────────────────

class TestAiVerdictGate:
    def test_drops_false_positive(self):
        f = {"issue_id": 1, "assistant_decision": "false_positive"}
        assert _ai_verdict_gate([f]) == []

    def test_keeps_true_positive(self):
        f = {"issue_id": 1, "assistant_decision": "true_positive"}
        assert _ai_verdict_gate([f]) == [f]

    def test_keeps_none_verdict(self):
        # None means no AI verdict yet — conservative pass-through
        f = {"issue_id": 1, "assistant_decision": None}
        assert _ai_verdict_gate([f]) == [f]

    def test_keeps_absent_verdict_field(self):
        f = {"issue_id": 1}
        assert _ai_verdict_gate([f]) == [f]

    def test_empty_input(self):
        assert _ai_verdict_gate([]) == []


# ── apply_filters integration ─────────────────────────────────────────────────

class TestApplyFilters:
    def test_claude_md_scenario(self, default_settings):
        """The exact scenario from CLAUDE.md verification step 2."""
        findings = [
            # SCA unreachable — dropped by reachability gate
            {"issue_id": 1, "issue_type": "sca", "reachability": "unreachable",
             "severity": "high", "assistant_decision": None},
            # SAST false positive — dropped by AI gate
            {"issue_id": 2, "issue_type": "sast", "severity": "high",
             "assistant_decision": "false_positive"},
            # SAST true positive — passes all gates
            {"issue_id": 3, "issue_type": "sast", "severity": "critical",
             "assistant_decision": "true_positive", "rule_name": "sqli",
             "rule_message": "SQL injection", "location": {"file_path": "app.py", "line": 42},
             "repository": {"name": "org/repo"}, "first_seen_scan_at": "2026-01-01T00:00:00Z"},
            # SCA reachable — passes all gates
            {"issue_id": 4, "issue_type": "sca", "reachability": "always_reachable",
             "severity": "critical", "assistant_decision": None,
             "dependency": {"package": "axios", "version": "0.21.0", "safe_version": "1.6.0"},
             "cve_ids": ["CVE-2021-1234"], "repository": {"name": "org/repo"},
             "first_seen_scan_at": "2026-01-01T00:00:00Z"},
        ]
        qualified = apply_filters(findings, default_settings)
        assert len(qualified) == 2
        assert all(f["issue_id"] in (3, 4) for f in qualified)

    def test_gates_applied_in_order(self, default_settings):
        """Reachability runs before confidence before AI."""
        # A finding dropped by the reachability gate should never reach the AI gate
        f = {"issue_id": 1, "issue_type": "sca", "reachability": "unreachable",
             "assistant_decision": "true_positive"}
        result = apply_filters([f], default_settings)
        assert result == []

    def test_empty_input(self, default_settings):
        assert apply_filters([], default_settings) == []

    def test_all_pass(self, default_settings, sast_finding, sca_finding):
        result = apply_filters([sast_finding, sca_finding], default_settings)
        assert len(result) == 2

    def test_confidence_gate_drops_low(self, default_settings):
        f = {"issue_id": 1, "issue_type": "sast", "assistant_decision": None,
             "metadata": {"confidence": "LOW"}}
        assert apply_filters([f], default_settings) == []
