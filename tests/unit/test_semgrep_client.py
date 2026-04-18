"""
Unit tests for src/semgrep_client.py

All HTTP calls are mocked with respx. No credentials required.
"""
import pytest
import httpx
import respx
from src.semgrep_client import fetch_open_findings, triage_findings


FINDINGS_URL = "https://semgrep.dev/api/v1/deployments/test-org/findings"
TRIAGE_URL   = "https://semgrep.dev/api/v1/deployments/test-org/findings/triage"


def _make_finding(issue_id: int, issue_type: str = "sast") -> dict:
    """Produce a real Semgrep API v1 shaped finding (raw, pre-normalization)."""
    return {"id": issue_id, "severity": "high", "confidence": "high",
            "created_at": "2026-01-01T00:00:00Z", "rule_name": "test-rule",
            "rule_message": "msg", "location": {"file_path": "f.py", "line": 1},
            "repository": {"name": "org/repo"}, "triage_state": "untriaged",
            "assistant": {"autotriage": {"verdict": None}}}


# ── fetch_open_findings ───────────────────────────────────────────────────────

class TestFetchOpenFindings:
    @respx.mock
    def test_single_page_returns_all_findings(self, settings):
        findings = [_make_finding(i) for i in range(5)]
        respx.get(FINDINGS_URL).mock(
            return_value=httpx.Response(200, json={"findings": findings})
        )
        result = fetch_open_findings(settings)
        # After normalization the result has extra keys; check count and IDs only.
        assert len(result) == 5
        assert [r["issue_id"] for r in result] == list(range(5))

    @respx.mock
    def test_pagination_fetches_all_pages(self, settings):
        """When first page is full (100 items), next page is fetched."""
        page1 = [_make_finding(i) for i in range(100)]
        page2 = [_make_finding(i) for i in range(100, 115)]
        respx.get(FINDINGS_URL).mock(side_effect=[
            httpx.Response(200, json={"findings": page1}),
            httpx.Response(200, json={"findings": page2}),
        ])
        result = fetch_open_findings(settings)
        assert len(result) == 115

    @respx.mock
    def test_stops_pagination_when_page_smaller_than_page_size(self, settings):
        """A page with fewer than page_size items is the last page."""
        page1 = [_make_finding(i) for i in range(100)]
        page2 = [_make_finding(i) for i in range(100, 103)]
        respx.get(FINDINGS_URL).mock(side_effect=[
            httpx.Response(200, json={"findings": page1}),
            httpx.Response(200, json={"findings": page2}),
        ])
        result = fetch_open_findings(settings)
        assert len(result) == 103

    @respx.mock
    def test_empty_first_page_returns_empty_list(self, settings):
        respx.get(FINDINGS_URL).mock(
            return_value=httpx.Response(200, json={"findings": []})
        )
        result = fetch_open_findings(settings)
        assert result == []

    @respx.mock
    def test_correct_triage_state_param(self, settings):
        respx.get(FINDINGS_URL).mock(
            return_value=httpx.Response(200, json={"findings": []})
        )
        fetch_open_findings(settings)
        request = respx.calls.last.request
        assert "triage_state" in str(request.url)
        assert "open" in str(request.url)

    @respx.mock
    def test_correct_severity_param(self, settings):
        respx.get(FINDINGS_URL).mock(
            return_value=httpx.Response(200, json={"findings": []})
        )
        fetch_open_findings(settings)
        request = respx.calls.last.request
        assert "severity" in str(request.url)

    @respx.mock
    def test_http_error_raises(self, settings):
        respx.get(FINDINGS_URL).mock(
            return_value=httpx.Response(401, json={"error": "Unauthorized"})
        )
        with pytest.raises(httpx.HTTPStatusError):
            fetch_open_findings(settings)

    @respx.mock
    def test_authorization_header_sent(self, settings):
        respx.get(FINDINGS_URL).mock(
            return_value=httpx.Response(200, json={"findings": []})
        )
        fetch_open_findings(settings)
        request = respx.calls.last.request
        assert request.headers["Authorization"] == f"Bearer {settings.semgrep_token}"


# ── _normalize_finding ────────────────────────────────────────────────────────

class TestNormalizeFinding:
    """Verify the field-mapping layer between the raw API and our internal schema."""

    def _raw(self, **overrides) -> dict:
        base = {
            "id": 42,
            "severity": "high",
            "confidence": "medium",
            "created_at": "2026-03-01T00:00:00Z",
            "rule_name": "sqli",
            "rule_message": "SQL injection",
            "location": {"file_path": "app.py", "line": 10},
            "repository": {"name": "org/repo"},
            "triage_state": "untriaged",
            "assistant": {"autotriage": {"verdict": "true_positive"}},
        }
        return {**base, **overrides}

    def test_id_mapped_to_issue_id(self):
        from src.semgrep_client import _normalize_finding
        result = _normalize_finding(self._raw(id=99))
        assert result["issue_id"] == 99

    def test_sast_issue_type_when_no_dependency(self):
        from src.semgrep_client import _normalize_finding
        result = _normalize_finding(self._raw())
        assert result["issue_type"] == "sast"

    def test_sca_issue_type_when_dependency_present(self):
        from src.semgrep_client import _normalize_finding
        raw = self._raw()
        raw["dependency"] = {"package": "axios", "version": "0.21.0"}
        result = _normalize_finding(raw)
        assert result["issue_type"] == "sca"

    def test_created_at_mapped_to_first_seen_scan_at(self):
        from src.semgrep_client import _normalize_finding
        result = _normalize_finding(self._raw(created_at="2026-03-01T12:00:00Z"))
        assert result["first_seen_scan_at"] == "2026-03-01T12:00:00Z"

    def test_confidence_uppercased_into_metadata(self):
        from src.semgrep_client import _normalize_finding
        result = _normalize_finding(self._raw(confidence="medium"))
        assert result["metadata"]["confidence"] == "MEDIUM"

    def test_null_confidence_maps_to_none(self):
        from src.semgrep_client import _normalize_finding
        raw = self._raw()
        del raw["confidence"]
        result = _normalize_finding(raw)
        assert result["metadata"]["confidence"] is None

    def test_assistant_verdict_mapped_to_assistant_decision(self):
        from src.semgrep_client import _normalize_finding
        result = _normalize_finding(self._raw())
        assert result["assistant_decision"] == "true_positive"

    def test_no_autotriage_maps_to_none(self):
        from src.semgrep_client import _normalize_finding
        raw = self._raw()
        raw["assistant"] = {}
        result = _normalize_finding(raw)
        assert result["assistant_decision"] is None

    def test_no_assistant_maps_to_none(self):
        from src.semgrep_client import _normalize_finding
        raw = self._raw()
        del raw["assistant"]
        result = _normalize_finding(raw)
        assert result["assistant_decision"] is None

    def test_original_fields_preserved(self):
        from src.semgrep_client import _normalize_finding
        result = _normalize_finding(self._raw(id=7))
        assert result["id"] == 7          # original kept
        assert result["rule_name"] == "sqli"
        assert result["location"]["file_path"] == "app.py"


# ── triage_findings ───────────────────────────────────────────────────────────

class TestTriageFindings:
    @respx.mock
    def test_noop_on_empty_list(self, settings):
        """No HTTP request made when issue_ids is empty."""
        triage_findings(settings, [], "ignored")
        assert len(respx.calls) == 0

    @respx.mock
    def test_correct_body_with_reason(self, settings):
        respx.post(TRIAGE_URL).mock(return_value=httpx.Response(200, json={}))
        triage_findings(settings, [101, 202], "ignored", reason="acceptable_risk")
        body = respx.calls.last.request.content
        import json
        parsed = json.loads(body)
        assert parsed["issue_ids"] == [101, 202]
        assert parsed["new_triage_state"] == "ignored"
        assert parsed["reason"] == "acceptable_risk"

    @respx.mock
    def test_no_reason_field_when_empty(self, settings):
        respx.post(TRIAGE_URL).mock(return_value=httpx.Response(200, json={}))
        triage_findings(settings, [101], "open", reason="")
        import json
        parsed = json.loads(respx.calls.last.request.content)
        assert "reason" not in parsed

    @respx.mock
    def test_http_error_raises(self, settings):
        respx.post(TRIAGE_URL).mock(return_value=httpx.Response(403, json={}))
        with pytest.raises(httpx.HTTPStatusError):
            triage_findings(settings, [1], "ignored")

    @respx.mock
    def test_authorization_header_sent(self, settings):
        respx.post(TRIAGE_URL).mock(return_value=httpx.Response(200, json={}))
        triage_findings(settings, [1], "ignored")
        request = respx.calls.last.request
        assert request.headers["Authorization"] == f"Bearer {settings.semgrep_token}"
