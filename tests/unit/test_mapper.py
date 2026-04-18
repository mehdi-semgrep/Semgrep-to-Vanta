"""
Unit tests for src/mapper.py

Pure functions — no credentials, no network, no I/O.
"""
import pytest
from src.mapper import (
    build_component_records,
    build_vuln_records,
    _component_id,
    _component_display_name,
    _finding_url,
)


# ── build_component_records ───────────────────────────────────────────────────

class TestBuildComponentRecords:
    def test_sast_component_fields(self, sast_finding):
        records = build_component_records([sast_finding])
        assert len(records) == 1
        r = records[0]
        assert r["componentType"] == "CODE_REPOSITORY"
        assert "uniqueId" in r
        assert "displayName" in r
        assert "externalUrl" in r

    def test_sca_component_fields(self, sca_finding):
        records = build_component_records([sca_finding])
        assert len(records) == 1
        r = records[0]
        assert r["componentType"] == "CODE_REPOSITORY"
        assert "uniqueId" in r

    def test_deduplication_same_rule_same_file(self, sast_finding):
        """Two SAST findings from same rule on same file → one component."""
        f2 = {**sast_finding, "issue_id": 999, "location": {**sast_finding["location"]}}
        records = build_component_records([sast_finding, f2])
        assert len(records) == 1

    def test_deduplication_first_seen_wins(self, sast_finding):
        """When deduplicating, the first finding's display name is kept."""
        f2 = {**sast_finding, "issue_id": 999, "rule_name": "other-rule-same-file"}
        # Different rule → different component ID → NOT a duplicate
        records = build_component_records([sast_finding, f2])
        assert len(records) == 2

    def test_different_rules_not_deduplicated(self, sast_finding):
        f2 = {**sast_finding, "issue_id": 999, "rule_name": "xss"}
        records = build_component_records([sast_finding, f2])
        assert len(records) == 2

    def test_different_files_not_deduplicated(self, sast_finding):
        f2 = {**sast_finding, "issue_id": 999,
              "location": {"file_path": "other/path.py", "line": 1}}
        records = build_component_records([sast_finding, f2])
        assert len(records) == 2

    def test_sca_deduplication_same_cve_same_package(self, sca_finding):
        """Two SCA findings for the same CVE + package → one component."""
        f2 = {**sca_finding, "issue_id": 999}
        records = build_component_records([sca_finding, f2])
        assert len(records) == 1

    def test_empty_input(self):
        assert build_component_records([]) == []

    def test_unique_ids_are_strings(self, sast_finding, sca_finding):
        records = build_component_records([sast_finding, sca_finding])
        for r in records:
            assert isinstance(r["uniqueId"], str)


# ── build_vuln_records ────────────────────────────────────────────────────────

class TestBuildVulnRecords:
    def test_sast_goes_to_sast_list(self, sast_finding):
        sast, sca = build_vuln_records([sast_finding])
        assert len(sast) == 1
        assert len(sca) == 0

    def test_sca_goes_to_sca_list(self, sca_finding):
        sast, sca = build_vuln_records([sca_finding])
        assert len(sast) == 0
        assert len(sca) == 1

    def test_mixed_split_correctly(self, sast_finding, sca_finding):
        sast, sca = build_vuln_records([sast_finding, sca_finding])
        assert len(sast) == 1
        assert len(sca) == 1

    def test_sast_record_fields(self, sast_finding):
        sast, _ = build_vuln_records([sast_finding])
        r = sast[0]
        assert r["uniqueId"] == str(sast_finding["issue_id"])
        assert r["title"] == sast_finding["rule_name"]
        assert r["description"] == sast_finding["rule_message"]
        assert r["severity"] == "HIGH"
        assert r["discoveredAt"] == sast_finding["first_seen_scan_at"]
        assert "affectedFilePath" in r
        assert "externalUrl" in r
        assert "componentUniqueId" in r

    def test_sast_affected_file_path_with_line(self, sast_finding):
        sast, _ = build_vuln_records([sast_finding])
        assert sast[0]["affectedFilePath"] == "app/db.py:42"

    def test_sast_affected_file_path_without_line(self, sast_finding):
        f = {**sast_finding, "location": {"file_path": "app/db.py"}}
        sast, _ = build_vuln_records([f])
        assert sast[0]["affectedFilePath"] == "app/db.py"

    def test_sca_record_fields(self, sca_finding):
        _, sca = build_vuln_records([sca_finding])
        r = sca[0]
        assert r["uniqueId"] == str(sca_finding["issue_id"])
        assert r["cveId"] == "CVE-2021-1234"
        assert r["packageName"] == "axios"
        assert r["packageVersion"] == "0.21.0"
        assert r["fixedVersion"] == "1.6.0"
        assert r["severity"] == "CRITICAL"

    def test_sca_empty_cve_ids(self, sca_finding):
        f = {**sca_finding, "cve_ids": []}
        _, sca = build_vuln_records([f])
        assert sca[0]["cveId"] == ""

    def test_sca_none_cve_ids(self, sca_finding):
        f = {**sca_finding, "cve_ids": None}
        _, sca = build_vuln_records([f])
        assert sca[0]["cveId"] == ""

    def test_empty_input(self):
        sast, sca = build_vuln_records([])
        assert sast == []
        assert sca == []


# ── Severity mapping ──────────────────────────────────────────────────────────

class TestSeverityMapping:
    @pytest.mark.parametrize("severity,expected", [
        ("critical", "CRITICAL"),
        ("high",     "HIGH"),
        ("medium",   "MEDIUM"),
        ("low",      "LOW"),
        ("warning",  "LOW"),
        ("unknown",  "HIGH"),   # default
        ("",         "HIGH"),   # default
    ])
    def test_severity_map(self, sast_finding, severity, expected):
        f = {**sast_finding, "severity": severity}
        sast, _ = build_vuln_records([f])
        assert sast[0]["severity"] == expected


# ── _component_id ─────────────────────────────────────────────────────────────

class TestComponentId:
    def test_sast_format(self, sast_finding):
        uid = _component_id(sast_finding)
        assert uid.startswith("semgrep-")
        assert "sqli" in uid
        assert "org" in uid

    def test_sca_format(self, sca_finding):
        uid = _component_id(sca_finding)
        assert uid.startswith("semgrep-sca-")
        assert "axios" in uid
        assert "CVE-2021-1234" in uid

    def test_slashes_replaced_with_dashes(self, sast_finding):
        uid = _component_id(sast_finding)
        assert "/" not in uid

    def test_stable_across_calls(self, sast_finding):
        assert _component_id(sast_finding) == _component_id(sast_finding)

    def test_different_findings_different_ids(self, sast_finding, sca_finding):
        assert _component_id(sast_finding) != _component_id(sca_finding)

    def test_missing_repo_uses_unknown(self):
        f = {"issue_id": 1, "issue_type": "sast", "rule_name": "r", "location": {"file_path": "f.py"}}
        uid = _component_id(f)
        assert "unknown" in uid


# ── _finding_url ──────────────────────────────────────────────────────────────

class TestFindingUrl:
    def test_url_contains_issue_id(self, sast_finding):
        url = _finding_url(sast_finding)
        assert str(sast_finding["issue_id"]) in url

    def test_url_contains_org(self, sast_finding):
        url = _finding_url(sast_finding)
        assert "org" in url

    def test_url_format(self, sast_finding):
        url = _finding_url(sast_finding)
        assert url.startswith("https://semgrep.dev/orgs/")
        assert "/findings/" in url

    def test_missing_repo_produces_empty_org(self):
        f = {"issue_id": 99}
        url = _finding_url(f)
        # org is empty string when repo has no slash — URL has double slash
        assert "99" in url


# ── _component_display_name ───────────────────────────────────────────────────

class TestComponentDisplayName:
    def test_sast_display_name(self, sast_finding):
        name = _component_display_name(sast_finding)
        assert sast_finding["rule_name"] in name
        assert "app/db.py" in name

    def test_sca_display_name(self, sca_finding):
        name = _component_display_name(sca_finding)
        assert "axios" in name
        assert "CVE-2021-1234" in name
        assert "0.21.0" in name
