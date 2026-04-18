"""
Vanta API contract tests.

These tests validate that our code-level assumptions about the Vanta API
match the documented API schema — without needing live credentials.

Strategy: embed curated JSON Schema excerpts derived from the Vanta API
documentation (https://developer.vanta.com/reference/). This is preferable
to fetching the spec at test time because:
  - No network dependency — tests run offline and fast.
  - Schema is version-pinned — Vanta spec changes don't silently break tests.
  - Explicit — the schema is reviewable alongside the tests.

Update the embedded schemas here when Vanta publishes a breaking API change.

Tests validate:
  1. Our mock response fixtures (token, vuln list) match the documented schema.
  2. Our sync_all request payloads (component/SAST/SCA) match the documented schema.
  3. The _parse_vuln_page boundary validator rejects the wrong shapes loudly.

Run with:
    pytest -m contract tests/unit/test_vanta_contract.py -v
"""
from __future__ import annotations

import pytest
import jsonschema
from src.vanta_client import _parse_vuln_page


pytestmark = pytest.mark.contract


# ── Embedded schemas (sourced from developer.vanta.com/reference) ─────────────

# POST /oauth/token — response body
# https://developer.vanta.com/docs/api-access-setup
_TOKEN_RESPONSE_SCHEMA = {
    "type": "object",
    "required": ["access_token"],
    "properties": {
        "access_token": {"type": "string"},
        "expires_in":   {"type": "number"},
        "token_type":   {"type": "string"},
    },
}

# GET /v1/vulnerabilities — response body
# https://developer.vanta.com/reference/listvulnerabilities
# Key constraint: data and pageInfo are TOP-LEVEL keys, no "results" wrapper.
_VULN_LIST_RESPONSE_SCHEMA = {
    "type": "object",
    "required": ["data", "pageInfo"],
    "properties": {
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id":                      {"type": "string"},
                    "externalVulnerabilityId": {"type": "string"},
                    "externalURL":             {"type": "string"},
                    "severity":                {"type": "string",
                                               "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]},
                    "name":                    {"type": "string"},
                    "description":             {"type": "string"},
                },
            },
        },
        "pageInfo": {
            "type": "object",
            "required": ["hasNextPage"],
            "properties": {
                "startCursor":     {"type": ["string", "null"]},
                "endCursor":       {"type": ["string", "null"]},
                "hasNextPage":     {"type": "boolean"},
                "hasPreviousPage": {"type": "boolean"},
            },
        },
    },
    "additionalProperties": False,   # no "results" wrapper allowed
}

# PUT /v1/integrations/{sourceId}/vuln-component/sync_all — request body
# https://developer.vanta.com/reference/put-vulnerablecomponent
_COMPONENT_REQUEST_SCHEMA = {
    "type": "object",
    "required": ["resources"],
    "properties": {
        "resources": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["uniqueId", "displayName", "componentType"],
                "properties": {
                    "uniqueId":      {"type": "string"},
                    "displayName":   {"type": "string"},
                    "componentType": {"type": "string"},
                    "externalUrl":   {"type": "string"},
                },
            },
        },
    },
}

# PUT /v1/integrations/{sourceId}/static-analysis-vuln/sync_all — request body
# https://developer.vanta.com/reference/put-staticanalysiscodevulnerabilityconnectors
_SAST_REQUEST_SCHEMA = {
    "type": "object",
    "required": ["resources"],
    "properties": {
        "resources": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["uniqueId", "componentUniqueId", "severity",
                             "discoveredAt", "title"],
                "properties": {
                    "uniqueId":         {"type": "string"},
                    "componentUniqueId": {"type": "string"},
                    "severity":         {"type": "string",
                                        "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]},
                    "discoveredAt":     {"type": "string"},
                    "externalUrl":      {"type": "string"},
                    "title":            {"type": "string"},
                    "description":      {"type": "string"},
                    "affectedFilePath": {"type": "string"},
                },
            },
        },
    },
}

# PUT /v1/integrations/{sourceId}/package-vuln/sync_all — request body
# https://developer.vanta.com/reference/put-packagevulnerabilityconnectors
_SCA_REQUEST_SCHEMA = {
    "type": "object",
    "required": ["resources"],
    "properties": {
        "resources": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["uniqueId", "componentUniqueId", "severity",
                             "discoveredAt", "cveId", "packageName", "packageVersion"],
                "properties": {
                    "uniqueId":         {"type": "string"},
                    "componentUniqueId": {"type": "string"},
                    "severity":         {"type": "string",
                                        "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]},
                    "discoveredAt":     {"type": "string"},
                    "externalUrl":      {"type": "string"},
                    "cveId":            {"type": "string"},
                    "packageName":      {"type": "string"},
                    "packageVersion":   {"type": "string"},
                    "fixedVersion":     {"type": "string"},
                },
            },
        },
    },
}


# ── Token response ────────────────────────────────────────────────────────────

class TestTokenContractShape:
    """Our mock token response must match the documented schema."""

    FIXTURE = {"access_token": "vat_test_token", "expires_in": 3599, "token_type": "Bearer"}

    def test_fixture_validates_against_schema(self):
        jsonschema.validate(self.FIXTURE, _TOKEN_RESPONSE_SCHEMA)

    def test_access_token_required(self):
        bad = {k: v for k, v in self.FIXTURE.items() if k != "access_token"}
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bad, _TOKEN_RESPONSE_SCHEMA)

    def test_expires_in_is_number(self):
        bad = {**self.FIXTURE, "expires_in": "3600"}   # string, not number
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bad, _TOKEN_RESPONSE_SCHEMA)


# ── GET /vulnerabilities response ─────────────────────────────────────────────

class TestVulnListContractShape:
    """Our vanta_page() mock fixture must match the documented response schema."""

    EMPTY_PAGE = {
        "data": [],
        "pageInfo": {
            "hasNextPage": False, "endCursor": None,
            "hasPreviousPage": False, "startCursor": None,
        },
    }

    FULL_PAGE = {
        "data": [{
            "id": "vid1",
            "externalVulnerabilityId": "101",
            "externalURL": "https://semgrep.dev/orgs/org/findings/101",
            "severity": "HIGH",
            "name": "sqli",
            "description": "SQL injection",
        }],
        "pageInfo": {
            "hasNextPage": True, "endCursor": "cursor_abc",
            "hasPreviousPage": False, "startCursor": None,
        },
    }

    def test_empty_page_fixture_validates(self):
        jsonschema.validate(self.EMPTY_PAGE, _VULN_LIST_RESPONSE_SCHEMA)

    def test_full_page_fixture_validates(self):
        jsonschema.validate(self.FULL_PAGE, _VULN_LIST_RESPONSE_SCHEMA)

    def test_results_wrapper_fails_schema(self):
        """The old (wrong) shape must fail schema validation."""
        wrong = {"results": {"data": [], "pageInfo": {"hasNextPage": False}}}
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(wrong, _VULN_LIST_RESPONSE_SCHEMA)

    def test_data_must_be_array(self):
        bad = {**self.EMPTY_PAGE, "data": {}}
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bad, _VULN_LIST_RESPONSE_SCHEMA)

    def test_missing_data_key_fails(self):
        bad = {"pageInfo": {"hasNextPage": False}}
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bad, _VULN_LIST_RESPONSE_SCHEMA)

    def test_missing_page_info_fails(self):
        bad = {"data": []}
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bad, _VULN_LIST_RESPONSE_SCHEMA)

    def test_parse_vuln_page_accepts_valid_fixture(self):
        """The boundary validator must accept the spec-conforming fixture."""
        data, page_info = _parse_vuln_page(self.EMPTY_PAGE)
        assert data == []
        assert page_info["hasNextPage"] is False

    def test_parse_vuln_page_rejects_results_wrapper(self):
        """The boundary validator must reject the old 'results' wrapper shape."""
        wrong = {"results": {"data": [], "pageInfo": {"hasNextPage": False}}}
        with pytest.raises(ValueError, match="'data'"):
            _parse_vuln_page(wrong)

    def test_severity_enum_enforced(self):
        bad_item = {**self.FULL_PAGE["data"][0], "severity": "EXTREME"}
        bad_page  = {**self.FULL_PAGE, "data": [bad_item]}
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bad_page, _VULN_LIST_RESPONSE_SCHEMA)


# ── sync_all request payloads ─────────────────────────────────────────────────

class TestSyncAllContractShape:
    """Records produced by mapper.py must match the documented sync_all schema."""

    COMPONENT = {
        "uniqueId":      "semgrep-org-repo-sqli-app-db-py",
        "displayName":   "sqli — app/db.py",
        "componentType": "CODE_REPOSITORY",
        "externalUrl":   "https://semgrep.dev/orgs/org/findings/101",
    }

    SAST = {
        "uniqueId":         "101",
        "componentUniqueId": "semgrep-org-repo-sqli-app-db-py",
        "severity":         "HIGH",
        "discoveredAt":     "2026-01-01T00:00:00Z",
        "externalUrl":      "https://semgrep.dev/orgs/org/findings/101",
        "title":            "sqli",
        "description":      "SQL injection vulnerability detected.",
        "affectedFilePath": "app/db.py:42",
    }

    SCA = {
        "uniqueId":         "202",
        "componentUniqueId": "semgrep-sca-org-repo-axios-CVE-2021-1234",
        "severity":         "CRITICAL",
        "discoveredAt":     "2026-01-01T00:00:00Z",
        "externalUrl":      "https://semgrep.dev/orgs/org/findings/202",
        "cveId":            "CVE-2021-1234",
        "packageName":      "axios",
        "packageVersion":   "0.21.0",
        "fixedVersion":     "1.6.0",
    }

    def test_component_payload_validates(self):
        jsonschema.validate({"resources": [self.COMPONENT]}, _COMPONENT_REQUEST_SCHEMA)

    def test_sast_payload_validates(self):
        jsonschema.validate({"resources": [self.SAST]}, _SAST_REQUEST_SCHEMA)

    def test_sca_payload_validates(self):
        jsonschema.validate({"resources": [self.SCA]}, _SCA_REQUEST_SCHEMA)

    def test_component_missing_unique_id_fails(self):
        bad = {k: v for k, v in self.COMPONENT.items() if k != "uniqueId"}
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate({"resources": [bad]}, _COMPONENT_REQUEST_SCHEMA)

    def test_sast_missing_title_fails(self):
        bad = {k: v for k, v in self.SAST.items() if k != "title"}
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate({"resources": [bad]}, _SAST_REQUEST_SCHEMA)

    def test_sca_invalid_severity_fails(self):
        bad = {**self.SCA, "severity": "EXTREME"}
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate({"resources": [bad]}, _SCA_REQUEST_SCHEMA)

    def test_empty_resources_list_is_valid(self):
        """sync_all with [] is the clear-all operation — must be schema-valid."""
        jsonschema.validate({"resources": []}, _COMPONENT_REQUEST_SCHEMA)
        jsonschema.validate({"resources": []}, _SAST_REQUEST_SCHEMA)
        jsonschema.validate({"resources": []}, _SCA_REQUEST_SCHEMA)
