"""
Shared pytest fixtures for both unit and integration test suites.
"""
import pytest
from src.config import Settings


# ── Canonical Settings fixture ────────────────────────────────────────────────

@pytest.fixture
def settings():
    """Minimal Settings object suitable for unit tests (no real credentials)."""
    return Settings(
        semgrep_token="sg-test-token",
        semgrep_deployment_slug="test-org",
        vanta_client_id="test-client-id",
        vanta_client_secret="test-client-secret",
        vanta_source_id="test-source-id",
    )


# ── Sample finding fixtures ───────────────────────────────────────────────────

@pytest.fixture
def sast_finding():
    """A passing SAST finding — high confidence, true positive, high severity."""
    return {
        "issue_id": 101,
        "issue_type": "sast",
        "severity": "high",
        "assistant_decision": "true_positive",
        "rule_name": "sqli",
        "rule_message": "SQL injection vulnerability detected.",
        "location": {"file_path": "app/db.py", "line": 42},
        "repository": {"name": "org/repo"},
        "first_seen_scan_at": "2026-01-01T00:00:00Z",
        "metadata": {"confidence": "HIGH"},
    }


@pytest.fixture
def sca_finding():
    """A passing SCA finding — reachable, critical severity."""
    return {
        "issue_id": 202,
        "issue_type": "sca",
        "severity": "critical",
        "reachability": "always_reachable",
        "assistant_decision": None,
        "dependency": {
            "package": "axios",
            "version": "0.21.0",
            "safe_version": "1.6.0",
        },
        "cve_ids": ["CVE-2021-1234"],
        "repository": {"name": "org/repo"},
        "first_seen_scan_at": "2026-01-01T00:00:00Z",
    }


@pytest.fixture
def unreachable_sca_finding():
    """An SCA finding that should be dropped by the reachability gate."""
    return {
        "issue_id": 303,
        "issue_type": "sca",
        "severity": "high",
        "reachability": "unreachable",
        "assistant_decision": None,
        "dependency": {"package": "lodash", "version": "4.17.0", "safe_version": "4.17.21"},
        "cve_ids": ["CVE-2020-9999"],
        "repository": {"name": "org/repo"},
        "first_seen_scan_at": "2026-01-01T00:00:00Z",
    }


@pytest.fixture
def false_positive_finding():
    """A SAST finding that should be dropped by the AI verdict gate."""
    return {
        "issue_id": 404,
        "issue_type": "sast",
        "severity": "high",
        "assistant_decision": "false_positive",
        "rule_name": "xss",
        "rule_message": "Potential XSS",
        "location": {"file_path": "app/views.py", "line": 10},
        "repository": {"name": "org/repo"},
        "first_seen_scan_at": "2026-01-01T00:00:00Z",
    }


# ── Vanta cache reset ─────────────────────────────────────────────────────────

@pytest.fixture(autouse=False)
def reset_vanta_caches():
    """Reset vanta_client module-level caches before and after each test.

    Not autouse — only applied in test_vanta_client.py via explicit use or
    a local autouse fixture in that module's conftest.
    """
    import src.vanta_client as vc
    vc._token_cache.clear()
    vc._sync_counts_cache.clear()
    yield
    vc._token_cache.clear()
    vc._sync_counts_cache.clear()


# ── Vanta page response helper ────────────────────────────────────────────────

def vanta_page(items: list, has_next: bool = False, end_cursor: str | None = None) -> dict:
    """
    Build a Vanta-shaped paginated response dict.

    Shape matches the Vanta OpenAPI spec for GET /v1/vulnerabilities:
        {"data": [...], "pageInfo": {"endCursor": ..., "hasNextPage": bool, ...}}

    Note: there is NO outer "results" wrapper — the data and pageInfo are
    top-level keys in the response body.
    """
    return {
        "data": items,
        "pageInfo": {
            "hasNextPage": has_next,
            "endCursor": end_cursor,
            "hasPreviousPage": False,
            "startCursor": None,
        },
    }
