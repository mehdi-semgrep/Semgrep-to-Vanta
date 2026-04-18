"""
Integration test conftest — credential guards and live fixtures.

Tests marked @pytest.mark.semgrep need SEMGREP_APP_TOKEN + SEMGREP_DEPLOYMENT_SLUG.
Tests marked @pytest.mark.vanta also need VANTA_CLIENT_ID, VANTA_CLIENT_SECRET,
and VANTA_SOURCE_ID.

If the required env vars are absent the test collection skips those tests
automatically (via the autouse skip_without_semgrep / skip_without_vanta
fixtures below). Run the suites explicitly:

    # Semgrep-only (no Vanta credentials needed):
    pytest -m semgrep

    # Full integration (all credentials required):
    pytest -m vanta
"""
import os
import pytest

from src.config import Settings


# ── Credential availability ───────────────────────────────────────────────────

def _has_semgrep() -> bool:
    return bool(
        os.environ.get("SEMGREP_APP_TOKEN")
        and os.environ.get("SEMGREP_DEPLOYMENT_SLUG")
    )


def _has_vanta() -> bool:
    return _has_semgrep() and bool(
        os.environ.get("VANTA_CLIENT_ID")
        and os.environ.get("VANTA_CLIENT_SECRET")
        and os.environ.get("VANTA_SOURCE_ID")
    )


# ── Auto-skip hooks ───────────────────────────────────────────────────────────

def pytest_runtest_setup(item):
    """Skip tests that need credentials we don't have."""
    if item.get_closest_marker("semgrep") and not _has_semgrep():
        pytest.skip(
            "Skipped: SEMGREP_APP_TOKEN and/or SEMGREP_DEPLOYMENT_SLUG not set. "
            "Export them to run Semgrep integration tests."
        )
    if item.get_closest_marker("vanta") and not _has_vanta():
        pytest.skip(
            "Skipped: one or more Vanta env vars missing "
            "(VANTA_CLIENT_ID, VANTA_CLIENT_SECRET, VANTA_SOURCE_ID). "
            "Export all credentials to run Vanta integration tests."
        )


# ── Settings fixture (live) ───────────────────────────────────────────────────

@pytest.fixture(scope="session")
def live_settings() -> Settings:
    """
    Load real credentials from environment for integration tests.
    Any test using this fixture requires all five env vars to be set.
    """
    if not _has_semgrep():
        pytest.skip("Live settings require SEMGREP_APP_TOKEN + SEMGREP_DEPLOYMENT_SLUG")
    from src.config import load_settings
    return load_settings()


@pytest.fixture(scope="session")
def semgrep_settings() -> Settings:
    """Settings fixture that only requires Semgrep credentials."""
    if not _has_semgrep():
        pytest.skip("Requires SEMGREP_APP_TOKEN + SEMGREP_DEPLOYMENT_SLUG")
    import os
    from src.config import Settings
    return Settings(
        semgrep_token=os.environ["SEMGREP_APP_TOKEN"],
        semgrep_deployment_slug=os.environ["SEMGREP_DEPLOYMENT_SLUG"],
        # Placeholder Vanta values — not used by Semgrep-only tests
        vanta_client_id="placeholder",
        vanta_client_secret="placeholder",
        vanta_source_id="placeholder",
    )
