"""
Unit tests for src/config.py

No credentials, no network. Tests settings loading, validation, and defaults.
"""
import os
import pytest
from src.config import Settings, load_settings


BASE_ENV = {
    "SEMGREP_APP_TOKEN":      "sgp_test",
    "SEMGREP_DEPLOYMENT_SLUG": "test-org",
    "VANTA_CLIENT_ID":        "vid",
    "VANTA_CLIENT_SECRET":    "vsecret",
    "VANTA_SOURCE_ID":        "vsource",
}


def _load(extra: dict | None = None, remove: list | None = None, monkeypatch=None):
    """Helper: set env vars and call load_settings()."""
    env = {**BASE_ENV, **(extra or {})}
    for k in (remove or []):
        env.pop(k, None)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    for k in (remove or []):
        monkeypatch.delenv(k, raising=False)
    return load_settings()


class TestLoadSettingsRequired:
    def test_all_required_vars_set(self, monkeypatch):
        s = _load(monkeypatch=monkeypatch)
        assert s.semgrep_token == "sgp_test"
        assert s.semgrep_deployment_slug == "test-org"
        assert s.vanta_client_id == "vid"
        assert s.vanta_client_secret == "vsecret"
        assert s.vanta_source_id == "vsource"

    @pytest.mark.parametrize("missing_var", [
        "SEMGREP_APP_TOKEN",
        "SEMGREP_DEPLOYMENT_SLUG",
        "VANTA_CLIENT_ID",
        "VANTA_CLIENT_SECRET",
        "VANTA_SOURCE_ID",
    ])
    def test_missing_required_var_raises(self, monkeypatch, missing_var):
        with pytest.raises(ValueError, match=missing_var):
            _load(remove=[missing_var], monkeypatch=monkeypatch)

    def test_error_message_contains_var_name(self, monkeypatch):
        with pytest.raises(ValueError) as exc_info:
            _load(remove=["SEMGREP_APP_TOKEN"], monkeypatch=monkeypatch)
        assert "SEMGREP_APP_TOKEN" in str(exc_info.value)


class TestLoadSettingsDefaults:
    def test_default_semgrep_base_url(self, monkeypatch):
        s = _load(monkeypatch=monkeypatch)
        assert s.semgrep_base_url == "https://semgrep.dev/api/v1"

    def test_default_vanta_base_url(self, monkeypatch):
        s = _load(monkeypatch=monkeypatch)
        assert s.vanta_base_url == "https://api.vanta.com/v1"

    def test_default_severity_threshold(self, monkeypatch):
        s = _load(monkeypatch=monkeypatch)
        assert s.severity_threshold == frozenset({"critical", "high"})

    def test_default_min_confidence(self, monkeypatch):
        s = _load(monkeypatch=monkeypatch)
        assert s.min_confidence == frozenset({"high"})

    def test_default_preflight_min_ratio(self, monkeypatch):
        s = _load(monkeypatch=monkeypatch)
        assert s.preflight_min_ratio == 0.70

    def test_default_preflight_min_records(self, monkeypatch):
        s = _load(monkeypatch=monkeypatch)
        assert s.preflight_min_records == 10

    def test_default_page_size(self, monkeypatch):
        s = _load(monkeypatch=monkeypatch)
        assert s.semgrep_page_size == 100


class TestLoadSettingsCustom:
    def test_custom_severity_threshold(self, monkeypatch):
        s = _load(extra={"SEVERITY_THRESHOLD": "critical,medium"}, monkeypatch=monkeypatch)
        assert s.severity_threshold == frozenset({"critical", "medium"})

    def test_custom_severity_single_value(self, monkeypatch):
        s = _load(extra={"SEVERITY_THRESHOLD": "critical"}, monkeypatch=monkeypatch)
        assert s.severity_threshold == frozenset({"critical"})

    def test_custom_min_confidence(self, monkeypatch):
        s = _load(extra={"MIN_CONFIDENCE": "high,medium"}, monkeypatch=monkeypatch)
        assert s.min_confidence == frozenset({"high", "medium"})

    def test_severity_threshold_strips_whitespace(self, monkeypatch):
        s = _load(extra={"SEVERITY_THRESHOLD": " critical , high "}, monkeypatch=monkeypatch)
        assert s.severity_threshold == frozenset({"critical", "high"})

    def test_empty_min_confidence_produces_empty_frozenset(self, monkeypatch):
        s = _load(extra={"MIN_CONFIDENCE": ""}, monkeypatch=monkeypatch)
        assert s.min_confidence == frozenset()


class TestSettingsFrozen:
    def test_settings_is_frozen(self):
        s = Settings(
            semgrep_token="x",
            semgrep_deployment_slug="y",
            vanta_client_id="a",
            vanta_client_secret="b",
            vanta_source_id="c",
        )
        with pytest.raises((AttributeError, TypeError)):
            s.semgrep_token = "modified"  # type: ignore[misc]
