"""
Unit tests for src/handler.py

Tests the Lambda entry point. run_sync_cycle and load_settings are mocked —
no network calls, no credentials required.
"""
import json
import pytest
from unittest.mock import patch, MagicMock


# ── Helpers ───────────────────────────────────────────────────────────────────

def _call_handler(event=None, context=None):
    """Import and call the handler, resetting module state first."""
    import src.handler as h
    h._settings = None          # reset warm-invocation cache between tests
    return h.handler(event or {}, context or MagicMock())


# ── TestHandlerSuccess ────────────────────────────────────────────────────────

class TestHandlerSuccess:
    def test_returns_200_on_success(self, settings):
        summary = {"fetched": 5, "qualified": 3, "dropped": 2,
                   "components": 3, "sast": 2, "sca": 1}
        with patch("src.handler.load_settings", return_value=settings), \
             patch("src.handler.run_sync_cycle", return_value=summary):
            result = _call_handler()
        assert result["statusCode"] == 200

    def test_body_is_valid_json(self, settings):
        summary = {"fetched": 5, "qualified": 3, "dropped": 2,
                   "components": 3, "sast": 2, "sca": 1}
        with patch("src.handler.load_settings", return_value=settings), \
             patch("src.handler.run_sync_cycle", return_value=summary):
            result = _call_handler()
        parsed = json.loads(result["body"])
        assert isinstance(parsed, dict)

    def test_body_contains_summary_fields(self, settings):
        summary = {"fetched": 10, "qualified": 7, "dropped": 3,
                   "components": 7, "sast": 5, "sca": 2}
        with patch("src.handler.load_settings", return_value=settings), \
             patch("src.handler.run_sync_cycle", return_value=summary):
            result = _call_handler()
        body = json.loads(result["body"])
        assert body["fetched"] == 10
        assert body["qualified"] == 7
        assert body["sast"] == 5

    def test_run_sync_cycle_called_with_settings(self, settings):
        with patch("src.handler.load_settings", return_value=settings), \
             patch("src.handler.run_sync_cycle", return_value={
                 "fetched": 0, "qualified": 0, "dropped": 0,
                 "components": 0, "sast": 0, "sca": 0,
             }) as mock_cycle:
            _call_handler()
        mock_cycle.assert_called_once_with(settings)


# ── TestHandlerError ──────────────────────────────────────────────────────────

class TestHandlerError:
    def test_returns_500_on_sync_error(self, settings):
        with patch("src.handler.load_settings", return_value=settings), \
             patch("src.handler.run_sync_cycle", side_effect=RuntimeError("sync boom")):
            result = _call_handler()
        assert result["statusCode"] == 500

    def test_error_body_contains_error_key(self, settings):
        with patch("src.handler.load_settings", return_value=settings), \
             patch("src.handler.run_sync_cycle", side_effect=RuntimeError("sync boom")):
            result = _call_handler()
        body = json.loads(result["body"])
        assert "error" in body

    def test_error_message_in_body(self, settings):
        with patch("src.handler.load_settings", return_value=settings), \
             patch("src.handler.run_sync_cycle", side_effect=RuntimeError("sync boom")):
            result = _call_handler()
        body = json.loads(result["body"])
        assert "sync boom" in body["error"]

    def test_returns_500_when_load_settings_raises(self):
        """Misconfiguration (missing env var) returns 500 instead of crashing."""
        with patch("src.handler.load_settings", side_effect=ValueError("SEMGREP_APP_TOKEN")):
            result = _call_handler()
        assert result["statusCode"] == 500

    def test_config_error_message_in_body(self):
        with patch("src.handler.load_settings", side_effect=ValueError("SEMGREP_APP_TOKEN missing")):
            result = _call_handler()
        body = json.loads(result["body"])
        assert "SEMGREP_APP_TOKEN" in body["error"]

    def test_http_error_returns_500(self, settings):
        import httpx
        with patch("src.handler.load_settings", return_value=settings), \
             patch("src.handler.run_sync_cycle", side_effect=httpx.HTTPStatusError(
                 "401", request=MagicMock(), response=MagicMock()
             )):
            result = _call_handler()
        assert result["statusCode"] == 500

    def test_exception_does_not_propagate(self, settings):
        """Handler must never raise — always returns a dict."""
        with patch("src.handler.load_settings", return_value=settings), \
             patch("src.handler.run_sync_cycle", side_effect=Exception("unexpected")):
            result = _call_handler()
        assert isinstance(result, dict)
        assert "statusCode" in result


# ── TestHandlerWarmInvocation ─────────────────────────────────────────────────

class TestHandlerWarmInvocation:
    """load_settings is called once and cached across warm invocations."""

    def test_load_settings_called_once_across_two_invocations(self, settings):
        import src.handler as h
        h._settings = None

        summary = {"fetched": 0, "qualified": 0, "dropped": 0,
                   "components": 0, "sast": 0, "sca": 0}
        with patch("src.handler.load_settings", return_value=settings) as mock_load, \
             patch("src.handler.run_sync_cycle", return_value=summary):
            h.handler({}, MagicMock())
            h.handler({}, MagicMock())

        mock_load.assert_called_once()

    def test_settings_cached_after_first_invocation(self, settings):
        import src.handler as h
        h._settings = None

        summary = {"fetched": 0, "qualified": 0, "dropped": 0,
                   "components": 0, "sast": 0, "sca": 0}
        with patch("src.handler.load_settings", return_value=settings), \
             patch("src.handler.run_sync_cycle", return_value=summary):
            h.handler({}, MagicMock())
        assert h._settings is settings

    def test_error_does_not_cache_settings(self, settings):
        """If load_settings fails, _settings stays None for the next invocation."""
        import src.handler as h
        h._settings = None

        with patch("src.handler.load_settings", side_effect=ValueError("bad config")):
            h.handler({}, MagicMock())

        assert h._settings is None

    def test_uses_already_cached_settings_on_warm_start(self, settings):
        """If _settings is already set, load_settings is never called."""
        import src.handler as h
        h._settings = settings

        summary = {"fetched": 0, "qualified": 0, "dropped": 0,
                   "components": 0, "sast": 0, "sca": 0}
        with patch("src.handler.load_settings") as mock_load, \
             patch("src.handler.run_sync_cycle", return_value=summary):
            result = h.handler({}, MagicMock())

        mock_load.assert_not_called()
        assert result["statusCode"] == 200
