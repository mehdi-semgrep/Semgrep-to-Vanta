"""
Unit tests for src/vanta_client.py

All HTTP calls are mocked with respx. time.sleep is patched to avoid delays.
Module-level caches are reset before each test.
"""
import time
import pytest
import httpx
import respx
from unittest.mock import patch, call, MagicMock
import src.vanta_client as vc
from src.vanta_client import (
    get_token,
    get_current_vuln_count,
    verify_sync,
    run_sync,
    _load_token, _save_token,
    _load_sync_counts, _save_sync_counts,
    _parse_vuln_page,
    SyncAbortedError,
    SyncVerificationError,
)

TOKEN_URL    = "https://api.vanta.com/oauth/token"
VULNS_URL    = "https://api.vanta.com/v1/vulnerabilities"
COMP_URL     = "https://api.vanta.com/v1/integrations/test-source-id/vuln-component/sync_all"
SAST_URL     = "https://api.vanta.com/v1/integrations/test-source-id/static-analysis-vuln/sync_all"
SCA_URL      = "https://api.vanta.com/v1/integrations/test-source-id/package-vuln/sync_all"


@pytest.fixture(autouse=True)
def _reset_caches():
    """Reset module-level caches before and after every test in this module."""
    vc._token_cache.clear()
    vc._sync_counts_cache.clear()
    yield
    vc._token_cache.clear()
    vc._sync_counts_cache.clear()


def _vuln_page(n: int, has_next: bool = False, cursor: str | None = None) -> dict:
    """
    Build a Vanta-shaped paginated vulnerability response.

    Matches the Vanta OpenAPI spec: {"data": [...], "pageInfo": {...}}
    There is NO outer "results" wrapper.
    """
    items = [{"id": f"v{i}", "externalURL": f"https://semgrep.dev/orgs/org/findings/{i}"}
             for i in range(n)]
    return {
        "data": items,
        "pageInfo": {"hasNextPage": has_next, "endCursor": cursor,
                     "hasPreviousPage": False, "startCursor": None},
    }


# ── Token cache ───────────────────────────────────────────────────────────────

class TestTokenCache:
    def test_load_empty_cache(self):
        assert _load_token() == {}

    def test_save_and_load_roundtrip(self):
        _save_token("tok-123", 9999999999.0)
        cached = _load_token()
        assert cached["token"] == "tok-123"
        assert cached["expires_at"] == 9999999999.0

    def test_load_returns_copy(self):
        _save_token("tok", 9999.0)
        cached = _load_token()
        cached["token"] = "tampered"
        assert _load_token()["token"] == "tok"


class TestSyncCountsCache:
    def test_load_empty_cache(self):
        assert _load_sync_counts() == {}

    def test_save_and_load_roundtrip(self):
        _save_sync_counts(sast=10, sca=5)
        counts = _load_sync_counts()
        assert counts["sast"] == 10
        assert counts["sca"] == 5
        assert "synced_at" in counts

    def test_load_returns_copy(self):
        _save_sync_counts(10, 5)
        counts = _load_sync_counts()
        counts["sast"] = 999
        assert _load_sync_counts()["sast"] == 10


# ── get_token ─────────────────────────────────────────────────────────────────

class TestGetToken:
    @respx.mock
    def test_fetches_new_token_on_cache_miss(self, settings):
        respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={
            "access_token": "new-token", "expires_in": 3600
        }))
        token = get_token(settings)
        assert token == "new-token"

    @respx.mock
    def test_saves_token_to_cache(self, settings):
        respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={
            "access_token": "cached-tok", "expires_in": 3600
        }))
        get_token(settings)
        assert _load_token()["token"] == "cached-tok"

    def test_returns_cached_token_when_valid(self, settings):
        _save_token("valid-token", time.time() + 7200)  # 2h from now
        with respx.mock:
            token = get_token(settings)
            assert token == "valid-token"
            assert len(respx.calls) == 0  # no HTTP call

    @respx.mock
    def test_fetches_new_token_when_within_5min(self, settings):
        _save_token("old-token", time.time() + 200)  # < 5 min remaining
        respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={
            "access_token": "refreshed", "expires_in": 3600
        }))
        token = get_token(settings)
        assert token == "refreshed"

    @respx.mock
    def test_token_url_uses_removesuffix(self, settings):
        """Token endpoint must be /oauth/token, not /v1/oauth/token."""
        respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={
            "access_token": "tok", "expires_in": 3600
        }))
        get_token(settings)
        assert respx.calls.last.request.url.host == "api.vanta.com"
        assert respx.calls.last.request.url.path == "/oauth/token"

    @respx.mock
    def test_http_error_raises(self, settings):
        respx.post(TOKEN_URL).mock(return_value=httpx.Response(401, json={}))
        with pytest.raises(httpx.HTTPStatusError):
            get_token(settings)


# ── _parse_vuln_page ──────────────────────────────────────────────────────────

class TestParseVulnPage:
    """
    _parse_vuln_page is the boundary validator between the Vanta API and our
    business logic. It must return (data, page_info) on valid input and raise
    ValueError with a clear message on unexpected shapes.
    """

    def _valid_body(self, items=None, has_next=False, cursor=None):
        return {
            "data": items or [],
            "pageInfo": {
                "hasNextPage": has_next,
                "endCursor": cursor,
                "hasPreviousPage": False,
                "startCursor": None,
            },
        }

    def test_returns_data_and_page_info(self):
        items = [{"id": "v1"}, {"id": "v2"}]
        data, page_info = _parse_vuln_page(self._valid_body(items=items))
        assert data == items
        assert isinstance(page_info, dict)

    def test_empty_data_is_valid(self):
        data, _ = _parse_vuln_page(self._valid_body())
        assert data == []

    def test_has_next_page_forwarded(self):
        _, page_info = _parse_vuln_page(self._valid_body(has_next=True, cursor="abc"))
        assert page_info["hasNextPage"] is True
        assert page_info["endCursor"] == "abc"

    def test_raises_on_missing_data_key(self):
        body = {"pageInfo": {"hasNextPage": False}}
        with pytest.raises(ValueError, match="'data'"):
            _parse_vuln_page(body)

    def test_raises_on_missing_page_info_key(self):
        body = {"data": []}
        with pytest.raises(ValueError, match="'pageInfo'"):
            _parse_vuln_page(body)

    def test_raises_on_results_wrapper(self):
        """The old (wrong) shape with a 'results' wrapper must fail loudly."""
        body = {"results": {"data": [], "pageInfo": {"hasNextPage": False}}}
        with pytest.raises(ValueError, match="'data'"):
            _parse_vuln_page(body)

    def test_raises_when_data_is_not_list(self):
        body = {"data": {"unexpected": "dict"}, "pageInfo": {"hasNextPage": False}}
        with pytest.raises(ValueError, match="list"):
            _parse_vuln_page(body)

    def test_raises_when_page_info_is_not_dict(self):
        body = {"data": [], "pageInfo": ["wrong", "type"]}
        with pytest.raises(ValueError, match="dict"):
            _parse_vuln_page(body)

    def test_error_message_includes_actual_keys(self):
        """Error message should show the actual keys to aid debugging."""
        body = {"wrong_key": [], "also_wrong": {}}
        with pytest.raises(ValueError, match="wrong_key"):
            _parse_vuln_page(body)

    def test_raises_on_none_body(self):
        with pytest.raises((ValueError, TypeError)):
            _parse_vuln_page(None)  # type: ignore[arg-type]


# ── get_current_vuln_count ────────────────────────────────────────────────────

class TestGetCurrentVulnCount:
    @respx.mock
    def test_single_page_count(self, settings):
        respx.get(VULNS_URL).mock(
            return_value=httpx.Response(200, json=_vuln_page(7))
        )
        assert get_current_vuln_count(settings, "tok") == 7

    @respx.mock
    def test_empty_result(self, settings):
        respx.get(VULNS_URL).mock(
            return_value=httpx.Response(200, json=_vuln_page(0))
        )
        assert get_current_vuln_count(settings, "tok") == 0

    @respx.mock
    def test_multi_page_accumulates(self, settings):
        respx.get(VULNS_URL).mock(side_effect=[
            httpx.Response(200, json=_vuln_page(100, has_next=True, cursor="cur1")),
            httpx.Response(200, json=_vuln_page(100, has_next=True, cursor="cur2")),
            httpx.Response(200, json=_vuln_page(43)),
        ])
        assert get_current_vuln_count(settings, "tok") == 243

    @respx.mock
    def test_uses_cursor_for_next_page(self, settings):
        respx.get(VULNS_URL).mock(side_effect=[
            httpx.Response(200, json=_vuln_page(100, has_next=True, cursor="next-cursor")),
            httpx.Response(200, json=_vuln_page(5)),
        ])
        get_current_vuln_count(settings, "tok")
        second_request = respx.calls[1].request
        assert "pageCursor=next-cursor" in str(second_request.url)

    @respx.mock
    def test_authorization_header_sent(self, settings):
        respx.get(VULNS_URL).mock(return_value=httpx.Response(200, json=_vuln_page(0)))
        get_current_vuln_count(settings, "my-token")
        assert respx.calls.last.request.headers["Authorization"] == "Bearer my-token"

    @respx.mock
    def test_source_id_in_params(self, settings):
        respx.get(VULNS_URL).mock(return_value=httpx.Response(200, json=_vuln_page(0)))
        get_current_vuln_count(settings, "tok")
        assert "sourceId=test-source-id" in str(respx.calls.last.request.url)


# ── verify_sync ───────────────────────────────────────────────────────────────

class TestVerifySync:
    def test_passes_on_first_try(self, settings):
        with patch("src.vanta_client.get_current_vuln_count", return_value=10), \
             patch("src.vanta_client.time") as mock_time:
            mock_time.sleep = MagicMock()
            verify_sync(settings, "tok", expected_count=10)
        mock_time.sleep.assert_called_once()  # initial wait only

    def test_retries_and_passes(self, settings):
        with patch("src.vanta_client.get_current_vuln_count", side_effect=[8, 8, 10]), \
             patch("src.vanta_client.time") as mock_time:
            mock_time.sleep = MagicMock()
            verify_sync(settings, "tok", expected_count=10, retries=3, delay=1.0)

    def test_raises_after_max_retries(self, settings):
        with patch("src.vanta_client.get_current_vuln_count", return_value=99), \
             patch("src.vanta_client.time") as mock_time:
            mock_time.sleep = MagicMock()
            with pytest.raises(SyncVerificationError, match="expected 10"):
                verify_sync(settings, "tok", expected_count=10, retries=3)

    def test_error_message_includes_expected_and_actual(self, settings):
        with patch("src.vanta_client.get_current_vuln_count", return_value=5), \
             patch("src.vanta_client.time") as mock_time:
            mock_time.sleep = MagicMock()
            with pytest.raises(SyncVerificationError) as exc_info:
                verify_sync(settings, "tok", expected_count=10, retries=1)
            assert "10" in str(exc_info.value)
            assert "5" in str(exc_info.value)

    def test_sleep_called_before_first_check(self, settings):
        call_order = []
        def mock_sleep(n): call_order.append("sleep")
        def mock_count(*a, **k): call_order.append("count"); return 5

        with patch("src.vanta_client.time") as mock_time, \
             patch("src.vanta_client.get_current_vuln_count", side_effect=mock_count):
            mock_time.sleep = mock_sleep
            try:
                verify_sync(settings, "tok", expected_count=5, retries=1)
            except SyncVerificationError:
                pass
        assert call_order[0] == "sleep"


# ── run_sync — preflight guards ───────────────────────────────────────────────

class TestRunSyncPreflight:
    def _mock_get_token(self): return patch("src.vanta_client.get_token", return_value="tok")
    def _mock_count(self, n):  return patch("src.vanta_client.get_current_vuln_count", return_value=n)
    def _mock_sync_all(self):  return patch("src.vanta_client._sync_all")
    def _mock_verify(self):    return patch("src.vanta_client.verify_sync")

    def test_zero_records_aborts_immediately(self, settings):
        with self._mock_get_token():
            with pytest.raises(SyncAbortedError, match="zero vulnerability records"):
                run_sync(settings, [], [], [])

    def test_zero_records_aborts_before_count_query(self, settings):
        with self._mock_get_token(), \
             patch("src.vanta_client.get_current_vuln_count") as mock_count:
            with pytest.raises(SyncAbortedError):
                run_sync(settings, [], [], [])
            mock_count.assert_not_called()

    def test_total_ratio_below_threshold_aborts(self, settings):
        # current=100, new=60 → 60% < 70% threshold
        with self._mock_get_token(), self._mock_count(100):
            sast = [{"id": i} for i in range(60)]
            with pytest.raises(SyncAbortedError, match="60%"):
                run_sync(settings, [], sast, [])

    def test_total_ratio_above_threshold_proceeds(self, settings):
        # current=100, new=80 → 80% > 70% → OK
        with self._mock_get_token(), self._mock_count(100), \
             self._mock_sync_all(), self._mock_verify():
            sast = [{"id": i} for i in range(80)]
            run_sync(settings, [], sast, [])  # should not raise

    def test_ratio_check_skipped_below_min_records(self, settings):
        # current=5 < preflight_min_records=10 → ratio check skipped
        with self._mock_get_token(), self._mock_count(5), \
             self._mock_sync_all(), self._mock_verify():
            sast = [{"id": i} for i in range(1)]  # very small — would fail ratio if checked
            run_sync(settings, [], sast, [])  # should not raise

    def test_per_type_zero_drop_aborts(self, settings):
        _save_sync_counts(sast=20, sca=0)
        with self._mock_get_token(), self._mock_count(5):
            with pytest.raises(SyncAbortedError, match="SAST"):
                run_sync(settings, [], [], [{"id": 1}])  # sast=0, sca=1

    def test_per_type_ratio_below_threshold_aborts(self, settings):
        # Previous: sast=100. New: sast=50 → 50% < 70%
        _save_sync_counts(sast=100, sca=0)
        with self._mock_get_token(), self._mock_count(5):
            sast = [{"id": i} for i in range(50)]
            with pytest.raises(SyncAbortedError, match="SAST"):
                run_sync(settings, [], sast, [])

    def test_per_type_check_skipped_on_first_run(self, settings):
        # No previous counts saved → per-type guard does not fire
        with self._mock_get_token(), self._mock_count(0), \
             self._mock_sync_all(), self._mock_verify():
            run_sync(settings, [], [{"id": 1}], [])  # should not raise

    def test_per_type_skipped_when_prev_below_min_records(self, settings):
        _save_sync_counts(sast=5, sca=0)  # 5 < preflight_min_records=10
        with self._mock_get_token(), self._mock_count(0), \
             self._mock_sync_all(), self._mock_verify():
            run_sync(settings, [], [{"id": 1}], [])  # should not raise


# ── run_sync — phase execution ────────────────────────────────────────────────

class TestRunSyncPhases:
    def _mocks(self, current=0):
        return (
            patch("src.vanta_client.get_token",               return_value="tok"),
            patch("src.vanta_client.get_current_vuln_count",  return_value=current),
            patch("src.vanta_client.verify_sync"),
        )

    @respx.mock
    def test_phase1_called_before_phase2(self, settings):
        call_order = []

        def fake_sync_all(s, t, resource, records):
            call_order.append(resource)

        with patch("src.vanta_client.get_token", return_value="tok"), \
             patch("src.vanta_client.get_current_vuln_count", return_value=0), \
             patch("src.vanta_client.verify_sync"), \
             patch("src.vanta_client._sync_all", side_effect=fake_sync_all):
            run_sync(settings, [{"u": "1"}], [{"u": "s1"}], [])

        assert call_order.index("vuln-component") < call_order.index("static-analysis-vuln")

    @respx.mock
    def test_phase2_failure_no_rollback(self, settings):
        """Phase 2 failure must NOT call _sync_all with empty list (rollback)."""
        sync_calls = []

        def fake_sync_all(s, t, resource, records):
            sync_calls.append((resource, len(records)))
            if resource == "static-analysis-vuln":
                raise httpx.HTTPStatusError("500", request=MagicMock(), response=MagicMock())

        with patch("src.vanta_client.get_token", return_value="tok"), \
             patch("src.vanta_client.get_current_vuln_count", return_value=0), \
             patch("src.vanta_client.verify_sync"), \
             patch("src.vanta_client._sync_all", side_effect=fake_sync_all):
            with pytest.raises(httpx.HTTPStatusError):
                run_sync(settings, [{"u": "c1"}], [{"u": "s1"}], [])

        # Must not have any empty-list calls (that would be a rollback)
        rollback_calls = [(r, n) for r, n in sync_calls if n == 0]
        assert rollback_calls == [], f"Unexpected rollback calls: {rollback_calls}"

    @respx.mock
    def test_saves_counts_after_successful_sync(self, settings):
        with patch("src.vanta_client.get_token", return_value="tok"), \
             patch("src.vanta_client.get_current_vuln_count", return_value=0), \
             patch("src.vanta_client.verify_sync"), \
             patch("src.vanta_client._sync_all"):
            sast = [{"u": f"s{i}"} for i in range(3)]
            sca  = [{"u": f"c{i}"} for i in range(2)]
            run_sync(settings, [], sast, sca)

        counts = _load_sync_counts()
        assert counts["sast"] == 3
        assert counts["sca"]  == 2

    @respx.mock
    def test_does_not_save_counts_on_phase2_failure(self, settings):
        with patch("src.vanta_client.get_token", return_value="tok"), \
             patch("src.vanta_client.get_current_vuln_count", return_value=0), \
             patch("src.vanta_client.verify_sync"), \
             patch("src.vanta_client._sync_all",
                   side_effect=[None, RuntimeError("phase2 fail")]):
            with pytest.raises(RuntimeError):
                run_sync(settings, [{"u": "c"}], [{"u": "s"}], [])

        assert _load_sync_counts() == {}

    def test_returns_correct_counts(self, settings):
        with patch("src.vanta_client.get_token", return_value="tok"), \
             patch("src.vanta_client.get_current_vuln_count", return_value=0), \
             patch("src.vanta_client.verify_sync"), \
             patch("src.vanta_client._sync_all"):
            components = [{"u": "c1"}, {"u": "c2"}]
            sast       = [{"u": "s1"}]
            sca        = [{"u": "a1"}, {"u": "a2"}, {"u": "a3"}]
            result = run_sync(settings, components, sast, sca)

        assert result == {"components": 2, "sast": 1, "sca": 3}


# ── Error classes ─────────────────────────────────────────────────────────────

class TestErrorClasses:
    def test_sync_aborted_is_runtime_error(self):
        err = SyncAbortedError("msg")
        assert isinstance(err, RuntimeError)

    def test_sync_verification_is_runtime_error(self):
        err = SyncVerificationError("msg")
        assert isinstance(err, RuntimeError)
