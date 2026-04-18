# CLAUDE.md — Semgrep → Vanta Smoke Test

## Goal

Build a local smoke test that validates a Semgrep → Vanta sync integration
in two cycles:

- **Cycle 1** — Fetch real Semgrep findings, apply filters, push to a Vanta
  test integration. Assert qualified findings appear; filtered-out findings
  do not.
- **Cycle 2** — Triage one of the synced findings as `ignored` in Semgrep.
  Re-run the sync. Assert that finding is now gone from Vanta (auto-close via
  state-of-the-world delete).
- **Cleanup** — Restore the finding to `open` in Semgrep. Empty the Vanta
  test integration.

The code must also serve as the foundation for a production Lambda deployment.
The only files that change between local and Lambda are the two token cache
functions in `vanta_client.py` (marked with `# LAMBDA:`).

---

## Project layout to create

```
semgrep-vanta-sync/
├── src/
│   ├── __init__.py
│   ├── config.py
│   ├── semgrep_client.py
│   ├── vanta_client.py
│   ├── filter.py
│   ├── mapper.py
│   ├── sync.py
│   └── handler.py
├── smoke_test/
│   ├── __init__.py
│   └── smoke_test.py
├── requirements.txt
├── .env.example
└── README.md
```

---

## File specifications

### `requirements.txt`

Two dependencies only:
```
httpx==0.27.2
python-dotenv==1.0.1
```

---

### `src/config.py`

- Frozen `Settings` dataclass.
- All fields loaded from `os.environ` via a `load_settings()` function.
- `load_settings()` raises `ValueError` for any missing required variable
  with the variable name in the message.
- Fields required: `semgrep_token`, `semgrep_deployment_slug`,
  `vanta_client_id`, `vanta_client_secret`, `vanta_source_id`.
- Fields with defaults:
  - `semgrep_base_url = "https://semgrep.dev/api/v1"`
  - `semgrep_page_size = 100`
  - `vanta_base_url = "https://api.vanta.com/v1"`
  - `severity_threshold = frozenset({"critical", "high"})` — loaded from
    `SEVERITY_THRESHOLD` env var, comma-separated.
  - `min_confidence = frozenset({"high"})` — loaded from `MIN_CONFIDENCE`.
  - `preflight_min_ratio = 0.70` — abort sync if new count < 70% of current.
  - `preflight_min_records = 10` — only apply preflight guard above this count.

---

### `src/semgrep_client.py`

Two public functions:

**`fetch_open_findings(settings) -> list[dict]`**

- `GET /deployments/{slug}/findings`
- Auth: `Authorization: Bearer {token}`.
- Query params: `triage_state=open,fixing,reviewing`,
  `severity=<threshold>`, `page_size=100`, `page=0`.
- Paginates until response page is smaller than `page_size`.
- Returns flat list of all finding dicts.
- Logs page number at DEBUG, total count at INFO.

**`triage_findings(settings, issue_ids, triage_state, reason="") -> None`**

- `POST /deployments/{slug}/findings/triage`
- Body: `{"issue_ids": [...], "new_triage_state": "...", "reason": "..."}`.
- No-ops if `issue_ids` is empty.
- Used by smoke test only (open → ignored → open lifecycle).

---

### `src/vanta_client.py`

**Token management**

- Module-level `_token_cache: dict` for local in-memory storage.
- Two isolated functions clearly marked `# LAMBDA: replace with SSM`:

  ```python
  def _load_token() -> dict:   # returns {"token": str, "expires_at": float}
  def _save_token(token: str, expires_at: float) -> None
  ```

- `get_token(settings) -> str`: reuses cached token if > 5 min remaining,
  otherwise POSTs to `/oauth/token` with `client_credentials` grant.
  Note: the Vanta token endpoint is `https://api.vanta.com/oauth/token`,
  NOT under `/v1/`. Invalidates previous token on each fetch.

**`get_current_vuln_count(settings, token) -> int`**

- `GET /vulnerabilities?sourceId={source_id}&pageSize=1`
- Returns `total` field from response.
- Used by preflight guard.

**`run_sync(settings, component_records, sast_records, sca_records) -> dict`**

Executes the two-phase sync with all three production footguns guarded:

1. **Preflight guard**: if `current_count >= preflight_min_records` and
   `new_total / current_count < preflight_min_ratio`, raise `SyncAbortedError`
   with a message explaining the ratio and threshold.

2. **Phase 1**: `PUT .../vuln-component/sync_all` with component records.

3. **Phase 2**: `PUT .../static-analysis-vuln/sync_all` (SAST) then
   `PUT .../package-vuln/sync_all` (SCA). If either fails, roll back by
   calling `.../vuln-component/sync_all` with an empty list, then re-raise.

Returns `{"components": N, "sast": N, "sca": N}`.

**`_sync_all(settings, token, resource, records) -> None`**

Internal helper. URL pattern:
`{base_url}/integrations/{source_id}/{resource}/sync_all`
PUT with `{"resources": records}`.

**`class SyncAbortedError(RuntimeError)`** — raised by preflight guard.

---

### `src/filter.py`

Pure functions, no I/O.

**`apply_filters(findings, settings) -> list[dict]`**

- Calls `_reachability_gate` then `_ai_verdict_gate`.
- Logs one summary line at INFO: how many passed and how many dropped by each gate.
- Returns the filtered list.

**`_reachability_gate(findings) -> list[dict]`**

- SCA findings (`issue_type == "sca"`) with `reachability == "unreachable"` are dropped.
- SAST findings pass through regardless.

**`_ai_verdict_gate(findings) -> list[dict]`**

- Findings where `assistant_decision == "false_positive"` are dropped.
- `None` (no verdict yet) passes through.

---

### `src/mapper.py`

**`build_component_records(findings) -> list[dict]`**

One VulnerableComponent per finding:
```python
{
    "uniqueId":      _component_id(f),    # stable, deterministic, see below
    "displayName":   _component_display_name(f),
    "componentType": "CODE_REPOSITORY",
    "externalUrl":   _finding_url(f),
}
```

**`build_vuln_records(findings) -> tuple[list, list]`**

Returns `(sast_records, sca_records)`. Split by `issue_type`.

SAST record fields: `uniqueId` (str of `issue_id`), `componentUniqueId`,
`severity` (mapped: critical→CRITICAL etc.), `discoveredAt`
(`first_seen_scan_at`), `externalUrl`, `title` (`rule_name`),
`description` (`rule_message`), `affectedFilePath` (`file_path:line`).

SCA record fields: `uniqueId`, `componentUniqueId`, `severity`,
`discoveredAt`, `externalUrl`, `cveId` (`cve_ids[0]`), `packageName`,
`packageVersion`, `fixedVersion` (`safe_version`).

**`_component_id(f)`** — deterministic uniqueId:
- SCA: `semgrep-sca-{repo}-{package}-{cve}` (slashes → dashes)
- SAST: `semgrep-{repo}-{rule_name}-{file_path}` (slashes → dashes)

---

### `src/sync.py`

**`run_sync_cycle(settings) -> dict`**

Orchestrates one cycle. No I/O setup of its own — all I/O via clients:
1. `fetch_open_findings(settings)`
2. `apply_filters(raw, settings)`
3. `build_component_records(qualified)` + `build_vuln_records(qualified)`
4. `run_sync(settings, components, sast_records, sca_records)`

Returns `{"fetched": N, "qualified": N, "dropped": N, "components": N, "sast": N, "sca": N}`.

---

### `src/handler.py`

Lambda entry point. ~25 lines.

```python
def handler(event, context) -> dict:
```

- Module-level `_settings = None` cached across warm invocations.
- Calls `load_settings()` on first invocation only.
- Calls `run_sync_cycle(_settings)`.
- Returns `{"statusCode": 200, "body": json.dumps(summary)}` on success.
- Returns `{"statusCode": 500, "body": json.dumps({"error": str(exc)})}` on
  any exception. Always logs the exception.
- `LOG_LEVEL` env var controls logging (default `INFO`).
- `dotenv` is NOT imported here — Lambda provides env vars natively.

---

### `smoke_test/smoke_test.py`

Runnable as `python -m smoke_test.smoke_test` from the project root.

**Setup**
- Load `.env` via `dotenv.load_dotenv` before any `src` imports.
- Add project root to `sys.path`.
- Configure logging.

**`assert_true(condition, message)` / `assert_false(condition, message)`**

Helper functions that log `PASS  <message>` or `FAIL  <message>` and call
`sys.exit(1)` on failure.

**`get_vanta_vuln_ids(settings, token) -> set[str]`**

Query `GET /vulnerabilities?sourceId={source_id}&pageSize=100`, return the
set of `externalVulnerabilityId` strings from the response. Used to assert
presence/absence of specific findings after each cycle.

**`main()` — exact sequence:**

1. **Pre-flight clear**: call `_sync_all` with empty payload for all three
   resource types (`vuln-component`, `static-analysis-vuln`, `package-vuln`).
   Sleep 2s. Assert `get_current_vuln_count == 0`.

2. **Fetch + filter**: `fetch_open_findings` → `apply_filters`. Assert
   `len(raw) > 0`. Assert `len(qualified) > 0`. Capture `dropped` list.

3. **Cycle 1 — sync**:
   - Call `run_sync_cycle(settings)`.
   - Sleep 3s.
   - Call `get_vanta_vuln_ids`.
   - Assert `test_id` (first qualified finding's `issue_id` as string) is
     **in** Vanta IDs.
   - Assert Vanta count equals `len(qualified)`.
   - If `dropped` is non-empty: assert no dropped IDs are in Vanta IDs.

4. **Mutate**: call `triage_findings(settings, [test_issue_id], "ignored", "acceptable_risk")`.
   Sleep 3s. Log what was done.

5. **Cycle 2 — sync**:
   - Call `run_sync_cycle(settings)`.
   - Sleep 3s.
   - Call `get_vanta_vuln_ids`.
   - Assert `test_id` is **not** in Vanta IDs.
   - Assert Vanta count equals `len(qualified) - 1`.

6. **Cleanup**:
   - `triage_findings(settings, [test_issue_id], "open")` — restore finding.
   - `_sync_all` with empty payload for all three resource types.
   - Log that cleanup is complete.

7. Log `ALL ASSERTIONS PASSED ✓` and exit 0.

---

### `.env.example`

```
SEMGREP_APP_TOKEN=sgp_xxxxxxxxxxxxxxxxxxxx
SEMGREP_DEPLOYMENT_SLUG=your-org-slug
VANTA_CLIENT_ID=your-client-id
VANTA_CLIENT_SECRET=your-client-secret
VANTA_SOURCE_ID=your-source-id    # dedicated test integration only
```

---

## Verification steps

After building, verify in this order:

### 1. Syntax check (no credentials needed)
```bash
cd semgrep-vanta-sync
python3 -c "
import ast, pathlib
for f in [*pathlib.Path('src').rglob('*.py'), *pathlib.Path('smoke_test').rglob('*.py')]:
    ast.parse(f.read_text())
print('All files parse cleanly.')
"
```

### 2. Pure-function unit check (no credentials needed)
```bash
python3 -c "
import sys; sys.path.insert(0, '.')
from src.config import Settings
from src.filter import apply_filters
from src.mapper import build_component_records, build_vuln_records

settings = Settings(
    semgrep_token='x', semgrep_deployment_slug='y',
    vanta_client_id='a', vanta_client_secret='b', vanta_source_id='c',
)
findings = [
    # SCA unreachable — should be dropped
    {'issue_id': 1, 'issue_type': 'sca', 'reachability': 'unreachable',
     'severity': 'high', 'assistant_decision': None},
    # SAST false positive — should be dropped
    {'issue_id': 2, 'issue_type': 'sast', 'severity': 'high',
     'assistant_decision': 'false_positive'},
    # SAST true positive — should pass
    {'issue_id': 3, 'issue_type': 'sast', 'severity': 'critical',
     'assistant_decision': 'true_positive', 'rule_name': 'sqli',
     'rule_message': 'SQL injection', 'location': {'file_path': 'app.py', 'line': 42},
     'repository': {'name': 'org/repo'}, 'first_seen_scan_at': '2026-01-01T00:00:00Z'},
    # SCA reachable — should pass
    {'issue_id': 4, 'issue_type': 'sca', 'reachability': 'always_reachable',
     'severity': 'critical', 'assistant_decision': None,
     'dependency': {'package': 'axios', 'version': '0.21.0', 'safe_version': '1.6.0'},
     'cve_ids': ['CVE-2021-1234'], 'repository': {'name': 'org/repo'},
     'first_seen_scan_at': '2026-01-01T00:00:00Z'},
]

qualified = apply_filters(findings, settings)
assert len(qualified) == 2, f'Expected 2, got {len(qualified)}'
assert all(f['issue_id'] in (3, 4) for f in qualified)

components = build_component_records(qualified)
assert len(components) == 2

sast, sca = build_vuln_records(qualified)
assert len(sast) == 1 and sast[0]['title'] == 'sqli'
assert len(sca) == 1 and sca[0]['cveId'] == 'CVE-2021-1234'

print('Unit checks passed.')
"
```

### 3. Full smoke test (credentials required)
```bash
pip install -r requirements.txt
cp .env.example .env   # fill in real credentials first
python -m smoke_test.smoke_test
```

Expected output ends with:
```
ALL ASSERTIONS PASSED ✓
```

---

## Hard constraints

- `requirements.txt` must stay at exactly two packages (`httpx`, `python-dotenv`).
  Both are Lambda-compatible. Do not add `boto3` — the Lambda SSM swap is a
  comment showing where it goes, not implemented code.
- `handler.py` must NOT import `dotenv`. Lambda sets env vars natively.
- `filter.py` must have zero imports from `httpx` or any I/O library.
- `_load_token` and `_save_token` in `vanta_client.py` must remain as
  isolated, clearly-named functions. Do not inline the cache logic.
- The smoke test must clean up after itself unconditionally — even if an
  assertion fails. Consider wrapping the mutation + cycle 2 + cleanup in a
  try/finally if needed to guarantee the Semgrep finding is always restored.
- Do not add a `pytest` dependency. The smoke test is a plain `main()` script.

---

## Lambda portability note

When the customer is ready to deploy to Lambda, the only change needed is in
`vanta_client.py`. Replace the two functions:

```python
# LOCAL (current):
def _load_token():
    return _token_cache.copy()

def _save_token(token, expires_at):
    _token_cache["token"] = token
    _token_cache["expires_at"] = expires_at

# LAMBDA (swap to):
import boto3, json, time
_ssm = boto3.client("ssm")

def _load_token():
    try:
        val = _ssm.get_parameter(Name="/semgrep-vanta/vanta_token")["Parameter"]["Value"]
        return json.loads(val)
    except _ssm.exceptions.ParameterNotFound:
        return {}

def _save_token(token, expires_at):
    _ssm.put_parameter(
        Name="/semgrep-vanta/vanta_token",
        Value=json.dumps({"token": token, "expires_at": expires_at}),
        Type="SecureString", Overwrite=True,
    )
```

Everything else — `sync.py`, `filter.py`, `mapper.py`, `handler.py`,
`config.py` — is identical in both environments.
