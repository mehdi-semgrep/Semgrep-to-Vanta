# semgrep-vanta-sync

Customer-hosted middleware: pushes Semgrep findings to Vanta as
`StaticAnalysisCodeVulnerabilityConnectors` (SAST) and
`PackageVulnerabilityConnectors` (SCA).

---

## Project layout

```
src/
  config.py          Settings from env vars — identical locally and in Lambda
  semgrep_client.py  Semgrep API: fetch findings, triage
  vanta_client.py    Vanta API: token cache, preflight guards, sync_all, verification
  filter.py          Pure filtering: reachability + confidence + AI verdict gates
  mapper.py          Semgrep finding → Vanta record translation
  sync.py            Orchestrator: fetch → filter → map → push
  handler.py         AWS Lambda entry point (thin wrapper around sync.py)
smoke_test/
  smoke_test.py      Two-cycle integration smoke test (run locally)
tests/
  conftest.py        Shared fixtures (sample findings, settings, cache reset)
  unit/              Pure unit tests — no credentials, no network
    test_config.py
    test_filter.py
    test_mapper.py
    test_semgrep_client.py   (HTTP mocked with respx)
    test_vanta_client.py     (HTTP mocked with respx)
    test_sync.py
    test_handler.py
  integration/       Live-API tests — credentials required
    conftest.py      Auto-skip guards and live Settings fixtures
    test_semgrep_live.py    Requires SEMGREP_APP_TOKEN + SEMGREP_DEPLOYMENT_SLUG
    test_vanta_live.py      Requires all five credentials (use a test integration!)
```

---

## Test suites

### Suite 1 — Unit tests (no credentials needed)

```bash
# Install test dependencies
pip install -r requirements-test.txt

# Run all unit tests
pytest -m unit
# or
pytest tests/unit/
```

What is covered without credentials:

| Module | Coverage |
|---|---|
| `config.py` | Required field validation, defaults, custom parsing, frozen dataclass |
| `filter.py` | All three gates independently, gate ordering, integration scenario from CLAUDE.md |
| `mapper.py` | Field mapping, deduplication, severity normalisation, URL/ID generation |
| `semgrep_client.py` | Pagination, auth header, query params, HTTP error propagation (HTTP mocked) |
| `vanta_client.py` | Token cache, sync-count cache, preflight guards (all 3), phase ordering, no-rollback, verification retries (HTTP mocked) |
| `sync.py` | Orchestration call order, summary dict correctness, exception propagation |
| `handler.py` | 200/500 responses, settings caching, warm invocation, misconfiguration handling |

### Suite 2 — Semgrep integration tests (Semgrep credentials only)

```bash
export SEMGREP_APP_TOKEN=sgp_...
export SEMGREP_DEPLOYMENT_SLUG=your-org-slug

pytest -m semgrep tests/integration/test_semgrep_live.py -v
```

What is covered:
- Real API connectivity and authentication
- Response shape validation (all fields the pipeline reads)
- Pagination returns a deduplicated flat list
- Filter + mapper pipeline runs cleanly on live data
- Component unique ID deduplication holds on real findings
- Severity values are normalised correctly

Tests with missing credentials are **automatically skipped** — no manual
marker management needed.

### Suite 3 — Full integration tests (all credentials, test integration only)

```bash
export SEMGREP_APP_TOKEN=sgp_...
export SEMGREP_DEPLOYMENT_SLUG=your-org-slug
export VANTA_CLIENT_ID=...
export VANTA_CLIENT_SECRET=...
export VANTA_SOURCE_ID=...  # MUST be a dedicated test integration

pytest -m vanta tests/integration/test_vanta_live.py -v -s
```

What is covered:
- Vanta OAuth token acquisition and caching
- `get_current_vuln_count` with cursor pagination
- Clear → sync cycle → assert count
- Two-cycle smoke test: finding appears in Vanta after sync; disappears after
  triage + re-sync (auto-delete via `sync_all`)
- Total-count ratio preflight guard fires on live state
- Zero-record guard fires unconditionally

**Cleanup is unconditional** — test fixtures use `yield`-based teardown so the
triaged finding is always restored to `open` and the integration is always
cleared, even if an assertion fails.

---

## Running the smoke test locally

The smoke test hits real Semgrep and real Vanta APIs.
**Use a dedicated Vanta test integration** — do not point `VANTA_SOURCE_ID` at a
production integration. The test clears the integration before and after each run.

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Configure credentials
cp .env.example .env
# Edit .env — fill in SEMGREP_APP_TOKEN, SEMGREP_DEPLOYMENT_SLUG,
#             VANTA_CLIENT_ID, VANTA_CLIENT_SECRET, VANTA_SOURCE_ID

# 3. Run
cd semgrep-vanta-sync
python -m smoke_test.smoke_test
```

What the smoke test does:
1. Clears the Vanta test integration (known blank state).
2. Fetches real findings from Semgrep and applies filters.
3. **Cycle 1**: pushes qualified findings to Vanta. Asserts they appear.
   Asserts filtered-out findings do NOT appear.
4. Triages the first qualified finding as `ignored` in Semgrep.
5. **Cycle 2**: runs the sync again. Asserts the ignored finding is gone from Vanta.
6. **Cleanup** (always runs via `try/finally`): restores the finding to `open` in
   Semgrep. Clears the Vanta test integration.

Exits `0` on success, `1` on any failure.

---

## Deploying to Lambda

1. The Lambda handler is `src.handler.handler`.
2. Set the same env vars as `.env` via Lambda console or Terraform.
3. Swap the **four** functions in `vanta_client.py` marked `LAMBDA` to use
   SSM Parameter Store:

   | Function | SSM Parameter |
   |---|---|
   | `_load_token` / `_save_token` | `/semgrep-vanta/vanta_token` |
   | `_load_sync_counts` / `_save_sync_counts` | `/semgrep-vanta/last_sync_counts` |

4. Trigger via EventBridge cron, e.g. `rate(30 minutes)`.

Everything else — `sync.py`, `filter.py`, `mapper.py`, `handler.py`, `config.py` —
is identical in both environments.

---

## Key design notes

### Filters (`src/filter.py`)

Three gates applied in order after Semgrep pre-filters (severity + triage_state):

1. **Reachability gate** — SCA only: drops `unreachable` findings.
2. **Confidence gate** — all findings: drops findings whose `metadata.confidence`
   is not in `MIN_CONFIDENCE` (default `high`). Absent confidence passes through.
3. **AI verdict gate** — all findings: drops `assistant_decision == false_positive`.

### Auto-close (`src/vanta_client.py`)

Vanta `sync_all` is state-of-the-world: absent records are deleted automatically.
No separate delete call is needed. Fixed or ignored findings vanish on the next cycle.

### Preflight guards (`src/vanta_client.py`)

Three layers protect against accidental mass-delete:

1. **Zero-record guard** — always active. Aborts if the new payload has zero
   vulnerability records regardless of current Vanta state. Catches broken syncs
   on the very first run, before there is any history to compare against.

2. **Total-count ratio guard** — aborts if `new_total / current_vanta_count` is
   below `PREFLIGHT_MIN_RATIO` (default 70%) when Vanta already has at least
   `PREFLIGHT_MIN_RECORDS` (default 10) records. Protects against total drainage
   caused by a Semgrep API failure.

3. **Per-type ratio guard** — compares new SAST and SCA counts independently
   against the counts from the previous successful sync (persisted by
   `_save_sync_counts`). Protects against type-level drainage that the total-count
   guard cannot see (e.g., all SAST triaged away while SCA count stays stable).

### Phase ordering and partial failure (`src/vanta_client.py`)

Phase 1 (VulnerableComponent) always runs before Phase 2 (SAST + SCA vulns).

On Phase 2 failure, **no rollback is performed**. Partial state (e.g. SAST synced,
SCA not) is logged in detail and left for the next scheduled cycle to repair. Rolling
back Phase 1 would delete successfully-synced records, creating a security coverage
gap that is strictly worse than the partial state.

### Post-sync verification (`src/vanta_client.py`)

After each successful sync, `verify_sync` re-queries Vanta to confirm the live
record count matches the number pushed. Retries 3 times with 5-second backoff to
accommodate async processing. Raises `SyncVerificationError` on persistent mismatch.

### Vanta API notes

- **Pagination**: cursor-based. Response shape:
  `{"results": {"data": [...], "pageInfo": {"endCursor": ..., "hasNextPage": bool}}}`.
  There is no `total` field. All count queries paginate through all records.
- **Finding identification**: Vanta's `externalVulnerabilityId` filter parameter
  exists but the field is not confirmed in the GET /vulnerabilities response schema.
  The smoke test identifies findings via `externalURL`, which the mapper sets to
  `https://semgrep.dev/orgs/{org}/findings/{issue_id}`.

---

## Environment variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `SEMGREP_APP_TOKEN` | ✓ | — | Semgrep API token |
| `SEMGREP_DEPLOYMENT_SLUG` | ✓ | — | Semgrep org slug |
| `VANTA_CLIENT_ID` | ✓ | — | Vanta OAuth client ID |
| `VANTA_CLIENT_SECRET` | ✓ | — | Vanta OAuth client secret |
| `VANTA_SOURCE_ID` | ✓ | — | Vanta integration source ID |
| `SEVERITY_THRESHOLD` | | `critical,high` | Comma-separated severity levels to sync |
| `MIN_CONFIDENCE` | | `high` | Comma-separated minimum confidence levels |
| `PREFLIGHT_MIN_RATIO` | | `0.70` | Abort threshold: new/current count ratio |
| `PREFLIGHT_MIN_RECORDS` | | `10` | Minimum current records before ratio guard fires |
| `LOG_LEVEL` | | `INFO` | Python logging level |
