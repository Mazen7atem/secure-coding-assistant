# Member 2 (Borhany) — Implementation & Traceability Log

- **Member:** Member 2 — Borhany (`totosborhany`)
- **Owned Areas:** `backend/app/api/`, `backend/app/reporting/`, `backend/app/detectors/javascript/`, `evaluation/`, JavaScript rules/samples/tests, and report sections `06`, `07`, `08`.

## Progress Summary

| Task ID | Issue | Summary | Status |
|---|---|---|---|
| **M2-1** | #12 | Scan endpoints and in-memory `ScanStore` | Implemented (awaits M1-2, M1-3, M2-2 for live end-to-end engine calls) |
| **M2-2** | #13 | Safe file and `.zip` uploads | Pending |
| **M2-3** | #14 | HTML & JSON report export | Pending |
| **M2-4** | #15 | Compare two scans (`fixed` / `remaining` / `new`) | Pending |
| **M2-5** | #16 | Evaluation script (`evaluation/evaluate.py`) | Pending |
| **M2-6** | #17 | JavaScript detectors and YAML rules | Pending |
| **M2-7** | #18 | JavaScript samples and tests | Pending |
| **M2-8** | #19 | Report sections (`06`, `07`, `08`) | Pending |

---

## M2-1 (Issue #12): Scan Endpoints and Scan Store

**Objective:** Replace the mock scan and rule endpoints with real ones, and keep scans in memory with a size limit so scans can be read again by ID and the oldest scan is dropped when the limit is reached.

### Files Changed / Added

1. **`backend/app/api/store.py`** *(modified)*
   - **`ScanStore.__init__(self, max_scans: int = 100)`**: Validates `max_scans >= 1`, initializes an `OrderedDict[str, ScanResult]` to preserve insertion order, and creates a `threading.Lock` because FastAPI runs synchronous route handlers across a worker threadpool.
   - **`ScanStore.add(self, scan: ScanResult)`**: Stores a scan result under `scan.id`. If the same ID is re-added, it moves to the newest position; if stored scans exceed `max_scans`, it calls `popitem(last=False)` to drop the oldest scan first (FIFO eviction).
   - **`ScanStore.get(self, scan_id: str) -> ScanResult | None`**: Safely looks up a scan by ID without altering eviction order.
   - **`ScanStore.clear()` and `ScanStore.__len__()`**: Helper methods for test isolation and size checks.

2. **`backend/app/api/routes.py`** *(modified)*
   - **`scan_store = ScanStore()`**: Shared in-memory scan store instance used by the API routes.
   - **`_run_and_store(files, response)`**: Helper that calls `scanner.scan(files)`, saves the returned `ScanResult` into `scan_store`, and returns it. Temporarily falls back to `mock.mock_scan()` (with `X-Mock-Data: true`) only if `scanner.scan` still raises `NotImplementedError` while Member 1 completes M1-3.
   - **`GET /api/rules` (`list_rules`)**: Calls `registry.load_rules()` and maps each `Rule` into a `RuleSummary` (including `languages=list(rule.examples)`). Falls back to `mock.mock_rules()` only if M1-2 still raises `NotImplementedError`.
   - **`POST /api/scan/snippet` (`scan_snippet`)**: Builds an `InputFile` from the JSON request (`filename`, `language`, `code`) and delegates to `_run_and_store`.
   - **`POST /api/scan/file` (`scan_file`)**: Reads the uploaded file through `uploads.read_file(...)` (falling back to mock while M2-2 raises `NotImplementedError`) and delegates to `_run_and_store`.
   - **`POST /api/scan/project` (`scan_project`)**: Reads the uploaded `.zip` archive through `uploads.read_project(...)` (falling back to mock while M2-2 raises `NotImplementedError`) and delegates to `_run_and_store`.
   - **`GET /api/scans/{scan_id}` (`get_scan`)**: Reads the scan from `scan_store.get(scan_id)`. Returns `404` when not found (or evicted). Keeps `mock-scan` readable until M1-3/M2-3/M2-4 retire `mock.py`.
   - **`GET /api/scans/{scan_id}/report` and `GET /api/scans/{before_id}/compare/{after_id}`**: Left untouched for M2-3 and M2-4.

3. **`tests/api/test_store.py`** *(created)*
   - Unit tests verifying `ScanStore.add` / `get`, missing IDs returning `None`, FIFO eviction of the oldest scan at `max_scans`, confirming `get()` does not reset FIFO order, replacing duplicate IDs without exceeding capacity, and rejecting `max_scans < 1`.

4. **`tests/api/test_api.py`** *(modified)*
   - Added `isolated_scan_store` autouse fixture so tests never leak store state.
   - Added tests verifying real wiring (with monkeypatched `registry.load_rules`, `scanner.scan`, `uploads.read_file`, and `uploads.read_project`):
     - `GET /api/rules` returns real `RuleSummary` items without `X-Mock-Data`.
     - `POST /api/scan/snippet`, `POST /api/scan/file`, and `POST /api/scan/project` scan input, store results, and allow reading them back via `GET /api/scans/{id}` without `X-Mock-Data`.
     - Exceeding `max_scans` evicts the oldest scan so `GET /api/scans/{oldest_id}` returns `404`.
   - Kept tests confirming graceful mock fallback while M1-2, M1-3, and M2-2 stubs are still unimplemented, plus existing `/api/languages`, `422`, `404`, `/report`, and `/compare` tests.

5. **`README.md`** *(modified)*
   - Updated the Project Status table to reflect `ScanStore` completion and the new route wiring for `/api/rules`, `/api/scan/*`, and `/api/scans/{id}`.

### Cross-Task Integration Notes
- Once **M1-2** (`registry.load_rules`), **M1-3** (`scanner.scan`), and **M2-2** (`uploads.read_file` / `uploads.read_project`) are merged, the endpoints switch to real execution automatically without changing their signatures, and the temporary `except NotImplementedError` fallbacks can be deleted.

### Verification
- `.venv/bin/ruff check .` — All checks passed
- `.venv/bin/ruff format --check .` — 62 files already formatted
- `.venv/bin/pytest -v` — 47 passed (including 7 `ScanStore` unit tests and 18 API route tests)
