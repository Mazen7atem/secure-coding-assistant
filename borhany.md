# Member 2 (Borhany) — Implementation & Traceability Log

- **Member:** Member 2 — Borhany (`totosborhany`)
- **Owned Areas:** `backend/app/api/`, `backend/app/reporting/`, `backend/app/detectors/javascript/`, `evaluation/`, JavaScript rules/samples/tests, and report sections `06`, `07`, `08`.

## Progress Summary

| Task ID | Issue | Summary | Status |
|---|---|---|---|
| **M2-1** | #12 | Scan endpoints and in-memory `ScanStore` | Implemented (awaits M1-2, M1-3 for live engine calls) |
| **M2-2** | #13 | Safe file and `.zip` uploads | Done |
| **M2-3** | #14 | HTML & JSON report export | Done |
| **M2-4** | #15 | Compare two scans (`fixed` / `remaining` / `new`) | Done |
| **M2-5** | #16 | Evaluation script (`evaluation/evaluate.py`) | Done |
| **M2-6** | #17 | JavaScript detectors and YAML rules | Done |
| **M2-7** | #18 | JavaScript samples and tests | Done |
| **M2-8** | #19 | Report sections (`06`, `07`, `08`) | Written (refresh 07/08 once M1 & M3 merge) |

---

## M2-1 (Issue #12): Scan Endpoints and Scan Store

**Objective:** Replace the mock scan and rule endpoints with real ones, and keep scans in memory with a size limit so scans can be read again by ID and the oldest scan is dropped when the limit is reached.

**Description:** Connects the FastAPI HTTP layer (`backend/app/api/routes.py`) to the analysis engine and adds a thread-safe, bounded in-memory FIFO cache (`ScanStore` in `backend/app/api/store.py`). Whenever a user submits a code snippet, single file, or `.zip` project, the API scans it, stores the resulting `ScanResult` under its ID, and lets the user retrieve it later via `GET /api/scans/{scan_id}`—evicting the oldest scan automatically once `max_scans` is reached. Temporary `NotImplementedError` fallbacks keep the server and Member 3's UI working until Member 1 merges M1-2 and M1-3.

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

---

## M2-2 (Issue #13): Safe Uploads

**Objective:** Implement safe handling for snippets, single file uploads, and `.zip` project archives with size and file-count limits, zip-slip and zip-bomb protection, allowed extension checks, and guaranteed cleanup of temporary files—without ever executing uploaded code.

**Description:** Hardens the upload boundary in `backend/app/api/uploads.py` so untrusted user code is strictly validated and decoded as UTF-8 text before ever reaching the scanner. Enforces chunked streaming size limits, file and archive entry limits, language-matched extensions, zip-slip and symlink rejection, zip-bomb decompression/ratio guards, and automatic `TemporaryDirectory` cleanup on both success and failure, translating every `UploadError` into clear HTTP `400`/`413` responses in `routes.py`.

### Files Changed / Added

1. **`backend/app/api/uploads.py`** *(modified)*
   - **Limits & Extension Maps:** Defined explicit constants (`MAX_SNIPPET_BYTES`, `MAX_FILE_BYTES`, `MAX_ZIP_BYTES`, `MAX_PROJECT_UNCOMPRESSED_BYTES`, `MAX_PROJECT_FILES`, `MAX_ZIP_ENTRIES`, `MAX_COMPRESSION_RATIO`, `MIN_RATIO_CHECK_BYTES`) and derived `EXTENSIONS_BY_LANGUAGE` and `LANGUAGE_BY_EXTENSION` directly from shared `LANGUAGES` in `app.contracts.models`.
   - **`UploadError(ValueError)`**: Carries a safe user-facing message and semantic HTTP `status_code` (`400` for invalid/malicious uploads, `413` for size/count/zip-bomb limit violations).
   - **`_read_limited(stream, max_bytes, error_message)`**: Streams binary input in 64 KB chunks and aborts immediately with `413` if `max_bytes` is exceeded, preventing memory exhaustion.
   - **`_decode_text(data, label)`**: Rejects binary NUL bytes and invalid UTF-8 sequences with a clear `400` error.
   - **`_sanitize_single_filename(filename)`**: Strips directory components and rejects empty, NUL, `.`, or `..` filenames.
   - **`_validate_zip_member(info, staging_root)`**: Blocks **zip-slip** attacks by rejecting empty/NUL paths, Unix symlinks (`stat.S_ISLNK`), absolute paths (`/`, `\`), Windows drive letters (`C:`), `..` segments, and any resolved path escaping `staging_root`.
   - **`_check_compression_ratio(uncompressed, compressed, name)`**: Blocks **zip-bomb** entries whose compression ratio exceeds `MAX_COMPRESSION_RATIO` above `MIN_RATIO_CHECK_BYTES`.
   - **`read_snippet(code, language, filename)`**: Enforces `MAX_SNIPPET_BYTES` and filename validation for `POST /api/scan/snippet`.
   - **`read_file(filename, stream, language)`**: Validates that the file extension is allowed for the chosen language, enforces `MAX_FILE_BYTES`, decodes UTF-8 text, and returns an `InputFile`.
   - **`read_project(stream, *, temp_dir=None)`**: Stages the uploaded `.zip` inside a `tempfile.TemporaryDirectory` (always deleted on both success and failure), enforces compressed size, total zip entry count, zip-slip/symlink checks, declared and actual streamed uncompressed size caps, compression ratio checks, supported source file count limit, and UTF-8 decoding. Skips non-source files (e.g., `README.md`) and rejects archives with zero supported source files.

2. **`backend/app/api/routes.py`** *(modified)*
   - Connected `POST /api/scan/snippet` to `uploads.read_snippet(...)`, `POST /api/scan/file` to `uploads.read_file(...)`, and `POST /api/scan/project` to `uploads.read_project(...)`.
   - Converted `uploads.UploadError` into FastAPI `HTTPException(status_code=exc.status_code, detail=str(exc))` and removed the old `NotImplementedError` fallback for `uploads`.

3. **`tests/api/test_uploads.py`** *(created)*
   - Unit tests for every valid and invalid upload case: valid snippet/file/project, oversized snippet (`413`), disallowed/mismatched file extensions (`400`), oversized file (`413`), binary/non-UTF-8 files (`400`), empty filename (`400`), invalid `.zip` (`400`), oversized `.zip` (`413`), zip-slip paths (`../`, nested `..`, `/etc/passwd.py`, `\\windows\\evil.py`, `C:/evil.py`), symlinks inside `.zip`, zip bombs (both uncompressed size limit and compression ratio guard), too many source files (`413`), too many total zip entries (`413`), and archives containing no supported source files (`400`).
   - Every `.zip` test passes `temp_dir=tmp_path` and asserts `list(tmp_path.iterdir()) == []`, proving no temporary files are left behind on success or error.

4. **`tests/api/test_api.py`** *(modified)*
   - Updated the mock-fallback test to submit a valid `.zip` archive.
   - Added `test_bad_uploads_return_clear_http_errors` verifying HTTP `400` and `413` responses with clear `detail` messages for bad extensions, invalid `.zip`, zip-slip, and oversized snippets.

5. **`docs/api.md` & `README.md`** *(modified)*
   - Documented HTTP `400` and `413` upload error responses in `docs/api.md` and updated the `Safe uploads` status in `README.md`.

### Verification
- `.venv/bin/ruff check .` — All checks passed
- `.venv/bin/ruff format --check .` — 63 files already formatted
- `.venv/bin/pytest -v` — 73 passed (including 25 safe-upload unit tests in `tests/api/test_uploads.py` and HTTP upload error tests in `tests/api/test_api.py`)

---

## M2-3 (Issue #14): Report Export

**Objective:** Export any scan result as a downloadable HTML or JSON security report, ensuring all untrusted scanned code (such as `<script>` tags) is HTML-escaped and displayed safely as text.

**Description:** Builds the report generation module (`backend/app/reporting/export.py`) and connects it to `GET /api/scans/{scan_id}/report`. JSON reports serialize the full `ScanResult` contract for machine consumption, while HTML reports render a self-contained offline dashboard using Jinja2 `Environment(autoescape=True)` so attacker-controlled code snippets, file names, traces, and errors can never execute scripts in the viewer's browser.

### Files Changed / Added

1. **`backend/app/reporting/export.py`** *(modified)*
   - **`_JINJA_ENV = Environment(autoescape=True)`**: Configures Jinja2 with HTML autoescaping enabled globally so every interpolated value (code snippets, file paths, traces, examples, errors) is automatically escaped.
   - **`_REPORT_TEMPLATE`**: Self-contained offline HTML5 report template with inline CSS showing:
     - Scan header metadata (scan ID, ISO timestamp, files scanned, total findings, and optional mock-data banner).
     - Severity count summary cards (`critical`, `high`, `medium`, `low`).
     - Detailed finding cards with severity/confidence badges, rule ID, CWE, OWASP category, `file:line` location, escaped code snippet, optional data-flow trace, explanation, danger, recommendation, and vulnerable/fixed code examples.
     - Friendly empty state when no vulnerabilities are found, and a Scan Errors section when partial errors exist.
   - **`to_json(scan: ScanResult) -> str`**: Serializes the `ScanResult` to indented JSON via Pydantic's `model_dump_json(indent=2)`.
   - **`to_html(scan: ScanResult) -> str`**: Renders `_REPORT_TEMPLATE` with the scan data and severity ordering.

2. **`backend/app/api/routes.py`** *(modified)*
   - **`_find_scan(scan_id)`**: Shared lookup helper used by `GET /api/scans/{scan_id}` and `GET /api/scans/{scan_id}/report` (checks `scan_store` first, with temporary fallback to `mock-scan` until M1-3 retires mock scans).
   - **`_safe_report_filename(scan_id, extension)`**: Sanitizes `scan_id` to `[A-Za-z0-9_-]` before placing it in the `Content-Disposition` attachment header to prevent header injection.
   - **`GET /api/scans/{scan_id}/report` (`get_report`)**: Calls `export.to_json(scan)` or `export.to_html(scan)`, sets `Content-Disposition: attachment; filename="report-<id>.<ext>"`, and only includes `X-Mock-Data: true` when exporting mock data.

3. **`tests/reporting/test_export.py`** *(created)*
   - Verifies JSON roundtrip serialization against `ScanResult`.
   - Verifies HTML includes summary metadata, severity counts, findings, traces, and errors.
   - Verifies `<script>alert(1)</script>` from `fixtures/sample_scan.json` and injected `<script>` / `<img onerror>` payloads across filenames, snippets, traces, examples, and errors are escaped as text with zero raw script/img tags.
   - Verifies clean scans with zero findings render properly.

4. **`tests/api/test_api.py`** *(modified)*
   - Extended `test_report_is_a_download` to assert `<script>` is escaped in downloaded HTML and JSON parses cleanly.
   - Added `test_report_downloads_real_stored_scan_in_both_formats` proving real stored scans download as HTML and JSON attachments without `X-Mock-Data`.

5. **`README.md`** *(modified)*
   - Updated Project Status table to mark `export.py` and `GET /api/scans/{id}/report` as implemented.

### Verification
- `.venv/bin/ruff check .` — All checks passed
- `.venv/bin/ruff format --check .` — 64 files already formatted
- `.venv/bin/pytest -v` — 79 passed (including 5 report export unit tests in `tests/reporting/test_export.py` and real + mock download tests in `tests/api/test_api.py`)

---

## M2-4 (Issue #15): Compare Two Scans

**Objective:** Compare an earlier scan against a later scan and classify findings into `fixed`, `remaining`, and `new` without relying on line numbers (so inserting or removing lines above a finding still reports it as `remaining`).

**Description:** Powers the **Verify** step of the assistant by diffing two stored scans in `backend/app/reporting/compare.py` and exposing the diff at `GET /api/scans/{before_id}/compare/{after_id}`. Uses a line-independent `(rule_id, file, normalized_snippet)` fingerprint with 1-to-1 FIFO multiset matching so adding lines or re-indenting code does not break tracking, and duplicate identical vulnerable lines are counted accurately.

### Files Changed / Added

1. **`backend/app/reporting/compare.py`** *(modified)*
   - **`_fingerprint(finding: Finding) -> tuple[str, str, str]`**: Builds a line-independent key `(rule_id, file, normalized_snippet)` where `normalized_snippet` collapses leading/trailing/internal whitespace (`" ".join(finding.snippet.split())`), so shifting lines or changing indentation still matches.
   - **`compare(before: ScanResult, after: ScanResult) -> CompareResult`**:
     - Indexes `before.findings` into per-fingerprint FIFO queues (`defaultdict(deque)`) so duplicate identical vulnerable lines match 1-to-1 instead of collapsing as a set.
     - Classifies each `after` finding into `remaining` (consuming one matching entry from `before`) or `new` (if no match exists).
     - Collects all unconsumed findings from `before` into `fixed` (preserving original order).
     - Sets `mock = before.mock or after.mock`.

2. **`backend/app/api/routes.py`** *(modified)*
   - Wired `GET /api/scans/{before_id}/compare/{after_id}` to look up both scans via `_find_scan(...)` (returning `404` if either is missing) and call `scan_compare.compare(before, after)`.
   - Only attaches `X-Mock-Data: true` when at least one compared scan is mock data.
   - Removed the now-unused `_find_mock_scan` helper.

3. **`tests/reporting/test_compare.py`** *(created)*
   - Unit tests verifying:
     - Adding lines and changing indentation above a finding still reports it in `remaining` with the updated line number.
     - Mixed `fixed`, `remaining`, and `new` classification returns `before` objects in `fixed` and `after` objects in `remaining`/`new`.
     - Duplicate identical vulnerable lines match 1-to-1 (both fixing 1 of 2 and adding 1 to 1).
     - Identical snippets in different files or under different rules do not falsely match.
     - Empty scans compare cleanly.

4. **`tests/api/test_api.py`** *(modified)*
   - Updated `test_compare` for the real `compare()` behavior on `mock-scan`.
   - Added `test_compare_real_stored_scans_handles_shifted_lines` testing `GET /api/scans/{before_id}/compare/{after_id}` on two real stored scans without `X-Mock-Data`.

5. **`README.md`** *(modified)*
   - Updated Project Status table to mark `compare.py` and `GET /api/scans/{before}/compare/{after}` as implemented.

### Verification
- `.venv/bin/ruff check .` — All checks passed
- `.venv/bin/ruff format --check .` — 65 files already formatted
- `.venv/bin/pytest -v` — 85 passed (including 5 scan comparison unit tests in `tests/reporting/test_compare.py` and real + mock compare API tests in `tests/api/test_api.py`)

---

## M2-5 (Issue #16): Evaluation Script

**Objective:** Run the scanner across all files in `samples/`, compare detected findings against `evaluation/expected.yaml`, and print true positives (TP), false positives (FP), false negatives (FN), precision, and recall for all 12 vulnerability types in one command (`python evaluation/evaluate.py`).

**Description:** Provides a repeatable benchmarking CLI (`evaluation/evaluate.py`) that measures detector accuracy across the project's vulnerable and fixed sample suite. It loads all 12 rule IDs from `backend/app/rules/`, runs `scanner.scan(...)` (falling back cleanly to running implemented detectors directly via tree-sitter until M1-3 merges), compares `(file, rule_id, line)` multisets against `evaluation/expected.yaml`, and prints an aligned per-type metrics table plus overall totals.

### Files Changed / Added

1. **`evaluation/evaluate.py`** *(modified)*
   - **`RuleMetrics` & `EvaluationReport`**: Dataclasses storing per-rule TP, FP, FN, derived `precision` (`TP / (TP + FP)` or `None` when denominator is 0), `recall` (`TP / (TP + FN)` or `None`), overall `TOTAL`, unlisted sample warnings, and individual FP/FN lists.
   - **`load_rule_ids(rules_dir)`**: Discovers all 12 rule IDs from `backend/app/rules/*.yaml` so the output table always covers every vulnerability type.
   - **`load_expected(expected_path)`**: Parses `evaluation/expected.yaml` with `yaml.safe_load` into expected `(rule_id, line)` tuples per relative file path.
   - **`discover_sample_files(samples_dir)` & `load_input_files(...)`**: Finds supported source files under `samples/vulnerable/` and `samples/fixed/` using shared `LANGUAGES` extensions and reads them safely as UTF-8 text (never executed or imported). Fails loudly if an `expected.yaml` entry points to a missing file.
   - **`scan_samples(files)` & `_scan_with_available_detectors(files)`**: Calls `app.engine.scanner.scan(files)`. If M1-3 is still a `NotImplementedError` stub, falls back cleanly to parsing with tree-sitter and running any already-implemented `Detector` subclasses so evaluation works immediately as detectors are added.
   - **`score_findings(...)`**: Uses `Counter` multisets keyed by `(file, rule_id, line)` to compute exact TP, FP, FN, precision, and recall per rule plus micro-averaged `TOTAL`.
   - **`format_table(report)` & `main(argv)`**: Prints an aligned table for all 12 types + `TOTAL` in one command (`python evaluation/evaluate.py`), with optional `--samples`, `--expected`, and `--details` flags.

2. **`tests/test_evaluate.py`** *(created)*
   - Verifies TP/FP/FN/precision/recall math (including partial scores, FP-only rules, and 0-denominator `N/A` cases).
   - Verifies end-to-end `evaluate()` on temporary vulnerable/fixed samples + `expected.yaml` and warning for unlisted sample files.
   - Verifies missing sample files in `expected.yaml` raise `FileNotFoundError`.
   - Verifies running `main([])` prints all 12 rule IDs and `TOTAL`.

3. **`README.md`** *(modified)*
   - Updated Project Status table to mark `evaluation/evaluate.py` as implemented.

### Verification
- `.venv/bin/ruff check .` — All checks passed
- `.venv/bin/ruff format --check .` — 66 files already formatted
- `.venv/bin/pytest -v` — 89 passed (including 4 evaluation tests in `tests/test_evaluate.py`)
- `.venv/bin/python evaluation/evaluate.py` — prints the TP/FP/FN/Precision/Recall table for all 12 vulnerability types plus `TOTAL`

---

## M2-6 & M2-7 (Issues #17 & #18): JavaScript Detectors, Rules, Samples, and Tests

**Objective:** Implement all 4 JavaScript vulnerability detectors (`cross-site-scripting`, `code-injection`, `open-redirect`, `weak-cryptography`) with complete YAML rule explanations and examples, vulnerable and fixed sample files, `evaluation/expected.yaml` entries, detector tests, and documented false positives/limitations.

**Description:** Implements Member 2's full JavaScript security detection suite using tree-sitter AST analysis and lightweight local variable tracing (working standalone without waiting on M1-4). Covers DOM XSS, `eval`/dynamic code execution, open redirects, and weak cryptographic primitives—paired with human-readable YAML remediation guides, 8 vulnerable/fixed JavaScript samples registered in `evaluation/expected.yaml`, 16 unit tests, and documented false positives/negatives.

### Files Changed / Added

1. **`backend/app/detectors/javascript/_helpers.py`** *(created)*
   - Shared tree-sitter JavaScript AST helpers: `walk`, `node_text`, `unwrap_parens`, `string_literal_value`, `is_static_string`, `call_name`, `call_arguments`, `collect_assignments`, `trace_to_sink` (lightweight local source-to-sink tracing from common web sources like `req.query`, `location.search`, `location.hash`), and `make_finding` (converts tree-sitter 0-indexed row & UTF-8 byte column into 1-indexed line & character column).

2. **`backend/app/detectors/javascript/cross_site_scripting.py`** *(modified — CWE-79)*
   - Detects dynamic assignments to `.innerHTML` / `.outerHTML` (`=` and `+=`) and calls to `document.write`, `document.writeln`, and `.insertAdjacentHTML`.
   - Ignores hardcoded static strings and values wrapped in recognized sanitizers (`DOMPurify.sanitize`, `escapeHtml`, `sanitizeHtml`).

3. **`backend/app/detectors/javascript/code_injection.py`** *(modified — CWE-95)*
   - Detects `eval(...)`, `new Function(...)` / `Function(...)`, and `setTimeout` / `setInterval` called with a string/template/concatenated code argument instead of a function callback.

4. **`backend/app/detectors/javascript/open_redirect.py`** *(modified — CWE-601)*
   - Detects dynamic URLs passed to `res.redirect(url)` / `res.redirect(status, url)`, `location.assign` / `location.replace`, and assignments to `location` / `window.location.href` / `document.location.href`.
   - Recognizes static URLs and static object-literal allowlist lookups (`ALLOWED[key] || "/dashboard"`) as safe.

5. **`backend/app/detectors/javascript/weak_cryptography.py`** *(modified — CWE-327)*
   - Detects weak hashes (`md4`, `md5`, `sha1`, `sha-1`, `ripemd160`) in `createHash`, `createHmac`, and `crypto.subtle.digest`, deprecated `createCipher`, and broken/ECB ciphers (`des*`, `rc2`, `rc4`, `bf`/`blowfish`, `*-ecb`) in `createCipheriv`.

6. **`backend/app/rules/*.yaml`** *(4 JavaScript rule files modified)*
   - Completed `explanation`, `danger`, `recommendation`, and `examples.javascript.{vulnerable, fixed}` in `cross-site-scripting.yaml`, `code-injection.yaml`, `open-redirect.yaml`, and `weak-cryptography.yaml`.

7. **`samples/vulnerable/javascript/*.js` & `samples/fixed/javascript/*.js`** *(8 sample files created)*
   - Added vulnerable (with `// VULNERABLE` markers) and fixed samples for `cross_site_scripting.js`, `code_injection.js`, `open_redirect.js`, and `weak_cryptography.js`.

8. **`evaluation/expected.yaml`** *(modified)*
   - Registered all 8 JavaScript sample files and their expected finding lines.

9. **`tests/detectors/test_javascript_detectors.py`** *(created)*
   - Verifies exact line detection (`Confidence.HIGH`) for all 4 vulnerable samples, zero findings for all 4 fixed samples, and edge cases (sanitizers, static strings, function callbacks, allowlists, weak vs. modern crypto).

10. **`docs/report/08-limitations.md` & `README.md`** *(modified)*
    - Documented known false positives and false negatives for all 4 JavaScript detectors and updated the README status table.

### Verification
- `.venv/bin/ruff check .` — All checks passed
- `.venv/bin/ruff format --check .` — 68 files already formatted
- `.venv/bin/pytest -q` — 105 passed (including 16 JavaScript detector & sample tests in `tests/detectors/test_javascript_detectors.py`)
- `.venv/bin/python evaluation/evaluate.py --details` — 4/4 TP, 0 FP, 0 FN (**100.0% precision, 100.0% recall**) across all 8 JavaScript samples (`code-injection`, `cross-site-scripting`, `open-redirect`, `weak-cryptography`)

---

## M2-8 (Issue #19): Report Sections (06, 07, 08)

**Objective:** Complete the three technical report sections owned by Member 2—Reporting Module (`06-reporting-module.md`), Testing Results (`07-testing-results.md`), and False Positives & Limitations (`08-limitations.md`)—using real evaluation results from `evaluation/evaluate.py`.

**Description:** Documents the design, security controls, empirical evaluation results, and architectural limitations of the assistant for the CSC412 final technical report. Explains how HTML/JSON reports, scan comparison, and safe upload defenses work in practice, presents the measured precision/recall table from `evaluation/evaluate.py` (with clear placeholders to refresh once Member 1 and Member 3 merge their samples), and analyzes known false positives, false negatives, and inherent static-analysis boundaries.

### Files Changed / Added

1. **`docs/report/06-reporting-module.md`** *(modified)*
   - Documented HTML (`Environment(autoescape=True)`) and JSON (`model_dump_json`) report formats, `Content-Disposition` filename sanitization, line-shift-resilient multiset scan comparison (`compare.py`), and defense-in-depth upload/XSS safety controls (`uploads.py`, `export.py`).

2. **`docs/report/07-testing-results.md`** *(modified)*
   - Documented the testing methodology (`pytest` + `evaluation/evaluate.py`), recorded the real per-rule evaluation table (4/4 TP, 0 FP, 0 FN, 100.0% precision/recall on all 4 JavaScript rules; pending rows clearly marked for M1 & M3), and summarized the clean post-fix results across all 4 fixed JavaScript samples.

3. **`docs/report/08-limitations.md`** *(modified)*
   - Completed the **Limits of the approach** section (single-file/intra-procedural scope, dynamic language features, lack of runtime/deployment context, comparison snippet-change trade-off, in-memory `ScanStore` retention, and upload DoS limits) alongside Member 2's JavaScript false positives and false negatives.

4. **`README.md` & `borhany.md`** *(modified)*
   - Updated the README status table for the report sections, added a `Description` field under `Objective` for every issue in `borhany.md`, and logged M2-8 traceability.

### Verification
- `.venv/bin/ruff check .` — All checks passed
- `.venv/bin/ruff format --check .` — 68 files already formatted
- `.venv/bin/pytest -q` — 105 passed
- Evaluation numbers in `docs/report/07-testing-results.md` verified directly against `.venv/bin/python evaluation/evaluate.py`

---

## Changes during integration (Member 1)

Mazen changed some of the code above when the engine was connected. The descriptions of the old code are kept,
so this list says what is different now:

- **`api/routes.py`, `api/mock.py`:** the scan and rule endpoints no longer return mock data. Only the scan id
  `mock-scan` does.
- **`detectors/javascript/_assignments.py` (new):** `collect_assignments` returned one dictionary for the whole
  file. It now returns an `Assignments` object. `values_of(variable)` gives the values that a variable can have
  at one place, in its own function.
- **`detectors/javascript/_helpers.py`:** `walk`, `node_text` and `make_finding` come from `engine/nodes.py`.
  `every_part_is_safe` replaces the separate checks of the XSS and open redirect detectors.
  `_looks_untrusted` was removed, because it repeated the search in `trace_to_sink`.
- **`api/uploads.py`:** skips hidden macOS files, and refuses damaged or password-protected archives and invalid
  Unicode with status 400.
- **`evaluation/evaluate.py`:** always uses the real scanner. The fallback was removed.
