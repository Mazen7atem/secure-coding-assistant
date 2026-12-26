# Reporting module

Owner: Member 2.

The reporting module turns raw `ScanResult` objects stored in memory into actionable artifacts for
developers: downloadable security reports (`backend/app/reporting/export.py`) and before/after fix
verification diffs (`backend/app/reporting/compare.py`), backed by safe upload ingestion
(`backend/app/api/uploads.py`).

## Report content and formats

Every completed scan can be downloaded through `GET /api/scans/{id}/report?format=html|json` in two
formats:

- **JSON (`to_json`)** serializes the Pydantic `ScanResult` model directly with indentation
  (`model_dump_json(indent=2)`). Because it preserves the exact contract schema in
  `backend/app/contracts/models.py`, the JSON export can be consumed by CI scripts, archived, or
  re-parsed with `ScanResult.model_validate_json(...)` with zero loss of information.
- **HTML (`to_html`)** renders a self-contained, offline HTML5 document (inline CSS, no external
  scripts or CDN assets) so it opens cleanly in any browser without internet access.

Each HTML report contains four structured sections:

1. **Scan summary header:** scan identifier, ISO-8601 timestamp, count of scanned files, total
   finding count, and a clear banner if the scan was generated from mock data.
2. **Severity summary cards:** counts for `critical`, `high`, `medium`, and `low` findings so a
   developer can judge overall risk at a glance.
3. **Detailed findings list:** for every finding, the report displays its severity and confidence
   badges, vulnerability name, rule ID, CWE identifier, OWASP Top 10:2025 category (or `None`),
   1-indexed `file:line` and column location, highlighted source snippet, ordered data-flow trace
   steps (when present), plain-language explanation, attacker impact (`danger`), remediation advice
   (`recommendation`), and language-specific vulnerable vs. fixed code examples. When a scan is
   clean, the section displays an explicit *"No vulnerabilities found."* confirmation.
4. **Partial scan errors:** lists any non-fatal problems recorded in `ScanResult.errors` (such as
   files with syntax errors) so the user knows whether any files were partially analyzed.

Download responses set `Content-Disposition: attachment; filename="report-<safe_id>.<ext>"`, where
`<safe_id>` is restricted to `[A-Za-z0-9_-]` to prevent HTTP response header injection.

## Comparing two scans

To support the **Detect → Explain → Fix → Verify** workflow, `GET /api/scans/{before_id}/compare/{after_id}`
delegates to `compare(before, after)` in `backend/app/reporting/compare.py` and returns a
`CompareResult` with three buckets:

- **`fixed`:** findings from the earlier scan (`before`) that no longer appear in the later scan.
- **`remaining`:** findings from the later scan (`after`) that still match an earlier finding.
- **`new`:** findings from the later scan (`after`) that were not present before.

### Matching across shifted line numbers

A developer fixing one vulnerability (or adding validation lines above another) routinely shifts the
line numbers of all subsequent findings in the file. Matching findings by `(file, line)` would
falsely report every shifted bug as both `fixed` and `new`.

Instead, `compare()` fingerprints each finding by:

```text
(rule_id, file, normalized_snippet)
```

where `normalized_snippet = " ".join(finding.snippet.split())` collapses leading/trailing whitespace
and indentation differences. To handle files that contain **multiple identical vulnerable lines**
(for example, two identical `strcpy(dst, src);` calls where only one is fixed), `compare()` indexes
`before.findings` into per-fingerprint FIFO queues (`defaultdict(deque)`) and consumes at most one
earlier finding per later finding. This guarantees accurate 1-to-1 multiset matching in linear time
`O(N)`.

## Handling untrusted code safely

Because a security scanner processes arbitrary, potentially hostile code, the API and reporting
layers enforce defense-in-depth at every boundary:

1. **Text-only processing:** Uploaded files, snippets, and `.zip` contents are never executed,
   imported, or evaluated—only decoded strictly as UTF-8 text (rejecting binary NUL bytes and
   malformed encodings with HTTP `400`).
2. **Bounded uploads (`backend/app/api/uploads.py`):**
   - Chunked streaming size caps prevent memory exhaustion: 1 MB per snippet or single file, 10 MB
     compressed `.zip`, and 20 MB total uncompressed project data (HTTP `413`).
   - Entry-count (1,000 entries) and source-file-count (200 files) limits block archive floods.
   - Single-file uploads require an extension matching the selected language from `LANGUAGES`; `.zip`
     projects scan only supported extensions (`.py`, `.js`, `.mjs`, `.cjs`, `.c`, `.h`) and reject
     archives containing zero supported source files.
   - **Zip-slip protection:** rejects empty/NUL paths, Unix symbolic links (`stat.S_ISLNK`),
     absolute paths (`/`, `\`), Windows drive letters (`C:`), `..` traversal segments, and any
     resolved path escaping the staging directory.
   - **Zip-bomb protection:** checks both declared header sizes and actual streamed decompressed
     bytes, and rejects entries exceeding a 100:1 compression ratio above 64 KB.
   - **Archives that cannot be read:** password-protected or damaged entries give HTTP `400` with a clear
     message. The hidden `__MACOSX/._*` files that macOS adds are skipped, but only after all checks above.
   - **Guaranteed temporary cleanup:** `.zip` staging happens inside a `tempfile.TemporaryDirectory`
     context manager so no temporary files remain on disk after either success or failure.
3. **XSS-safe HTML reports (`backend/app/reporting/export.py`):** The Jinja2 environment is created
   with `Environment(autoescape=True)` and never uses `| safe` or `Markup`. All untrusted fields—
   file paths, code snippets, trace descriptions, examples, and error messages—are HTML-escaped so
   embedded tags such as `<script>alert(1)</script>` or `<img src=x onerror=...>` render harmlessly
   as literal text.
