# Testing results

Owner: Member 2.

## Method and samples

We test the system at two levels:

1. **Automated unit and API tests (`pytest`):** Verify every component in isolation and through the
   FastAPI `TestClient`—including shared Pydantic contracts, tree-sitter grammars for all three
   languages, `ScanStore` FIFO eviction, all bad-upload security rejections (zip-slip, zip-bomb,
   symlinks, oversized uploads, disallowed extensions, temp cleanup), HTML XSS escaping,
   line-shift-resilient scan comparison, evaluation metric math, and detector edge cases. All
   **440 tests** currently pass (`ruff check .`, `ruff format --check .`, and `pytest`).
2. **Ground-truth vulnerability evaluation (`python evaluation/evaluate.py`):** Runs the detection
   engine over paired vulnerable and fixed sample programs in `samples/vulnerable/` and
   `samples/fixed/` and compares actual findings against `evaluation/expected.yaml`. Each sample
   file contains one targeted vulnerability (marked with `VULNERABLE` in `samples/vulnerable/`) and
   a corresponding secure rewrite in `samples/fixed/` expected to produce zero findings.

In addition, `python evaluation/rehearse_demo.py` does the whole demonstration through the API: it scans each
vulnerable sample and its corrected version, compares both scans and downloads the report. At the moment, 8 of the
12 types pass all of these steps, and the other four have no samples yet (M3-8).

Findings are matched using `(file, rule_id, line)` multisets to compute:

- **True Positives (TP):** expected vulnerabilities detected at the exact target line.
- **False Positives (FP):** reported findings not expected (including any finding on a fixed sample
  or on the wrong line).
- **False Negatives (FN):** expected vulnerabilities missed by the scanner.
- **Precision:** `TP / (TP + FP)`
- **Recall:** `TP / (TP + FN)`

## Results per vulnerability type

Running `python evaluation/evaluate.py` on the current repository gives the results below. There are 16
samples: 8 for the four Python detectors and 8 for the four JavaScript detectors. The samples for C and for
credentials are pending (M3-8).

| Vulnerability Type | Language | TP | FP | FN | Precision | Recall | Status |
|---|---|---:|---:|---:|---:|---:|---|
| `sql-injection` | Python | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `os-command-injection` | Python | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `path-traversal` | Python | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `insecure-deserialization` | Python | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `cross-site-scripting` | JavaScript | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `code-injection` | JavaScript | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `open-redirect` | JavaScript | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `weak-cryptography` | JavaScript | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `buffer-overflow` | C | 0 | 0 | 0 | N/A | N/A | Pending M3-7 / M3-8 |
| `format-string` | C | 0 | 0 | 0 | N/A | N/A | Pending M3-7 / M3-8 |
| `improper-input-validation` | C | 0 | 0 | 0 | N/A | N/A | Pending M3-7 / M3-8 |
| `hardcoded-credentials` | All three | 0 | 0 | 0 | N/A | N/A | Pending M3-7 / M3-8 |
| **TOTAL (evaluated so far)** | | **8** | **0** | **0** | **100.0%** | **100.0%** | **16 samples** |

> Run `python evaluation/evaluate.py` again and update the pending rows when Member 3 merges M3-7 and M3-8.

**How to read these numbers.** We wrote the samples ourselves, and there is only one vulnerable sample for each
type. The result shows that each detector works for a typical case. It does not show that the tool finds all
problems in other programs. The known gaps are in [limitations](08-limitations.md).

## Test with real code

To look for false alarms and crashes, we also scanned code that we did not write. It was only read as text.

| Code | Files | Findings | Crashes | Slowest file |
|---|---:|---:|---:|---:|
| Python standard library and installed packages, without their tests | 8,095 | 53 | 0 | 0.7 s |
| JavaScript files of the Monaco editor and our page, below 1 MB | 128 | 5 | 0 | 1.2 s |

The findings in the Python files:

| Rule | High | Medium | Low | Total |
|---|---:|---:|---:|---:|
| `insecure-deserialization` | 2 | 15 | 21 | 38 |
| `os-command-injection` | 0 | 8 | 0 | 8 |
| `sql-injection` | 0 | 6 | 0 | 6 |
| `path-traversal` | 0 | 1 | 0 | 1 |

This is about one finding for each 150 Python files. We did not check each finding for a real attack. Many of
them are probably not a problem, such as a package that reads its own cache with `pickle`. One is clearly a false
alarm: in `pip`, an object called `request` is not a web request. The numbers depend on the packages that are
installed, so they are different on another computer.

The 5 JavaScript findings are all in one file of Monaco: 3 uses of MD5 and 2 of `new Function`.

## Results after the fixes

Every vulnerable sample has a paired fixed sample that applies the recommendation from its YAML rule:

| Rule | Vulnerable pattern | Fixed pattern | Findings after fix |
|---|---|---|---|
| `sql-injection` | query text joined with `name` | `execute("... WHERE name = ?", (name,))` | **0** |
| `os-command-injection` | `subprocess.run(f"ping -c 1 {host}", shell=True)` | `subprocess.run(["ping", "-c", "1", "--", host])` | **0** |
| `path-traversal` | `(INVOICES / file).read_text()` | `resolve()`, then `is_relative_to(INVOICES)` | **0** |
| `insecure-deserialization` | `pickle.loads(...)` on a cookie | `json.loads(...)` | **0** |
| `cross-site-scripting` | `container.innerHTML = "<p>" + comment + "</p>"` | `document.createElement("p")` + `paragraph.textContent = comment` | **0** |
| `code-injection` | `eval(req.query.formula)` | Static `DISCOUNT_RATES` lookup table | **0** |
| `open-redirect` | `res.redirect(req.query.next)` | Static `ALLOWED_DESTINATIONS` allowlist lookup with default `"/dashboard"` | **0** |
| `weak-cryptography` | `crypto.createHash("md5")` | `crypto.scryptSync(password, salt, 64)` | **0** |

All eight fixed samples scan completely clean (**0 false positives**). In addition, the scan
comparison tests (`tests/reporting/test_compare.py` and `tests/api/test_api.py`) verify that when a
vulnerability is fixed while lines are inserted above another unfixed vulnerability, `compare()`
accurately places the resolved issue in `fixed` and keeps the shifted issue in `remaining`.
