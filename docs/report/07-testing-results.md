# Testing results

Owner: Member 2.

## Method and samples

We test the system at two levels:

1. **Automated unit and API tests (`pytest`):** Verify every component in isolation and through the
   FastAPI `TestClient`—including shared Pydantic contracts, tree-sitter grammars for all three
   languages, `ScanStore` FIFO eviction, all bad-upload security rejections (zip-slip, zip-bomb,
   symlinks, oversized uploads, disallowed extensions, temp cleanup), HTML XSS escaping,
   line-shift-resilient scan comparison, evaluation metric math, and detector edge cases. All
   **105 tests** currently pass (`ruff check .`, `ruff format --check .`, and `pytest`).
2. **Ground-truth vulnerability evaluation (`python evaluation/evaluate.py`):** Runs the detection
   engine over paired vulnerable and fixed sample programs in `samples/vulnerable/` and
   `samples/fixed/` and compares actual findings against `evaluation/expected.yaml`. Each sample
   file contains one targeted vulnerability (marked with `VULNERABLE` in `samples/vulnerable/`) and
   a corresponding secure rewrite in `samples/fixed/` expected to produce zero findings.

Findings are matched using `(file, rule_id, line)` multisets to compute:

- **True Positives (TP):** expected vulnerabilities detected at the exact target line.
- **False Positives (FP):** reported findings not expected (including any finding on a fixed sample
  or on the wrong line).
- **False Negatives (FN):** expected vulnerabilities missed by the scanner.
- **Precision:** `TP / (TP + FP)`
- **Recall:** `TP / (TP + FN)`

## Results per vulnerability type

Running `python evaluation/evaluate.py` on the current repository (8 JavaScript samples across 4
implemented JavaScript detectors; Python and C/common samples pending M1-6 and M3-8) produces:

| Vulnerability Type | Language | TP | FP | FN | Precision | Recall | Status |
|---|---|---:|---:|---:|---:|---:|---|
| `cross-site-scripting` | JavaScript | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `code-injection` | JavaScript | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `open-redirect` | JavaScript | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `weak-cryptography` | JavaScript | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `sql-injection` | Python | 0 | 0 | 0 | N/A | N/A | Pending M1-5 / M1-6 |
| `os-command-injection` | Python | 0 | 0 | 0 | N/A | N/A | Pending M1-5 / M1-6 |
| `path-traversal` | Python | 0 | 0 | 0 | N/A | N/A | Pending M1-5 / M1-6 |
| `insecure-deserialization` | Python | 0 | 0 | 0 | N/A | N/A | Pending M1-5 / M1-6 |
| `buffer-overflow` | C | 0 | 0 | 0 | N/A | N/A | Pending M3-7 / M3-8 |
| `format-string` | C | 0 | 0 | 0 | N/A | N/A | Pending M3-7 / M3-8 |
| `improper-input-validation` | C | 0 | 0 | 0 | N/A | N/A | Pending M3-7 / M3-8 |
| `hardcoded-credentials` | All three | 0 | 0 | 0 | N/A | N/A | Pending M3-7 / M3-8 |
| **TOTAL (evaluated so far)** | — | **4** | **0** | **0** | **100.0%** | **100.0%** | **8 samples** |

> Re-run `python evaluation/evaluate.py` and refresh the pending rows once Member 1 (M1-5, M1-6) and
> Member 3 (M3-7, M3-8) merge their detectors and samples.

## Results after the fixes

Every vulnerable JavaScript sample has a paired fixed sample applying the recommendation from its
YAML rule:

| Rule | Vulnerable pattern | Fixed pattern | Findings after fix |
|---|---|---|---|
| `cross-site-scripting` | `container.innerHTML = "<p>" + comment + "</p>"` | `document.createElement("p")` + `paragraph.textContent = comment` | **0** |
| `code-injection` | `eval(req.query.formula)` | Static `DISCOUNT_RATES` lookup table | **0** |
| `open-redirect` | `res.redirect(req.query.next)` | Static `ALLOWED_DESTINATIONS` allowlist lookup with default `"/dashboard"` | **0** |
| `weak-cryptography` | `crypto.createHash("md5")` | `crypto.scryptSync(password, salt, 64)` | **0** |

All four fixed samples scan completely clean (**0 false positives**). In addition, the scan
comparison tests (`tests/reporting/test_compare.py` and `tests/api/test_api.py`) verify that when a
vulnerability is fixed while lines are inserted above another unfixed vulnerability, `compare()`
accurately places the resolved issue in `fixed` and keeps the shifted issue in `remaining`.
