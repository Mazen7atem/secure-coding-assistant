# Testing results

Owner: Member 2.

## Method and samples

We test the system at two levels:

1. **Automated unit and API tests (`pytest`):** Verify every component in isolation and through the
   FastAPI `TestClient`—including shared Pydantic contracts, tree-sitter grammars for all three
   languages, `ScanStore` FIFO eviction, all bad-upload security rejections (zip-slip, zip-bomb,
   symlinks, oversized uploads, disallowed extensions, temp cleanup), HTML XSS escaping,
   line-shift-resilient scan comparison, evaluation metric math, and detector edge cases. All
   **552 tests** currently pass (`ruff check .`, `ruff format --check .`, and `pytest`).
2. **Ground-truth vulnerability evaluation (`python evaluation/evaluate.py`):** Runs the detection
   engine over paired vulnerable and fixed sample programs in `samples/vulnerable/` and
   `samples/fixed/` and compares actual findings against `evaluation/expected.yaml`. Each sample
   file contains one targeted vulnerability (marked with `VULNERABLE` in `samples/vulnerable/`) and
   a corresponding secure rewrite in `samples/fixed/` expected to produce zero findings.

In addition, `python evaluation/rehearse_demo.py` does the whole demonstration through the API: it scans each
vulnerable sample and its corrected version, compares both scans and downloads the report. All 12 types
pass all of these steps.

Findings are matched using `(file, rule_id, line)` multisets to compute:

- **True Positives (TP):** expected vulnerabilities detected at the exact target line.
- **False Positives (FP):** reported findings not expected (including any finding on a fixed sample
  or on the wrong line).
- **False Negatives (FN):** expected vulnerabilities missed by the scanner.
- **Precision:** `TP / (TP + FP)`
- **Recall:** `TP / (TP + FN)`

## Results per vulnerability type

Running `python evaluation/evaluate.py` on the current repository gives the results below. There are 28
samples: 14 vulnerable ones and 14 corrected ones. Hardcoded credentials has a pair for each of the three languages.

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
| `buffer-overflow` | C | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `format-string` | C | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `improper-input-validation` | C | 1 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| `hardcoded-credentials` | All three | 3 | 0 | 0 | 100.0% | 100.0% | Evaluated |
| **TOTAL** | | **14** | **0** | **0** | **100.0%** | **100.0%** | **28 samples** |

**How to read these numbers.** We wrote the samples ourselves, and there is only one vulnerable sample for each
type and language. The result shows that each detector works for a typical case. It does not show that the tool finds all
problems in other programs. The known gaps are in [limitations](08-limitations.md).

## Test with real code

To look for false alarms and crashes, we also scanned code that we did not write. It was only read as text.

| Code | Files | Findings | Crashes | Slowest file |
|---|---:|---:|---:|---:|
| Python standard library and installed packages, without their tests | 8,155 | 59 | 0 | 0.8 s |
| JavaScript files of the Monaco editor and our page, below 1 MB | 128 | 5 | 0 | 1.4 s |
| C files that are installed with Linux packages, mostly examples and kernel tools | 350 | 214 | 0 | 0.1 s |

The findings for each rule:

| Rule | Python | JavaScript | C |
|---|---:|---:|---:|
| `hardcoded-credentials` | 3 | 0 | 0 |
| `insecure-deserialization` | 40 | | |
| `os-command-injection` | 8 | | |
| `sql-injection` | 7 | | |
| `path-traversal` | 1 | | |
| `weak-cryptography` | | 3 | |
| `code-injection` | | 2 | |
| `buffer-overflow` | | | 148 |
| `format-string` | | | 64 |
| `improper-input-validation` | | | 2 |

**This test helped us to improve a detector.** The first version of the credentials detector reported 1,245 problems in
Monaco and 33 in the Python files. All 1,245 had the name `token`, and none of the 33
was a real password. An editor uses this word for a piece of text with a color, as in `token: "string"`, and not for a secret. Now
a value under the name `token` must also look random. This removed all 1,245 false alarms in Monaco, and 3 findings
are left in the Python files. These 3 are also harmless: a line of documentation and two examples that are not real
secrets.

For the other rules, we did not check each finding for a real attack. Many are probably not a problem, such as a
package that reads its own cache with `pickle`. One is clearly a false alarm:
in `pip`, an object called `request` is not a web request. The numbers depend on the packages that are installed, so
they are different on another computer.

## Test of the web page

We used the page in a real browser (Chrome) with all requests to other servers blocked. A script uploaded a file and
a zip, sent four bad uploads, used the filters, typed in the live editor, corrected the code, compared both scans and
downloaded both reports. Everything worked, and the page did not try to load anything from the internet. Code and file
names with `<script>` and `<img onerror>` appeared as text, and no script ran. This test is not part of `pytest`.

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
| `buffer-overflow` | `strcpy(buffer, input)` | `snprintf(buffer, sizeof buffer, "%s", input)` | **0** |
| `format-string` | `printf(input)` | `printf("%s", input)` | **0** |
| `improper-input-validation` | `atoi` result used as an index | `strtol`, then a check for `i < 0` and `i >= 10` | **0** |
| `hardcoded-credentials` | `password = "DEMO_ONLY_NOT_REAL"` | value from an environment variable | **0** |

All 14 fixed samples scan completely clean (**0 false positives**). In addition, the scan
comparison tests (`tests/reporting/test_compare.py` and `tests/api/test_api.py`) verify that when a
vulnerability is fixed while lines are inserted above another unfixed vulnerability, `compare()`
accurately places the resolved issue in `fixed` and keeps the shifted issue in `remaining`.
