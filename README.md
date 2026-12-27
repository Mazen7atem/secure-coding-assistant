# Secure Coding Assistant

A tool that reads source code, finds security problems, explains why they are dangerous, and shows
how to fix them. It supports Python, JavaScript and C.

This is our project for CSC412, Software Security.

> **Status: in progress.** Scans are real, but not all detectors are finished, and the web page is still a
> placeholder.
> See [Project status](#12-project-status).

## 1. What we are building

A developer uploads a file or a project, or types code in the browser. The tool lists each problem
with its name, severity, file and line, says why it is dangerous, and shows a safe version.

**Our contribution.** We write our own detection engine and do not wrap another scanner. The tool
follows a loop:

1. **Detect:** rules on the syntax tree, plus simple taint tracking. Taint tracking follows
   untrusted data (such as a web request) to a dangerous call (such as a database query).
2. **Explain:** show the path that the data took, in plain language.
3. **Fix:** show a secure example in the same programming language.
4. **Verify:** scan again and show which problems are fixed, which remain, and which are new.

## 2. Architecture

```mermaid
flowchart LR
    Page["Web page and live editor<br/>Member 3"] -->|code or zip| API["API and safe uploads<br/>Member 2"]
    API --> Scanner["Scanner and parser<br/>Member 1"]
    Scanner --> Detectors["12 detectors<br/>all members"]
    Taint["Taint tracking<br/>Member 1"] -.-> Detectors
    Rules[("YAML rules<br/>all members")] --> Scanner
    Scanner --> Store[("Scan store<br/>Member 2")]
    Store --> Report["Report and compare<br/>Member 2"]
    Report --> Results["Results in the page,<br/>report download<br/>Member 3"]
```

The API turns an upload into text. The scanner parses it, runs the detectors for its language, and
adds the explanation from the YAML rules. The page shows the result, and the reporting module exports
it or compares it with an earlier scan. Scanned code is only read, never run.

All parts share the data models in `backend/app/contracts/`. More detail:
[architecture](docs/architecture.md), [API](docs/api.md), [adding a rule](docs/adding-a-rule.md).

## 3. Quick start

You need Git and Python 3.11 or newer. To push changes, you must also be a collaborator on the
repository and signed in to GitHub, for example with `gh auth login`.

**Linux**

```bash
git clone https://github.com/Mazen7atem/secure-coding-assistant.git
cd secure-coding-assistant
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

If you use the fish shell, activate with `source .venv/bin/activate.fish`.

**Windows (PowerShell)**

```powershell
git clone https://github.com/Mazen7atem/secure-coding-assistant.git
cd secure-coding-assistant
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

If PowerShell refuses to run the activation script, run
`Set-ExecutionPolicy -Scope Process RemoteSigned` and try again.

**Run and test (both systems)**

```bash
uvicorn app.main:app --reload
```

Open <http://127.0.0.1:8000>. The API can be tried at <http://127.0.0.1:8000/docs> (that page needs
internet). Stop the server with Ctrl+C.

```bash
pytest
ruff check .
ruff format .
```

## 4. Team

| Member | Name | GitHub | Module | Owned folders |
|---|---|---|---|---|
| 1 | Mazen | [Mazen7atem](https://github.com/Mazen7atem) | Analysis engine | `backend/app/engine/`, `backend/app/detectors/python/` |
| 2 | Borhany | [totosborhany](https://github.com/totosborhany) | API, reporting, evaluation | `backend/app/api/`, `backend/app/reporting/`, `backend/app/detectors/javascript/`, `evaluation/` |
| 3 | Ziad | [ZiadNader1](https://github.com/ZiadNader1) | Web interface and live editor | `frontend/`, `backend/app/detectors/c/`, `backend/app/detectors/common/` |

Each member also owns the rules, samples and tests of their own detectors. `backend/app/contracts/`,
`fixtures/` and `docs/api.md` belong to everyone.

## 5. Vulnerabilities

The assignment asks for at least 10 types. We do 12.

| # | Vulnerability | CWE | OWASP Top 10:2025 | Language | Default severity | Owner |
|---|---|---|---|---|---|---|
| 1 | SQL injection | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | A05 Injection | Python | Critical | Member 1 |
| 2 | OS command injection | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | A05 Injection | Python | Critical | Member 1 |
| 3 | Path traversal | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) | A01 Broken Access Control | Python | High | Member 1 |
| 4 | Insecure deserialization | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | A08 Software or Data Integrity Failures | Python | Critical | Member 1 |
| 5 | Cross-site scripting (XSS) | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | A05 Injection | JavaScript | High | Member 2 |
| 6 | Code injection (`eval`) | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) | A05 Injection | JavaScript | Critical | Member 2 |
| 7 | Open redirect | [CWE-601](https://cwe.mitre.org/data/definitions/601.html) | A01 Broken Access Control | JavaScript | Medium | Member 2 |
| 8 | Weak cryptography | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | A04 Cryptographic Failures | JavaScript | Medium | Member 2 |
| 9 | Buffer overflow (unsafe memory functions) | [CWE-120](https://cwe.mitre.org/data/definitions/120.html) | none | C | Critical | Member 3 |
| 10 | Format string | [CWE-134](https://cwe.mitre.org/data/definitions/134.html) | none | C | High | Member 3 |
| 11 | Improper input validation (unchecked external number used as index or size) | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | A05 Injection | C | Medium | Member 3 |
| 12 | Hardcoded credentials | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | A07 Authentication Failures | All three | High | Member 3 |

"None" means that the official [OWASP Top 10:2025](https://owasp.org/Top10/2025/) pages do not list
this CWE. Detecting a type in more languages is a stretch goal, only after all 12 work.

## 6. Tasks

Tick the box in the pull request that finishes the task.

### Member 1 (Mazen): analysis engine and Python detectors

- [x] **M1-1** Parser wrapper (Phase 1, [issue #5](https://github.com/Mazen7atem/secure-coding-assistant/issues/5))
  *Done when:* all three languages parse, and a file with a syntax error does not crash the scan.
- [x] **M1-2** Detector registry and rule loader (Phase 1, [issue #6](https://github.com/Mazen7atem/secure-coding-assistant/issues/6))
  *Done when:* all 12 rules load, and a broken YAML file gives an error that names the file.
- [x] **M1-3** Scanner (Phase 1, [issue #7](https://github.com/Mazen7atem/secure-coding-assistant/issues/7))
  *Done when:* a scan returns complete findings, and one failing detector is reported in `errors` without stopping the scan.
- [x] **M1-4** Taint tracking inside a function (Phase 2, [issue #8](https://github.com/Mazen7atem/secure-coding-assistant/issues/8))
  *Done when:* a Python test shows the full trace from source to sink, a sanitizer stops it, and the API works for JavaScript and C.
- [x] **M1-5** Python detectors and rules (Phase 2, [issue #9](https://github.com/Mazen7atem/secure-coding-assistant/issues/9))
  *Done when:* all four meet the definition of done.
- [x] **M1-6** Python samples and tests (Phase 2, [issue #10](https://github.com/Mazen7atem/secure-coding-assistant/issues/10))
  *Done when:* tests prove the right line for each vulnerable sample and no finding for each fixed one.
- [x] **M1-7** Report: architecture, detection techniques (Phase 4, [issue #11](https://github.com/Mazen7atem/secure-coding-assistant/issues/11))
  *Done when:* both sections are complete.

### Member 2 (Borhany): API, reporting, evaluation and JavaScript detectors

- [x] **M2-1** Scan endpoints and scan store (Phase 1, [issue #12](https://github.com/Mazen7atem/secure-coding-assistant/issues/12))
  *Done when:* a scan of real code can be read again by its id, and the oldest scan is dropped at the limit.
- [x] **M2-2** Safe uploads (Phase 1, [issue #13](https://github.com/Mazen7atem/secure-coding-assistant/issues/13))
  *Done when:* a test for each kind of bad upload shows a clear error and no files left behind.
- [x] **M2-3** Report export (Phase 2, [issue #14](https://github.com/Mazen7atem/secure-coding-assistant/issues/14))
  *Done when:* both formats download, and code that contains `<script>` appears as text in the HTML.
- [x] **M2-4** Compare two scans (Phase 3, [issue #15](https://github.com/Mazen7atem/secure-coding-assistant/issues/15))
  *Done when:* a test that adds lines above a finding still reports it as remaining.
- [x] **M2-5** Evaluation script (Phase 3, [issue #16](https://github.com/Mazen7atem/secure-coding-assistant/issues/16))
  *Done when:* one command prints the table for all 12 types.
- [x] **M2-6** JavaScript detectors and rules (Phase 2, [issue #17](https://github.com/Mazen7atem/secure-coding-assistant/issues/17))
  *Done when:* all four meet the definition of done.
- [x] **M2-7** JavaScript samples and tests (Phase 2, [issue #18](https://github.com/Mazen7atem/secure-coding-assistant/issues/18))
  *Done when:* tests prove the right line for each vulnerable sample and no finding for each fixed one.
- [x] **M2-8** Report: reporting module, testing results, limitations (Phase 4, [issue #19](https://github.com/Mazen7atem/secure-coding-assistant/issues/19))
  *Done when:* the three sections are complete and use the real evaluation numbers.

### Member 3 (Ziad): web interface, live editor and C detectors

- [ ] **M3-1** Upload page (Phase 1, [issue #20](https://github.com/Mazen7atem/secure-coding-assistant/issues/20))
  *Done when:* a file and a zip can be sent, and a refused upload shows a message the user understands.
- [ ] **M3-2** Results view (Phase 1, [issue #21](https://github.com/Mazen7atem/secure-coding-assistant/issues/21))
  *Done when:* every finding of the mock scan is shown, and the filters and the jump work.
- [ ] **M3-3** Finding details (Phase 2, [issue #22](https://github.com/Mazen7atem/secure-coding-assistant/issues/22))
  *Done when:* all rule text and every trace step of a finding are visible.
- [ ] **M3-4** Live editor (bonus) (Phase 3, [issue #23](https://github.com/Mazen7atem/secure-coding-assistant/issues/23))
  *Done when:* typing vulnerable code underlines it, fixing it removes the line, and it works without internet.
- [ ] **M3-5** Verify view (Phase 3, [issue #24](https://github.com/Mazen7atem/secure-coding-assistant/issues/24))
  *Done when:* fixing a sample moves its finding to fixed, and the report downloads.
- [ ] **M3-6** Show scanned code safely (Phase 2, [issue #25](https://github.com/Mazen7atem/secure-coding-assistant/issues/25))
  *Done when:* code that contains `<script>` or `<img onerror>` appears as text in every view, and no script runs.
- [ ] **M3-7** C detectors, credentials detector, and rules (Phase 2, [issue #26](https://github.com/Mazen7atem/secure-coding-assistant/issues/26))
  *Done when:* all four meet the definition of done.
- [ ] **M3-8** C and credentials samples and tests (Phase 2, [issue #27](https://github.com/Mazen7atem/secure-coding-assistant/issues/27))
  *Done when:* tests prove the right line for each vulnerable sample and no finding for each fixed one.
- [ ] **M3-9** Report: interface and user guide (Phase 4, [issue #28](https://github.com/Mazen7atem/secure-coding-assistant/issues/28))
  *Done when:* a new user can scan, fix and verify a sample by following the guide.

### Everyone

- [ ] **ALL-1** Agree on the contracts before coding (Phase 1, [issue #1](https://github.com/Mazen7atem/secure-coding-assistant/issues/1))
  *Done when:* all three members have said yes in this issue.
- [ ] **ALL-2** Report: introduction, similar tools, conclusion (Phase 4, [issue #2](https://github.com/Mazen7atem/secure-coding-assistant/issues/2))
  *Done when:* the three sections are complete and all members have read them.
- [ ] **ALL-3** Presentation (Phase 4, [issue #3](https://github.com/Mazen7atem/secure-coding-assistant/issues/3))
  *Done when:* the slides are ready and every member has practised their part.
- [ ] **ALL-4** Demo rehearsal (Phase 4, [issue #4](https://github.com/Mazen7atem/secure-coding-assistant/issues/4))
  *Done when:* all 12 are detected, all 12 fixed samples are clean, and the demo fits the time limit.

## 7. Working at the same time

You do not have to wait for each other. Until a part is ready, use what is in the last column.

| Who | Needs | From | Until it is ready |
|---|---|---|---|
| Members 2 and 3 | Parsed files for detector tests | M1-1 | Ready. Tests can use the `make_source` fixture in `tests/conftest.py` |
| Members 2 and 3 | Taint tracking | M1-4 | Ready: `find_flows` in `engine/taint.py`. It is optional |
| Member 2 | The scanner | M1-3 | Ready |
| Member 3 | Scan results | M2-1 | Ready. `GET /api/scans/mock-scan` always returns an example scan with findings of all kinds |
| Member 3 | Report and compare | M2-3, M2-4 | Ready. Both endpoints also accept the scan id `mock-scan` |
| Member 2 | Samples from everyone | M1-6, M3-8 | Start the evaluation with your own JavaScript samples |
| Member 1 | Nothing | | |

`fixtures/sample_scan.json` has no Low finding, because none of our 12 types is Low by default.
Member 3 can change one finding locally to test that badge.

## 8. Phases

| Phase | Tasks | Goal |
|---|---|---|
| 1. Foundation | ALL-1, M1-1 to M1-3, M2-1, M2-2, M3-1, M3-2 | One real detector works from upload to screen (SQL injection, the first part of M1-5) |
| 2. Detection | M1-4 to M1-6, M2-3, M2-6, M2-7, M3-3, M3-6 to M3-8 | All 12 detectors work, with samples |
| 3. Verify and bonus | M2-4, M2-5, M3-4, M3-5 | Fixes can be verified, and the live editor works |
| 4. Delivery | M1-7, M2-8, M3-9, ALL-2 to ALL-4 | Report, presentation and rehearsal are done. Deadline: TBD |

## 9. Git workflow

1. Update your copy: `git switch main`, then `git pull`.
2. Create a branch named after your member number and the topic: `git switch -c m1/taint-tracking`.
3. Commit small steps, then run `ruff check .`, `ruff format .` and `pytest`.
4. Push, open a pull request, and write `Closes #` with the issue number.
5. Merge when CI is green. All three members review the whole project together before delivery.

Never push directly to `main`. The full rules are in [CONTRIBUTING.md](CONTRIBUTING.md).

## 10. Definition of done

A task is done when its "done when" line is true, and tests and lint pass. All three members review
everything together before delivery. A **detector** is done when:

- the vulnerable sample is detected at the right line
- the fixed sample gives no finding for that rule
- the YAML text is complete
- the tests pass
- known false positives are written in `docs/report/08-limitations.md`

## 11. How the tasks cover the marks

| Category | Marks | Tasks |
|---|---|---|
| System design and architecture | 15 | ALL-1, M1-1 to M1-4, M1-7, M2-1, M2-2 |
| Vulnerability detection | 25 | M1-3 to M1-6, M2-6, M2-7, M3-7, M3-8 |
| Developer interface and usability | 15 | M3-1 to M3-3, M3-5, M3-6, M3-9 |
| Security reporting and recommendations | 15 | M2-3, M2-4, M3-3, M3-5, and the YAML text in M1-5, M2-6, M3-7 |
| Testing and evaluation | 15 | M1-6, M2-5, M2-7, M2-8, M3-8, ALL-4 |
| Technical report and presentation | 15 | M1-7, M2-8, M3-9, ALL-2 to ALL-4 |
| Bonus: real-time detection | up to 10 | M3-4 |

## 12. Project status

| Part | Status |
|---|---|
| Shared contracts | Written, waiting for the team to agree (ALL-1) |
| `GET /api/languages` | Works |
| `GET /api/rules` | Works, reads the rule files |
| Scan endpoints (`POST /api/scan/*`, `GET /api/scans/{id}`) | Work, with real scans |
| Report endpoint (`GET /api/scans/{id}/report`) | Implemented (HTML with Jinja2 autoescape and JSON downloads) |
| Compare endpoint (`GET /api/scans/{before}/compare/{after}`) | Implemented (matches findings across shifted line numbers) |
| Web page | Placeholder. Its button sends an empty snippet, so it shows an empty scan. The example scan is at `GET /api/scans/mock-scan` |
| Parser, registry, scanner, taint tracking | Implemented |
| All 12 detectors | 4 Python (M1-5) and 4 JavaScript (M2-6) detectors implemented; C/common detectors not implemented |
| Rule files | 4 Python (M1-5) and 4 JavaScript (M2-6) rules complete; C/common rule text is TODO |
| Scan store (`ScanStore`) | Implemented (bounded in-memory FIFO store) |
| Safe uploads (`uploads.py`) | Implemented (size/count limits, allowed extensions, zip-slip & zip-bomb guards, temp cleanup) |
| Report export (`export.py`) | Implemented (JSON and autoescaped HTML) |
| Compare scans (`compare.py`) | Implemented (line-shift-resilient multiset matching) |
| Live editor | Not implemented. Monaco 0.58.0 is in `frontend/vendor/monaco/` |
| Evaluation script (`evaluation/evaluate.py`) | Implemented (prints TP/FP/FN/precision/recall table for all 12 types) |
| Demo rehearsal (`evaluation/rehearse_demo.py`) | Script and [demo guide](docs/presentation/demo.md) written (ALL-4). 8 of 12 types are ready. The rehearsal with the whole team is still to do |
| Samples | 8 Python (M1-6) and 8 JavaScript (M2-7) samples, half vulnerable and half fixed; C/common pending |
| Report and presentation | Sections 01, 02 and 09 (ALL-2) written, waiting for all members to read them. Sections 03 and 04 (M1-7) and 06, 07 and 08 (M2-8) written. The C and credentials results in 04, 07, 08 and 09 are pending (M3-7, M3-8). Section 05 (M3-9) is an outline. The [slides](docs/presentation/slides.pptx) (ALL-3) are written. Slide 11 needs a screenshot of the finished page, and every member still has to practise |

A detector that is not finished is listed in the `errors` of each scan. Only the example scan
`mock-scan` is mock data: its responses have the header `X-Mock-Data: true` and contain `"mock": true`,
and the page then shows a "Mock data" banner. Update this table when you finish a
task.
