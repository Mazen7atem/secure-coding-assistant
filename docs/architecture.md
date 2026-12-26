# Architecture

This page is for the team. The report section is `report/03-architecture.md` (M1-7).

## One scan, step by step

```mermaid
sequenceDiagram
    participant P as Web page (M3)
    participant A as API (M2)
    participant S as Scanner (M1)
    participant D as Detectors (all)
    P->>A: upload or snippet
    A->>A: check limits, read as text
    A->>S: list of InputFile
    loop each file
        S->>S: parse into a SourceFile
        S->>D: detect(source_file)
        D-->>S: list of RawFinding
    end
    S->>S: merge rule text, remove duplicates, sort
    S-->>A: ScanResult
    A->>A: store the scan
    A-->>P: ScanResult as JSON
```

To verify a fix, the page scans again and asks the API to compare the two scan ids.

## Modules

| Folder | Job | Owner |
|---|---|---|
| `backend/app/contracts/` | Data models and the detector interface | Everyone |
| `backend/app/engine/` | Parser, registry, scanner, taint tracking | Member 1 |
| `backend/app/detectors/` | One module per vulnerability type | All, by language |
| `backend/app/rules/` | One YAML file per vulnerability: text and examples | The detector's owner |
| `backend/app/api/` | Routes, safe uploads, scan store | Member 2 |
| `backend/app/reporting/` | Report export and scan comparison | Member 2 |
| `frontend/` | Web page and live editor, served by FastAPI | Member 3 |

## Decisions

- **Detectors return a `RawFinding` without text.** The explanation lives in YAML, so it can be improved
  without touching code, and every finding of a type reads the same.
- **A detector depends only on `SourceFile`.** Taint tracking is a helper that a detector may use. This
  lets all members work at the same time.
- **tree-sitter for all languages.** One API gives syntax trees for Python, JavaScript and C, and it still
  returns a tree when the code has a syntax error.
- **Scanned code is only text.** It is never executed, imported or shown as HTML.
- **No frontend build step.** Plain HTML, CSS and JavaScript, with Monaco stored in the repository, so the
  demo works offline.
- **Scans live in memory.** The tool runs on one computer for one user, so a database is not needed. A
  restart deletes all scans.
