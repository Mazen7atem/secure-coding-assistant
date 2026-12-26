# API

The models are in `backend/app/contracts/models.py`. With the server running, try the API at
<http://127.0.0.1:8000/docs>.

| Method | Path | Purpose | Returns |
|---|---|---|---|
| GET | `/api/languages` | Supported languages | list of `LanguageInfo` |
| GET | `/api/rules` | Rule list | list of `RuleSummary` |
| POST | `/api/scan/snippet` | Scan code from the live editor | `ScanResult` |
| POST | `/api/scan/file` | Scan one uploaded file | `ScanResult` |
| POST | `/api/scan/project` | Scan a .zip project | `ScanResult` |
| GET | `/api/scans/{id}` | Read a scan again | `ScanResult` |
| GET | `/api/scans/{id}/report?format=html\|json` | Download the report (default `html`) | a file |
| GET | `/api/scans/{before_id}/compare/{after_id}` | Compare two scans | `CompareResult` |

## Requests

`POST /api/scan/snippet` takes JSON:

```json
{ "code": "print('hello')", "language": "python", "filename": "hello.py" }
```

`POST /api/scan/file` takes a form with two fields: `file` and `language`.

`POST /api/scan/project` takes a form with one field: `file`, a .zip. The language of each file comes
from its extension, as listed by `/api/languages`.

`language` is `python`, `javascript` or `c`.

## Responses

[`fixtures/sample_scan.json`](../fixtures/sample_scan.json) is a complete `ScanResult`. Things to know:

- `line`, `column` and `end_line` start at 1. `column` counts characters.
- `trace` goes from source to sink. It is empty when the problem is not about data flow.
- `owasp` can be `null`.
- `errors` lists problems that did not stop the scan. Each has a `message`, and a `file` or `null`.
- In a comparison, `fixed` holds findings from the earlier scan, and `remaining` and `new` hold findings
  from the later scan.

## Errors

| Status | Meaning |
|---|---|
| 400 | The upload was refused (unsupported extension, invalid/corrupt `.zip`, binary/non-UTF-8 file, zip-slip path traversal, symlink inside `.zip`, or no supported source files) |
| 404 | There is no scan with this id |
| 413 | The upload or snippet exceeds size, file-count, entry-count, or zip-bomb limits |
| 422 | The request is not valid, such as an unknown language |

## Mock data

Every endpoint except `/api/languages` returns mock data for now and ignores its input. Mock responses
have the header `X-Mock-Data: true`, and mock scans and comparisons contain `"mock": true`. The only scan
id that exists is `mock-scan`.
