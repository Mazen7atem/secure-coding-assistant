# Interface and user guide

Owner: Member 3.

The browser workspace uses HTML, CSS and JavaScript modules on the same origin as FastAPI.
Monaco is bundled locally; source is read as text, never evaluated. There are three input modes:
snippet, file and ZIP project. The backend performs all detection.

## Scan a file or project

1. Install the project following the README and run `uvicorn app.main:app --reload`.
2. Open http://127.0.0.1:8000. Select **File** and choose a supported source file, or select
   **ZIP project** and choose an archive. File language is inferred from its extension;
   project languages are detected by the API.
3. Press **Scan source**. A loading message appears while the API runs. An upload refusal
   displays the API's reason. File and snippet size limit is 1 MB; compressed ZIP limit is 10 MB.
4. Check the four severity counts and any scan warnings. A warning means analysis may be incomplete.
   **Try demo scan** loads fixture results and is clearly marked as demo data.

## Read the results

Filter by severity or filename. Select a finding to see its line, confidence, CWE and OWASP
classification, source excerpt, explanation, danger, recommendations, examples and data-flow
trace (when the detector provides one). **Jump to line** focuses the line in the snippet
editor; for file/ZIP scans, it focuses the returned source excerpt because the API does not
return all project source. The app uses DOM text nodes and `textContent` for every dynamic
finding, error and code excerpt. It never injects scanned HTML into the page.

## Use the live editor

Choose **Code editor**, select Python, JavaScript or C and enter source and filename.
With **Live scan** enabled, analysis runs after a 650 ms typing pause; turn it off to scan
manually. Monaco's markers underline findings, and the details list explains them.
The interface ignores stale results when a new edit or scan occurs. Monaco assets are served
locally without a CDN. A textarea remains available if Monaco cannot load (no squiggles
in this fallback).

## Verify a fix

1. In the editor, paste a C example from `samples/vulnerable/c/format_string.c`.
   Select C and use the filename `format_string.c`; scan it.
2. Click **Set current as baseline**.
3. Replace the code with `samples/fixed/c/format_string.c`, keeping the same filename
   and language. Wait for live analysis or press **Scan source**.
4. Press **Compare with baseline**. The API categorizes the finding as fixed; remaining
   and new findings are also listed. File/ZIP users can upload a corrected version with
   the same relative paths and compare it to their baseline.
5. Download the current scan's HTML or JSON report with the report links.

A fixed finding means the scanner no longer matches it, not that the program has been
proved safe. Scan IDs are held by the server in memory (latest 100); a restarted server
or an expired baseline requires rescanning. No source code from a scan is executed.

![Actual workspace with a format-string finding and Monaco marker](interface-screenshot.png)
