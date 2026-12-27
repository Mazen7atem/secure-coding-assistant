# Demo guide

Owner: Everyone (ALL-4). The demo shows the full loop for each vulnerability type: detect, explain, fix, verify.

## Is everything ready?

```bash
python evaluation/rehearse_demo.py
```

The script does the whole demo through the real API in about a second. For each sample it scans the vulnerable
file, scans the fixed file, compares both scans and downloads the report. It prints `READY` or the problem, and
needs no internet. Add `--show` to see each finding and the path of the data.

The demo is ready when it says `12 of 12`. This is the case since 27 December 2026.

## Before the demo

1. Update the copy: `git switch main`, `git pull`, then `python -m pip install -e ".[dev]"` while there is still
   internet.
2. Run the rehearsal script. Do not start with a problem that you already know.
3. Turn off Wi-Fi. The demo must work without internet.
4. Start the server **without** `--reload`: `uvicorn app.main:app`. Scans are kept in memory, so a restart
   deletes them.
5. Open <http://127.0.0.1:8000>, zoom in until the last row can read it, and close all other windows.
6. Open the folder `samples/` in the file manager. Never run a sample. Some of them are really dangerous.

## The demo

The times are a proposal for 10 minutes. Change them when the time limit is known.

| Time | Who | What to do | What to say |
|---|---|---|---|
| 0:00 | Mazen | Paste `vulnerable/python/sql_injection.py` into the code editor. Open the finding, show the path of the data, and click **Set current as baseline** | "The name comes from the visitor in line 10, is joined into the query in line 11, and reaches the database in line 12." |
| 1:30 | Mazen | Show the corrected example, paste `fixed/python/sql_injection.py`, and click **Compare with baseline** | "The value is now sent separately. The finding moved to fixed, and nothing new appeared." |
| 2:30 | Mazen | The other three Python samples, vulnerable then fixed | One sentence for each: where the data comes from, and what an attacker can do |
| 4:00 | Borhany | The four JavaScript samples, vulnerable then fixed | "Weak cryptography has no path. The name of the algorithm is already the problem." |
| 6:00 | Borhany | Download the HTML report of one scan and open it | "The code is shown as text. A script inside the scanned code does not run here." |
| 6:30 | Ziad | The three C samples and hardcoded credentials, vulnerable then fixed | "C has no automatic check of sizes, so the program must do it." |
| 8:30 | Ziad | Type vulnerable code in the live editor, then correct it | "The line is marked while I type, and the mark disappears after the correction." |
| 9:30 | Everyone | Say one limitation openly | "We follow data inside one function. Between functions, we can miss a problem." |

For a comparison, keep the same file name in both scans. With another name, the finding appears as fixed only because
the file is gone.

## If something goes wrong

| Problem | What to do |
|---|---|
| The page does not work | Run `python evaluation/rehearse_demo.py --show` and explain the output |
| The server does not start because the port is in use | `uvicorn app.main:app --port 8001`, and open that port |
| Someone started the server again, and the comparison says "Scan not found" | Scan both files again |
| The computer fails | Use the second computer, prepared with the same steps |

Do not use `/docs` as a second plan. That page needs internet.

## Rehearsals

Practise the full demo at least twice, with a clock and without Wi-Fi. Write down each real rehearsal here.

| Date | Who was there | Time needed | Types ready | What to improve |
|---|---|---|---|---|
| | | | | |
