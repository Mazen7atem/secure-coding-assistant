# System architecture

Owner: Member 1.

The system is one Python program with a web page. A user sends code, the program reads it as text, and the page
shows the problems. The scanned code is never run.

## Modules and data flow

```mermaid
flowchart LR
    Page["Web page"] -->|code or zip| API["API and safe uploads"]
    API -->|list of InputFile| Scanner
    Scanner --> Parser
    Parser -->|SourceFile| Scanner
    Registry -->|detectors and rules| Scanner
    Scanner --> Detectors["Detectors"]
    Detectors -->|RawFinding| Scanner
    Taint["Taint tracking"] -.-> Detectors
    Scanner -->|ScanResult| Store["Scan store"]
    Store --> Report["Report and compare"]
```

| Module | Folder | Job |
|---|---|---|
| API | `backend/app/api/` | Receives code, checks uploads, returns results |
| Engine | `backend/app/engine/` | Parser, registry, scanner and taint tracking |
| Detectors | `backend/app/detectors/` | One file for each vulnerability type |
| Rules | `backend/app/rules/` | One YAML file for each type, with the text for the user |
| Reporting | `backend/app/reporting/` | HTML and JSON reports, and the comparison of two scans |
| Web page | `frontend/` | Upload form, results and live editor |

### One scan, step by step

1. **Upload.** The API checks the size, the file type and the content, and turns the upload into a list of
   `InputFile` objects. Each one has a path, a language and the text.
2. **Prepare.** The scanner loads all rules and gets the detectors for the languages in the upload.
3. **Parse.** The parser turns each text into a syntax tree. If the code has a syntax error, the tree still
   contains the correct parts. The scanner notes the line of the error and continues.
4. **Detect.** Each detector reads the tree and returns `RawFinding` objects: the place, the certainty and the
   path of the data, but no explanation.
5. **Complete.** The scanner removes duplicates, sorts by severity, file and line, and adds the text of the rule
   to each finding. The findings get ids that are unique in the scan, and the scan gets a random id (UUID).
6. **Store.** The API keeps the newest 100 results in memory, so that the user can open, download or compare them.

### When something goes wrong

A security tool must not hide that it skipped something. Each problem is therefore listed in the `errors` of the
result, and the rest of the scan continues:

| Problem | What happens |
|---|---|
| A file has a syntax error | It is reported with its line, and the rest of the file is scanned |
| A detector fails on a file | It is reported for that file, and the other detectors continue |
| A detector is not finished | It is reported once for each scan |

A broken rule file is different. The rules are part of our program, so it is our own mistake. The scan stops with
an error that names the file.

## Shared contracts

Three people worked on the parts at the same time. We therefore agreed on the data between the parts first. It is
defined in `backend/app/contracts/` with Pydantic models, which refuse unknown or missing fields.

| Model | From | To | Content |
|---|---|---|---|
| `InputFile` | API | Scanner | Path, language and text of one file |
| `SourceFile` | Parser | Detector | The same, plus the syntax tree |
| `RawFinding` | Detector | Scanner | Rule id, place, code, confidence and trace |
| `Finding` | Scanner | API | `RawFinding`, plus severity, explanation and examples |
| `ScanResult` | Scanner | API, page and report | All findings, the counts and the errors |
| `CompareResult` | Compare | Page | Fixed, remaining and new findings |

A detector is a class with a rule id, a set of languages and one method:

```python
class Detector(ABC):
    rule_id: ClassVar[str]
    languages: ClassVar[frozenset[Language]]

    def detect(self, source_file: SourceFile) -> list[RawFinding]: ...
```

One rule for all parts is easy to get wrong: lines and columns start at 1, and columns count characters.
tree-sitter starts at 0 and counts bytes, so a letter such as "é" counts twice. The function `make_finding` in
`engine/nodes.py` converts both, and every finished detector uses it.

## Design decisions and technology choices

| Decision | Reason | Disadvantage |
|---|---|---|
| **tree-sitter** parses all three languages | One library and one way to read the tree. It also returns a tree for code with errors, which is normal while someone is typing | The tree has no types and does not know where a function is defined |
| **Our own detection engine** instead of an existing scanner | We can explain every result, and the trace shows how we reached it | We know fewer patterns than a large tool |
| **Rule text in YAML**, separate from the code | The text can be improved without changing code, and every finding of a type has the same text | A rule has two files that must fit together. A test checks this |
| **Detectors are found automatically** | A new detector is one new file. Two members never have to change the same list | A wrong rule id is only noticed when the program runs. A test checks this too |
| **Each detector runs separately** | One mistake cannot stop the whole scan | A failed detector needs attention from the user, so it is shown in the errors |
| **No recursion on the syntax tree** | Python stops after about 1,000 nested calls. An attacker could hide a problem behind 3,000 brackets | The code keeps its own list of open work, which is harder to read. One detector, improper input validation, does use recursion and stops at 80 levels, see [limitations](08-limitations.md) |
| **FastAPI and Pydantic** | Input is checked automatically, and the API has an interactive page for tests | More packages than a very small server needs |
| **Results only in memory** | The tool runs on one computer for one user, so it needs no database | A restart deletes all scans |
| **Plain HTML, CSS and JavaScript** | No build step, and the demo works without internet | No ready-made components |
