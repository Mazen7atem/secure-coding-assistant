# False positives and limitations

Owner: Member 2.

Every member documents the known false positives and false negatives of their detectors here so
users understand the tool's boundaries.

## Known false positives

### JavaScript detectors (Member 2)

- **Cross-site scripting (`cross-site-scripting`):** Any non-literal expression assigned to
  `innerHTML` / `outerHTML` or passed to `insertAdjacentHTML` / `document.write` is flagged unless
  wrapped in a recognized sanitizer (`DOMPurify.sanitize`, `escapeHtml`, `sanitizeHtml`). Custom
  sanitizer functions with different names or HTML assembled only from trusted internal constants
  will be reported as medium-confidence findings. In joined text, every part is checked separately.
- **Code injection (`code-injection`):** Any call to `eval()` or `new Function()` is flagged even
  when the argument is a hardcoded constant string (with medium confidence), and passing a variable
  whose declaration holds a non-function value to `setTimeout` / `setInterval` is flagged even if
  the string is developer-controlled.
- **Open redirect (`open-redirect`):** Dynamic values passed to `res.redirect()`, `location.href`,
  `location.assign()`, or `location.replace()` are flagged unless they come from a static string or
  a static object-literal allowlist. Custom runtime URL validators (such as checking
  `url.startsWith("/") && !url.startsWith("//")` in an `if` statement) are not tracked yet and can
  cause false positives. Only `if (!ALLOWED.includes(url)) { url = "/home"; }` is understood, also with
  `has`.
- **Weak cryptography (`weak-cryptography`):** Uses of MD5 or SHA-1 for non-security purposes (such
  as cache keys, ETag generation, or legacy checksum compatibility) are still flagged because the
  detector cannot distinguish security-sensitive uses from non-cryptographic checksums.

### Python detectors (Member 1)

All four:

- A check with a regular expression, such as `if not re.fullmatch("[a-z]+", name): return`, is not
  understood, because the tool cannot decide if an expression is strict enough. The same is true for a
  check inside another function, such as `if not is_valid(name): return`.
- An object is taken for a web request because of its name, `request`, not because of its type. A program that
  sends requests can use the same name.
- If data passes through one of your own functions, we expect that it is still untrusted and report it with
  medium confidence. This is wrong when that function cleans the data.

For each rule:

- **SQL injection (`sql-injection`):** A parameter that is joined into the query is reported with medium
  confidence, even if every caller passes a fixed value. Any method called `execute` counts, also on an
  object that has nothing to do with a database.
- **OS command injection (`os-command-injection`):** A parameter that is joined into a command is reported
  with medium confidence in the same way. A Python program for its own user is also reported when it puts
  `sys.argv` into a shell command, although that user can already run commands.
- **Path traversal (`path-traversal`):** The check `path.relative_to(folder)` inside `try` and `except
  ValueError` is safe but is reported. So are `Path(name).name` and a check such as `if ".." in name`. The
  last one is not a complete check, because the name can be an absolute path.
- **Insecure deserialization (`insecure-deserialization`):** Every use of `pickle.loads` and similar functions
  is reported, unless the data is a fixed value. If the tool sees no untrusted source, for example for a
  cache file of the program itself, the confidence is low. Data with a checked signature is also reported.

### C and credentials detectors (Member 3)

- **Buffer overflow (`buffer-overflow`):** Every call of `gets`, `strcpy`, `strcat`, `sprintf` and `vsprintf` is
  reported, even if the text always fits, such as `strcpy(buffer, "ok")` with 8 bytes.
- **Format string (`format-string`):** Every format that is not written directly as a text is reported. This includes
  a constant (`const char *format = "%s"`), a macro, and `flag ? "a" : "b"` with two fixed texts.
- **Improper input validation (`improper-input-validation`):** Only a check with both limits, in this form and with
  a number, is understood: `if (i < 0 || i >= 10) return;` or `if (i >= 0 && i < 10)`. A correct check is still
  reported if the limit is a name (`i >= SIZE`) or `sizeof`, if it is written as `i > 9`, or if the program stops with
  `exit()`.
- **Hardcoded credentials (`hardcoded-credentials`):** Any fixed text under a name such as `password` or `token` is
  reported, also a placeholder or a label. The name `token` often means a piece of text and not a secret. In the
  Monaco editor this gave 1,245 false alarms, see [testing results](07-testing-results.md#test-with-real-code).

## Known false negatives

### JavaScript detectors (Member 2)

- **All rules that follow variables:** A value that a nested function assigns to an outer variable is not
  seen.
- **Cross-site scripting:** Does not yet inspect React `dangerouslySetInnerHTML`, template-engine
  unescaped tags (such as EJS `<%- %>`), or cross-file / inter-procedural data flows.
- **Code injection:** Does not detect indirect `eval` aliases (e.g., `const run = eval; run(x)`),
  bracket-notation calls (`window["eval"](x)`), or Node.js `vm.runInNewContext`.
- **Open redirect:** Does not detect raw HTTP `res.setHeader("Location", userUrl)` /
  `res.writeHead(302, { Location: userUrl })` redirects or cross-file taint flows.
- **Weak cryptography:** Does not detect algorithm names stored in external variables or config
  files (e.g., `const alg = "md5"; crypto.createHash(alg)`), nor third-party npm wrappers such as
  `md5()`.

### Python detectors (Member 1)

All four:

- Data is followed inside one function only. It is lost when it goes through a global variable, an attribute
  that another method reads, a nested function that uses a variable of the outer one, or a method such as
  `store.get(name)`.
- Sources are the request objects of Flask, Django, FastAPI and Starlette, `input()`, `sys.argv` and
  `sys.stdin`. Data from a database, a file, a socket or an environment variable is not a source.
- `from module import *` and functions that are stored in a variable (`run = os.system`) are not followed.

For each rule:

- **SQL injection:** A function that only passes its parameter on, such as `def query(sql): db.execute(sql)`, is
  not reported. Query functions with other names, such as `fetch` in asyncpg, are not known.
- **OS command injection:** `subprocess.run(name)` without a shell is not reported, although the user then
  chooses the program. Dangerous options, such as a host name that starts with `-`, are not reported.
- **Path traversal:** An ordinary function parameter is not a source here, because almost every function that
  opens a file has one. `sys.argv` is not a source either. The check `path.startswith("/srv/files")` is
  accepted, although it also allows a folder called `/srv/files-old`. Archives that are unpacked with
  `extractall` are not checked.
- **Insecure deserialization:** Only a fixed list of functions is known. `shelve`, `numpy.load` and `torch.load`
  are not in it.

### C and credentials detectors (Member 3)

- **Buffer overflow:** The size of a buffer is not known. `memcpy(buffer, input, 100)` into 10 bytes is not reported,
  and neither is `scanf("%s", buffer)`.
- **Format string:** A call through a macro, a function pointer or an own function is not seen.
- **Improper input validation:** Only `atoi`, `strtol` and similar functions are sources, so a number from `scanf` is
  missed. The number is lost after a calculation (`n * 4`), after a cast (`(size_t)atoi(text)`), and if it gets its
  value inside an `if` and is used after it. A use inside the condition of an `if` is not checked. If the limit in the
  check is larger than the array, nothing is reported.
- **Improper input validation in deeply nested code:** The detector stops at 80 levels of the syntax tree **without a
  message**. About 40 `else if` in a row are enough to reach this. All other detectors have no such limit.
- **Hardcoded credentials:** Only a fixed list of names is known. `DB_PASSWORD` is found, but `ADMIN_PASSWORD` and
  `AWS_SECRET_ACCESS_KEY` are not. A password is also missed as an argument (`connect(password="...")`), in
  `config["password"] = "..."`, in a JavaScript template text, or in a field of a JavaScript class.

## Limits of the approach

1. **Single-file, intra-procedural analysis:** Our scanner analyzes each file independently using
   tree-sitter syntax trees and lightweight local data-flow tracking. It does not build a
   whole-program call graph or track tainted values across module imports, callbacks, databases, or
   network boundaries.
2. **Dynamic language semantics:** Static AST inspection cannot resolve runtime-computed property
   names, dynamic imports, metaprogramming, or configuration values loaded from environment
   variables or external files.
3. **No runtime or deployment context:** Static analysis sees only source code, not runtime
   mitigations such as Content Security Policy (CSP) headers, WAF rules, database permissions, or
   framework-level middleware that may block or alter exploitability.
4. **Line-shift comparison trade-off:** `compare()` matches findings by `(rule_id, file, normalized
   snippet)` so shifting lines above an unfixed bug keeps it in `remaining`. However, if a developer
   modifies the text of a vulnerable line itself without actually fixing the flaw, its snippet
   changes and `compare()` classifies the old line as `fixed` and the modified line as `new`.
5. **In-memory scan history:** `ScanStore` keeps at most 100 scans in RAM (`max_scans=100`) and
   discards them on server restart. For a single-user local assistant this avoids database overhead,
   but long-term audit history requires downloading the JSON or HTML reports.
6. **Upload and size boundaries:** To protect the host against denial-of-service, uploads larger
   than the configured limits (1 MB per file, 10 MB compressed `.zip`, 20 MB uncompressed, 200
   source files) are rejected rather than partially scanned.
