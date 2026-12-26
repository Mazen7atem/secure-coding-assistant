# Samples

Small programs for tests, evaluation and the demo. **Files in `vulnerable/` are insecure on
purpose. Never run them.** The scanner only reads them as text.

Each vulnerable sample has a corrected version with the same name in `fixed/`:

```
samples/vulnerable/python/sql_injection.py
samples/fixed/python/sql_injection.py
```

| Vulnerability | Folder | File name | Task |
|---|---|---|---|
| SQL injection | python | `sql_injection.py` | M1-6 |
| OS command injection | python | `os_command_injection.py` | M1-6 |
| Path traversal | python | `path_traversal.py` | M1-6 |
| Insecure deserialization | python | `insecure_deserialization.py` | M1-6 |
| Cross-site scripting (XSS) | javascript | `cross_site_scripting.js` | M2-7 |
| Code injection (eval) | javascript | `code_injection.js` | M2-7 |
| Open redirect | javascript | `open_redirect.js` | M2-7 |
| Weak cryptography | javascript | `weak_cryptography.js` | M2-7 |
| Buffer overflow (unsafe memory functions) | c | `buffer_overflow.c` | M3-8 |
| Format string | c | `format_string.c` | M3-8 |
| Improper input validation | c | `improper_input_validation.c` | M3-8 |
| Hardcoded credentials | python | `hardcoded_credentials.py` | M3-8 |
| Hardcoded credentials | javascript | `hardcoded_credentials.js` | M3-8 |
| Hardcoded credentials | c | `hardcoded_credentials.c` | M3-8 |

Rules for samples:

- One vulnerability type per file, short enough to show on a slide.
- Mark the dangerous line with a comment that contains `VULNERABLE`. Tests can then find the line.
- Add both files to `evaluation/expected.yaml`.
- Fake credentials must be obviously fake, such as `not-a-real-password`. Never copy the format of
  a real key, or GitHub will report it.
