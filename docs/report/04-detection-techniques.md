# Detection techniques

Owner: Member 1.

The tool uses two techniques. Some problems are visible in one place, such as `createHash("md5")`. For these, a
rule on the syntax tree is enough. Other problems depend on where the data comes from. For these, we follow the
data through the code.

## Syntax-tree rules

A search for text would find `eval(` in a comment, and miss a call that is written over two lines. We therefore
parse the code first. In the tree, a call is a node with a function name and a list of arguments, however it is
written:

```
crypto.createHash("md5")

call_expression
├── function: member_expression "crypto.createHash"
└── arguments
    └── string "md5"
```

A detector visits all nodes, picks the calls and looks at the name and the arguments. In Python, the engine also
reads the imports. So `from os import system as run` followed by `run(...)` is recognized as `os.system`.

## Taint tracking

Most serious problems have the same shape: data from outside reaches a dangerous function. We call the data
"tainted", and use four terms:

| Term | Meaning | Example |
|---|---|---|
| Source | Where untrusted data enters | `request.args.get("id")` |
| Propagation | How the data moves on | `query = "... " + user_id` |
| Sanitizer | A function that makes the data safe | `shlex.quote(host)` |
| Sink | Where the data can do harm | `cursor.execute(query)` |

### An example

```python
12  user_id = request.args.get("id")
13  query = "SELECT * FROM users WHERE id = " + user_id
14  cursor.execute(query)
```

The tracker reads the lines from top to bottom and remembers which variables are tainted:

| Line | Tainted variables | Step in the trace |
|---|---|---|
| 12 | `user_id` | Untrusted input: request.args.get("id") |
| 13 | `user_id`, `query` | Joined into the text in `query` |
| 14 | `user_id`, `query` | Reaches cursor.execute() |

The user sees these steps with the finding. With `cursor.execute("... WHERE id = ?", (user_id,))` nothing is
reported, because only the first argument of `execute` is dangerous.

### Rules of the tracker

- **One function at a time.** Every function starts with an empty list of variables. A variable in one function
  can therefore not affect a variable with the same name in another one.
- **In order.** `x = "safe"` after the dangerous call does not help, and before the call it removes the taint.
- **Branches.** Both sides of an `if` start with the same variables. After it, a variable is tainted if it is
  tainted at the end of any side that continues. A side that ends with `return` or `raise` does not count.
- **Loops.** The body is read twice, because its end can affect its beginning.
- **Checks.** After `if name not in ALLOWED: return`, the variable `name` is safe. A comparison with a fixed value
  and `name.isalnum()` work in the same way.
- **Unknown functions.** In `result = helper(data)` we do not look inside `helper`. We expect that the result is
  still tainted, but we lower the confidence.

### Checking a path is more difficult

This code looks safe, but it is not:

```python
path = "/srv/files/" + name
if not path.startswith("/srv/files/"):
    abort(404)
open(path)
```

The name `../../etc/passwd` gives `/srv/files/../../etc/passwd`, which does start with `/srv/files/`. The check only
works after the `..` parts are removed. The tracker therefore remembers if a path went through `resolve()`,
`realpath()` or a similar function, and ignores the check if it did not.

### Confidence

| Level | Meaning in the Python detectors |
|---|---|
| High | The data comes from a web request or from the user of the program |
| Medium | The data comes from an ordinary function parameter, or passed a function that we do not know |
| Low | The function is dangerous, but we found no untrusted source. Only used for insecure deserialization |

### Python, JavaScript and C

The tracker works for all three languages, because the differences are only in the names of the nodes. The four
Python detectors use it. The JavaScript detectors were finished before the tracker. They use a smaller method of
their own: they look up which values a variable can have at the place of the sink. They also report a value that
they cannot explain, with medium confidence, so they find more but also give more false alarms.

The C detectors and the credentials detector do not use the tracker either. Three of them are rules on the tree. The
one for improper input validation follows a number, such as the result of `atoi`, with a method of its own. For each
number it remembers if the code has checked a lower and an upper limit, on every path that leads to the use.
They always report medium confidence, because they do not know if an attacker controls the data.

## Supported vulnerabilities

| Vulnerability | CWE | Language | Severity | Technique | State |
|---|---|---|---|---|---|
| SQL injection | CWE-89 | Python | Critical | Taint tracking to `execute` and similar methods | Done |
| OS command injection | CWE-78 | Python | Critical | Taint tracking to functions that use a shell | Done |
| Path traversal | CWE-22 | Python | High | Taint tracking to file functions, with path checks | Done |
| Insecure deserialization | CWE-502 | Python | Critical | Tree rule for the function, taint tracking for the confidence | Done |
| Cross-site scripting (XSS) | CWE-79 | JavaScript | High | Tree rule for HTML properties, with values of variables | Done |
| Code injection (`eval`) | CWE-95 | JavaScript | Critical | Tree rule for `eval`, `Function` and timers | Done |
| Open redirect | CWE-601 | JavaScript | Medium | Tree rule for redirects, with values of variables | Done |
| Weak cryptography | CWE-327 | JavaScript | Medium | Tree rule for the name of the algorithm | Done |
| Buffer overflow | CWE-120 | C | Critical | Tree rule for functions that do not know the size of the target | Done |
| Format string | CWE-134 | C | High | Tree rule for a format that is not a fixed text | Done |
| Improper input validation | CWE-20 | C | Medium | Follows a converted number to an index or a size, and checks both limits on every path | Done |
| Hardcoded credentials | CWE-798 | All three | High | Tree rule for a fixed text under a name such as `password`. For `token`, the text must also look random | Done |

What each detector misses or reports wrongly is listed in [limitations](08-limitations.md).
