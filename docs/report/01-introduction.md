# Introduction

Owner: Everyone.

## The problem

Many security problems start as an ordinary line of code. A developer joins a user's text into a database query,
because this is the shortest way to write it. The program works, the tests pass, and nobody notices that a
visitor can now read the whole database.

These mistakes are well known. [CWE](https://cwe.mitre.org/) gives each type a number, and the
[OWASP Top 10:2025](https://owasp.org/Top10/2025/) lists the most critical risks for web applications. Injection
is one of them, although the correction is often a single line. So the knowledge exists, but it does not reach
the developer at the moment when the code is written.

A tool can help, but a list of warnings is not enough. A developer who reads "possible SQL injection, line 14"
still has three questions:

- Why is this line dangerous?
- What should I write instead?
- Is the problem gone after my change?

## Goals and scope

We built a **Secure Coding Assistant** that answers these questions. A developer gives it a file, a project or a
piece of code. The tool shows each problem with its severity, file and line, explains it, and shows a corrected
example.

| In scope | Not in scope |
|---|---|
| Python, JavaScript and C | Other languages |
| 12 vulnerability types, each with a CWE number | Every type in the CWE list |
| Reading the source code as text | Running the program or attacking it |
| One file and one function at a time | Data that moves between functions and files |
| One developer on one computer, without internet | User accounts, teams and a public server |

The assignment asks for at least ten vulnerability types. We planned twelve, four for each member of the team.
The [table of supported vulnerabilities](04-detection-techniques.md#supported-vulnerabilities) shows which of them
are finished.

The users of the tool upload code that nobody has checked. The tool must therefore be safe itself: it never runs
the uploaded code, it limits the size of uploads, and it shows code only as text. The
[reporting section](06-reporting-module.md#handling-untrusted-code-safely) describes this.

## Our contribution: detect, explain, fix, verify

We could have put a web page around an existing scanner. We wrote our own detection engine instead, because we
wanted to be able to explain every result. We use a library only to turn the code into a syntax tree. The rules,
the data-flow tracking and the explanations are our own work.

The tool follows a loop with four steps:

| Step | What the tool does | Example: SQL injection |
|---|---|---|
| **Detect** | Searches the syntax tree and follows untrusted data to a dangerous function | `request.args.get("name")` reaches `execute(query)` |
| **Explain** | Shows the path of the data line by line, and says what an attacker could do | Line 10: untrusted input. Line 11: joined into `query`. Line 12: reaches `execute()` |
| **Fix** | Shows vulnerable and corrected code in the same language | `execute("... WHERE name = ?", (name,))` |
| **Verify** | Scans again and compares both results | The finding moves from "remaining" to "fixed" |

The last step matters to us most. A changed line is not always a corrected line. The comparison shows which
problems are fixed, which remain, and which are new, even when the line numbers have moved.
