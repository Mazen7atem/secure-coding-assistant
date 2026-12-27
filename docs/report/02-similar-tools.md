# Similar tools

Owner: Everyone.

We studied the four products that the assignment names. This section is based on their public documentation, which
we read in December 2026. We did not run the products against our samples, so we do not compare detection rates.

All four can analyze Python, JavaScript and C in at least one of their editions. The interesting differences are
how deep the analysis goes, and what a user needs to run it.

## SonarQube

SonarQube checks code quality and security together. It runs on a server and is used in build pipelines. SonarQube
for IDE shows problems while the developer types [1].

- **Strength:** its taint analysis follows data across methods and files, and shows each step of the way [2].
- **Limitation:** the free Community Build has no taint analysis [2] and does not include C and C++ [1]. Both need
  SonarQube Server. Taint analysis is also part of SonarQube Cloud, which has a free plan [2].

## Semgrep

Semgrep searches code with rules that look like the code itself. Users can write their own rules. The Community
Edition is open source and has extensions for VS Code and IntelliJ [3].

- **Strength:** it is fast, supports many languages, and has a large collection of rules.
- **Limitation:** the Community Edition follows tainted data inside one function only [3]. Following data between
  functions and files needs the commercial product, Semgrep Code.

Our engine has the same limit of one function. Semgrep is therefore the product that is closest to our own
technique.

## CodeQL

CodeQL is the analysis engine of GitHub. It first turns the program into a database, which contains the syntax tree
and the data flow. Then it runs queries on this database. The queries are written in a special language, QL [4].

- **Strength:** the queries can follow data through a whole program, and they are open source [5].
- **Limitation:** the database must be created before the analysis, and writing a query means learning a new
  language. The tool is free for public repositories. For private ones, an organization needs a paid license [6].

## Snyk Code

Snyk Code is made for developers and works in the editor, in repositories and in build pipelines. Its engine uses
machine learning to learn sources, sinks and sanitizers [7].

- **Strength:** it follows data between files, and shows examples of how other projects corrected the same problem [7].
- **Limitation:** the normal version sends the source code to the servers of Snyk, which keep it in a cache for
  about 24 to 48 hours [8]. A version without upload exists, but it is being phased out [9].

## How our tool is different

| | SonarQube Community Build | Semgrep Community Edition | CodeQL | Snyk Code | Our tool |
|---|---|---|---|---|---|
| Follows tainted data | No | In one function | In the whole program | Between files | In one function |
| C code | No | Yes | Yes | Yes | Planned, see [section 4](04-detection-techniques.md#supported-vulnerabilities) |
| Code stays on the user's computer | Yes, on your own server | Yes | Yes, with the command line tool | No, in the normal version | Yes |
| Vulnerability types | Many | Many | Many | Many | 12 |

These products are much larger than ours. They know more frameworks, more languages and more types of problems, and
three of the four can follow data further than we can, at least in a paid version. We do not try to replace them.

No single part of our tool is new. Other products also show the path of the data or suggest a correction. Our
contribution is a small tool that puts the whole loop in one place:

1. **It is made for learning.** Every finding has the same four parts: what it is, why it is dangerous, what to do,
   and a vulnerable and a corrected example.
2. **It checks the correction.** Two scans can be compared directly, without a server project, a repository or a
   build pipeline.
3. **Its results can be explained.** Each result comes from a rule that we wrote and can read. When the tool is not
   sure, it says so with a lower confidence.
4. **It is private and simple.** It is one Python program, it needs no account and no internet, and the code stays
   on the computer.

## Sources

All pages were read on 27 December 2026.

1. Sonar, [SonarQube Community Build](https://www.sonarsource.com/open-source-editions/sonarqube-community-edition/)
2. Sonar, [How SonarQube traces a SQL injection your AI coding agent produced](https://www.sonarsource.com/blog/how-sonarqube-traces-a-sql-injection-your-ai-coding-agent-produced/)
3. Semgrep, [Semgrep AppSec Platform versus Semgrep Community Edition](https://docs.semgrep.dev/semgrep-pro-vs-oss)
   and [Supported languages](https://docs.semgrep.dev/semgrep-ce-languages)
4. GitHub, [About CodeQL](https://codeql.github.com/docs/codeql-overview/about-codeql/)
5. GitHub, [Code scanning with CodeQL](https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-code-scanning)
   and [Analyzing data flow in C and C++](https://codeql.github.com/docs/codeql-language-guides/analyzing-data-flow-in-cpp/)
6. GitHub, [CodeQL CLI](https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-cli)
7. Snyk, [Snyk Code](https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-code)
   and [C and C++ support](https://docs.snyk.io/supported-languages/supported-languages-list/c-c++)
8. Snyk, [How Snyk handles your data](https://docs.snyk.io/snyk-data-and-governance/how-snyk-handles-your-data)
9. Snyk, [Snyk Code Local Engine](https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-code/snyk-code-local-engine)
