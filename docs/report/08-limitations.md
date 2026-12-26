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
  will be reported as medium-confidence findings.
- **Code injection (`code-injection`):** Any call to `eval()` or `new Function()` is flagged even
  when the argument is a hardcoded constant string (with medium confidence), and passing a variable
  whose declaration holds a non-function value to `setTimeout` / `setInterval` is flagged even if
  the string is developer-controlled.
- **Open redirect (`open-redirect`):** Dynamic values passed to `res.redirect()`, `location.href`,
  `location.assign()`, or `location.replace()` are flagged unless they come from a static string or
  a static object-literal allowlist. Custom runtime URL validators (such as checking
  `url.startsWith("/") && !url.startsWith("//")` in an `if` statement) are not tracked yet and can
  cause false positives.
- **Weak cryptography (`weak-cryptography`):** Uses of MD5 or SHA-1 for non-security purposes (such
  as cache keys, ETag generation, or legacy checksum compatibility) are still flagged because the
  detector cannot distinguish security-sensitive uses from non-cryptographic checksums.

### Python and C/common detectors (Members 1 & 3)

- Pending addition by Member 1 (M1-5) and Member 3 (M3-7) when their detectors are merged.

## Known false negatives

### JavaScript detectors (Member 2)

- **Cross-site scripting:** Does not yet inspect React `dangerouslySetInnerHTML`, template-engine
  unescaped tags (such as EJS `<%- %>`), or cross-file / inter-procedural data flows.
- **Code injection:** Does not detect indirect `eval` aliases (e.g., `const run = eval; run(x)`),
  bracket-notation calls (`window["eval"](x)`), or Node.js `vm.runInNewContext`.
- **Open redirect:** Does not detect raw HTTP `res.setHeader("Location", userUrl)` /
  `res.writeHead(302, { Location: userUrl })` redirects or cross-file taint flows.
- **Weak cryptography:** Does not detect algorithm names stored in external variables or config
  files (e.g., `const alg = "md5"; crypto.createHash(alg)`), nor third-party npm wrappers such as
  `md5()`.

### Python and C/common detectors (Members 1 & 3)

- Pending addition by Member 1 (M1-5) and Member 3 (M3-7) when their detectors are merged.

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
