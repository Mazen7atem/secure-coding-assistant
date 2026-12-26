# False positives and limitations

Owner: Member 2. TODO(M2-8): write this section.

Every member adds the known false positives of their own detectors here.

## Known false positives

### JavaScript detectors (Member 2)

- **Cross-site scripting (`cross-site-scripting`):** Any non-literal expression assigned to `innerHTML` / `outerHTML` or passed to `insertAdjacentHTML` / `document.write` is flagged unless wrapped in a recognized sanitizer (`DOMPurify.sanitize`, `escapeHtml`, `sanitizeHtml`). Custom sanitizer functions with different names or HTML built only from trusted internal constants will be reported as medium-confidence findings.
- **Code injection (`code-injection`):** Any call to `eval()` or `new Function()` is flagged even when the argument is a hardcoded constant string (with medium confidence), and passing a variable whose declaration holds a non-function value to `setTimeout`/`setInterval` is flagged even if the string is developer-controlled.
- **Open redirect (`open-redirect`):** Dynamic values passed to `res.redirect()`, `location.href`, `location.assign()`, or `location.replace()` are flagged unless they come from a static string or a static object-literal allowlist. Custom runtime URL validators (such as checking `url.startsWith("/") && !url.startsWith("//")` in an `if` statement) are not tracked yet and can cause false positives.
- **Weak cryptography (`weak-cryptography`):** Uses of MD5 or SHA-1 for non-security purposes (such as cache keys, ETag generation, or legacy checksum compatibility) are still flagged because the detector cannot distinguish security-sensitive uses from non-cryptographic checksums.

TODO(M2-8): add Python (Member 1) and C/common (Member 3) false positives once those detectors land.

## Known false negatives

### JavaScript detectors (Member 2)

- **Cross-site scripting:** Does not yet inspect React `dangerouslySetInnerHTML`, template-engine unescaped tags (EJS `<%- %>`), or cross-file / inter-procedural data flows.
- **Code injection:** Does not detect indirect `eval` aliases (e.g., `const run = eval; run(x)`), bracket-notation calls (`window["eval"](x)`), or Node.js `vm.runInNewContext`.
- **Open redirect:** Does not detect raw HTTP `res.setHeader("Location", userUrl)` / `res.writeHead(302, { Location: userUrl })` redirects or cross-file taint flows.
- **Weak cryptography:** Does not detect algorithm names stored in variables or config files (e.g., `const alg = "md5"; crypto.createHash(alg)`), nor third-party libraries such as `md5()` from npm.

TODO(M2-8): add Python and C/common false negatives once those detectors land.

## Limits of the approach

TODO(M2-8)
