// Monaco is bundled locally. Keep a usable plain-text editor if it cannot load.
const plain = document.getElementById("fallback-editor");
const host = document.getElementById("editor");
let editor,
  language = "python",
  callback = () => {},
  sourceName = "";
let suppress = false;
const monacoLanguage = (value) => (value === "c" ? "cpp" : value);

export function initEditor(onChange) {
  callback = onChange;
  plain.addEventListener("input", callback);
  if (typeof window.require !== "function") return;
  window.require.config({ paths: { vs: "/vendor/monaco/vs" } });
  window.require(
    ["vs/editor/editor.main"],
    () => {
      editor = window.monaco.editor.create(host, {
        value: plain.value,
        language: monacoLanguage(language),
        theme: "vs-dark",
        automaticLayout: true,
        minimap: { enabled: false },
        fontSize: 14,
        scrollBeyondLastLine: false,
        wordWrap: "on",
        tabSize: 4,
        ariaLabel: "Source code editor",
      });
      host.style.display = "block";
      plain.hidden = true;
      editor.onDidChangeModelContent(() => {
        if (!suppress) callback();
      });
    },
    () => {
      /* textarea remains available */
    },
  );
}
export function getCode() {
  return editor ? editor.getValue() : plain.value;
}
export function setLanguage(value) {
  language = value;
  if (editor)
    window.monaco.editor.setModelLanguage(
      editor.getModel(),
      monacoLanguage(value),
    );
}
export function setCode(value, filename = "") {
  sourceName = filename;
  suppress = true;
  if (editor) editor.setValue(value);
  else plain.value = value;
  suppress = false;
  markFindings([]);
}
export function setSourceName(name) {
  sourceName = name;
}
export function markFindings(findings) {
  if (!editor) return;
  const model = editor.getModel();
  const markers = findings
    .filter((f) => f.file === sourceName && f.line <= model.getLineCount())
    .map((f) => {
      const start = Math.min(f.column, model.getLineMaxColumn(f.line));
      const endLine = Math.min(f.end_line, model.getLineCount());
      return {
        startLineNumber: f.line,
        startColumn: start,
        endLineNumber: endLine,
        endColumn: model.getLineMaxColumn(endLine),
        severity: ["critical", "high"].includes(f.severity)
          ? window.monaco.MarkerSeverity.Error
          : window.monaco.MarkerSeverity.Warning,
        message: f.name + ": " + f.explanation,
        source: "Secure Coding Assistant",
      };
    });
  window.monaco.editor.setModelMarkers(model, "security-scan", markers);
}
export function jumpTo(finding) {
  if (finding.file !== sourceName) return false;
  if (editor) {
    const model = editor.getModel();
    if (finding.line > model.getLineCount()) return false;
    editor.revealLineInCenter(finding.line);
    editor.setPosition({
      lineNumber: finding.line,
      column: Math.min(finding.column, model.getLineMaxColumn(finding.line)),
    });
    editor.focus();
  } else {
    const lines = plain.value.split("\n");
    if (finding.line > lines.length) return false;
    const start = lines
      .slice(0, finding.line - 1)
      .reduce((n, line) => n + line.length + 1, 0);
    plain.focus();
    plain.setSelectionRange(start, start + lines[finding.line - 1].length);
  }
  return true;
}
