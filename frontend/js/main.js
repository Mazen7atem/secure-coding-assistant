import {
  getLanguages,
  getMock,
  scanSnippet,
  scanFile,
  scanProject,
} from "./api.js";
import {
  initEditor,
  getCode,
  setCode,
  setLanguage,
  setSourceName,
  markFindings,
  jumpTo,
} from "./editor.js";
import { initResults, renderResults } from "./results.js";
import { initVerify, updateVerify } from "./verify.js";

const $ = (id) => document.getElementById(id);
let mode = "snippet",
  revision = 0,
  timer,
  languages = [];
const defaults = { python: "main.py", javascript: "main.js", c: "main.c" };
function status(text, error = false) {
  $("status").textContent = text;
  $("status").classList.toggle("error", error);
}
function invalidate() {
  revision++;
  clearTimeout(timer);
  markFindings([]);
  $("scan").disabled = false;
}
function changed() {
  invalidate();
  status("Source changed. Scan again to refresh findings.");
  if (mode === "snippet" && $("live").checked && getCode().trim())
    timer = setTimeout(() => runScan(true), 650);
}
function changeLanguage(resetFilename = true) {
  setLanguage($("language").value);
  if (resetFilename)
    $("filename").value = defaults[$("language").value] || "main";
  $("editor-name").textContent = $("filename").value;
  changed();
}
function changeMode(next) {
  invalidate();
  mode = next;
  for (const button of document.querySelectorAll("[data-mode]"))
    button.setAttribute("aria-pressed", String(button.dataset.mode === mode));
  $("upload").hidden = mode === "snippet";
  $("editor-shell").hidden = mode !== "snippet";
  $("live-label").hidden = mode !== "snippet";
  $("filename-label").hidden = mode !== "snippet";
  $("language-label").hidden = mode === "project";
  $("file-input").value = "";
  $("file-input").accept =
    mode === "project" ? ".zip" : ".py,.js,.mjs,.cjs,.c,.h";
  $("upload-title").textContent =
    mode === "project" ? "Choose a ZIP project" : "Choose a source file";
  $("upload-hint").textContent =
    mode === "project"
      ? "ZIP archive, up to 10 MB"
      : "Python, JavaScript or C · up to 1 MB";
  status("Ready to scan.");
}
async function runScan(live = false, mock = false) {
  clearTimeout(timer);
  const token = ++revision;
  const filename = $("filename").value.trim();
  const file = $("file-input").files[0];
  const language = $("language").value;
  if (!mock && mode !== "snippet" && !file) {
    status("Choose a file first.", true);
    return;
  }
  if (!mock && mode === "snippet" && (!filename || !getCode().trim())) {
    status("Enter a filename and some source code.", true);
    return;
  }
  $("scan").disabled = true;
  status(live ? "Live analysis in progress…" : "Scanning…");
  try {
    let scan;
    if (mock) scan = await getMock();
    else if (mode === "file") scan = await scanFile(file, language);
    else if (mode === "project") scan = await scanProject(file);
    else {
      setSourceName(filename);
      scan = await scanSnippet(getCode(), language, filename);
    }
    if (token !== revision) return;
    renderResults(scan);
    updateVerify(scan);
    if (mode === "snippet" && !scan.mock) markFindings(scan.findings);
    status(
      scan.mock
        ? "Example results loaded."
        : `Scan complete: ${scan.findings.length} finding(s), ${scan.errors.length} warning(s).`,
    );
  } catch (e) {
    if (token === revision) status(e.message, true);
  } finally {
    if (token === revision) $("scan").disabled = false;
  }
}
initEditor(changed);
initResults((f) => mode === "snippet" && jumpTo(f));
initVerify();
for (const button of document.querySelectorAll("[data-mode]"))
  button.addEventListener("click", () => changeMode(button.dataset.mode));
$("language").addEventListener("change", () => changeLanguage());
$("filename").addEventListener("input", () => {
  $("editor-name").textContent = $("filename").value;
  changed();
});
$("live").addEventListener("change", changed);
$("file-input").addEventListener("change", () => {
  invalidate();
  const file = $("file-input").files[0];
  if (!file) return;
  if (mode === "file") {
    const ext = "." + file.name.split(".").pop().toLowerCase();
    const found = languages.find((l) => l.extensions.includes(ext));
    if (found) $("language").value = found.id;
  }
  status(`Selected: ${file.name}`);
});
$("scan").addEventListener("click", () => runScan());
$("load-mock").addEventListener("click", () => runScan(false, true));
getLanguages()
  .then((items) => {
    languages = items;
    for (const lang of items) $("language").add(new Option(lang.name, lang.id));
    $("language").value = "python";
    changeLanguage();
    setCode("", "main.py");
    status("Ready to scan.");
  })
  .catch((e) => status(e.message, true));
