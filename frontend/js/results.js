// Untrusted data is always inserted as text, never interpreted as HTML.
const $ = (id) => document.getElementById(id);
export function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}
const severities = ["critical", "high", "medium", "low"];
const badge = (f) =>
  el(
    "span",
    f.severity,
    "pill " + (severities.includes(f.severity) ? f.severity : "low"),
  );
let scan, selected, jump;
function detail(f) {
  const target = $("finding-detail");
  target.replaceChildren();
  if (!f) {
    target.append(el("p", "Select a finding to see the details.", "empty"));
    return;
  }
  const title = el("div", undefined, "detail-title");
  title.append(badge(f), el("h3", f.name));
  target.append(title);
  const location = el("div", undefined, "details-location");
  location.append(
    el("span", `${f.file}:${f.line} · ${f.cwe} · ${f.confidence} confidence`),
  );
  const btn = el("button", "Jump to line", "secondary");
  btn.type = "button";
  btn.addEventListener("click", () => {
    if (!jump(f)) $("source-excerpt").scrollIntoView({ block: "center" });
  });
  location.append(btn);
  target.append(location);
  function block(label, content, tag = "p") {
    const section = el("section", undefined, "detail-block");
    section.append(el("h3", label), el(tag, content));
    target.append(section);
    return section;
  }
  const source = block(`Source excerpt · line ${f.line}`, f.snippet, "pre");
  source.id = "source-excerpt";
  block("Explanation", f.explanation);
  block("Risk", f.danger);
  block("Recommendation", f.recommendation);
  block("Classification", f.owasp || "No OWASP category assigned");
  const trace = el("section", undefined, "detail-block");
  trace.append(el("h3", "Data-flow trace"));
  if (f.trace.length) {
    const list = el("ol");
    for (const step of f.trace)
      list.append(el("li", `Line ${step.line}: ${step.description}`));
    trace.append(list);
  } else trace.append(el("p", "No data-flow trace for this rule."));
  target.append(trace);
  block("Vulnerable example", f.vulnerable_example, "pre");
  block("Safer example", f.fixed_example, "pre");
}
function filter() {
  if (!scan) return;
  const items = scan.findings.filter(
    (f) =>
      (!$("severity-filter").value ||
        f.severity === $("severity-filter").value) &&
      (!$("file-filter").value || f.file === $("file-filter").value),
  );
  const list = $("finding-list");
  list.replaceChildren();
  $("finding-count").textContent = `${items.length} visible`;
  if (!items.some((f) => f.id === selected)) selected = items[0]?.id;
  for (const f of items) {
    const button = el("button", undefined, "finding");
    button.type = "button";
    button.setAttribute("aria-pressed", String(f.id === selected));
    const head = el("div", undefined, "finding-head");
    head.append(badge(f), el("strong", f.name));
    button.append(head, el("small", `${f.file} · line ${f.line} · ${f.cwe}`));
    button.addEventListener("click", () => {
      selected = f.id;
      filter();
    });
    list.append(button);
  }
  if (!items.length) list.append(el("p", "No matching findings.", "empty"));
  detail(items.find((f) => f.id === selected));
}
export function initResults(onJump) {
  jump = onJump;
  for (const id of ["severity-filter", "file-filter"])
    $(id).addEventListener("change", filter);
  $("metrics").replaceChildren(
    ...severities.map((s) => {
      const tile = el("div", undefined, "metric " + s);
      tile.append(el("span", s), el("strong", "—"));
      return tile;
    }),
  );
}
export function renderResults(next) {
  scan = next;
  selected = undefined;
  $("scan-summary").textContent =
    `${next.files_scanned} file(s) · ${next.findings.length} findings`;
  $("metrics").replaceChildren(
    ...severities.map((s) => {
      const tile = el("div", undefined, "metric " + s);
      tile.append(el("span", s), el("strong", next.counts_by_severity[s] ?? 0));
      return tile;
    }),
  );
  const previous = $("file-filter").value;
  $("file-filter").replaceChildren(new Option("All files", ""));
  for (const file of [...new Set(next.findings.map((f) => f.file))].sort())
    $("file-filter").add(new Option(file, file));
  if ([...$("file-filter").options].some((o) => o.value === previous))
    $("file-filter").value = previous;
  $("mock-banner").hidden = !next.mock;
  $("scan-errors").hidden = !next.errors.length;
  $("error-count").textContent = `(${next.errors.length})`;
  $("error-list").replaceChildren(
    ...next.errors.map((e) =>
      el("li", (e.file ? e.file + ": " : "") + e.message),
    ),
  );
  filter();
}
