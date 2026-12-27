import { compareScans, reportUrl } from "./api.js";
import { el } from "./results.js";
const $ = (id) => document.getElementById(id);
let current,
  baseline,
  generation = 0;
function refresh() {
  $("baseline").disabled = !current || current.mock;
  $("compare").disabled =
    !baseline || !current || current.mock || baseline.id === current.id;
}
export function updateVerify(scan) {
  current = scan;
  generation++;
  for (const format of ["html", "json"]) {
    const link = $("report-" + format);
    link.href = reportUrl(scan.id, format);
    link.classList.remove("disabled");
    link.removeAttribute("aria-disabled");
  }
  refresh();
}
export function initVerify() {
  $("baseline").addEventListener("click", () => {
    baseline = current;
    generation++;
    $("comparison").replaceChildren();
    $("baseline-status").textContent =
      `Baseline saved: ${baseline.findings.length} findings. Scan your changes next.`;
    refresh();
  });
  $("compare").addEventListener("click", async () => {
    const token = ++generation;
    $("compare").disabled = true;
    try {
      const data = await compareScans(baseline.id, current.id);
      if (token !== generation) return;
      const cards = ["fixed", "remaining", "new"].map((kind) => {
        const card = el("div", undefined, "compare-card");
        const values = data[kind];
        card.append(
          el(
            "h3",
            `${kind[0].toUpperCase() + kind.slice(1)} · ${values.length}`,
          ),
        );
        const list = el("ul");
        for (const f of values)
          list.append(el("li", `${f.name} — ${f.file}:${f.line}`));
        if (!values.length) list.append(el("li", "None"));
        card.append(list);
        return card;
      });
      $("comparison").replaceChildren(...cards);
      $("baseline-status").textContent =
        "Comparison complete. A finding marked fixed is no longer matched by this scanner.";
    } catch (e) {
      if (token === generation) $("baseline-status").textContent = e.message;
    } finally {
      if (token === generation) refresh();
    }
  });
}
