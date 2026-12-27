async function getJson(path, options) {
  const response = await fetch(path, options);
  if (!response.ok) {
    let detail;
    try {
      detail = (await response.json()).detail;
    } catch {
      /* no JSON */
    }
    if (Array.isArray(detail))
      detail = detail.map((item) => item.msg).join("; ");
    throw new Error(
      typeof detail === "string"
        ? detail
        : `Request failed (${response.status}).`,
    );
  }
  return response.json();
}
export const getLanguages = () => getJson("/api/languages");
export const getMock = () => getJson("/api/scans/mock-scan");
export function scanSnippet(code, language, filename) {
  return getJson("/api/scan/snippet", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code, language, filename }),
  });
}
function upload(path, file, language) {
  const form = new FormData();
  form.append("file", file);
  if (language) form.append("language", language);
  return getJson(path, { method: "POST", body: form });
}
export const scanFile = (file, language) =>
  upload("/api/scan/file", file, language);
export const scanProject = (file) => upload("/api/scan/project", file);
export const compareScans = (before, after) =>
  getJson(
    `/api/scans/${encodeURIComponent(before)}/compare/${encodeURIComponent(after)}`,
  );
export const reportUrl = (id, format) =>
  `/api/scans/${encodeURIComponent(id)}/report?format=${format}`;
