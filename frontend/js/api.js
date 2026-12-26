// One function per endpoint that the page uses. Owner: Member 3. See docs/api.md.

async function getJson(path, options) {
  const response = await fetch(path, options);
  if (!response.ok) {
    throw new Error(`Request failed with status ${response.status}`);
  }
  return response.json();
}

export function getLanguages() {
  return getJson("/api/languages");
}

export function scanSnippet(code, language, filename) {
  return getJson("/api/scan/snippet", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code, language, filename }),
  });
}

// TODO(M3-1): scanFile and scanProject.
// TODO(M3-5): compareScans and the report link.
