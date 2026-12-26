// Page start-up. Owner: Member 3.
//
// TODO(M3-6): scanned code is untrusted. Always insert it with textContent, never innerHTML.

import { getLanguages, scanSnippet } from "./api.js";

const languageSelect = document.getElementById("language");
const statusText = document.getElementById("status");

async function showLanguages() {
  for (const language of await getLanguages()) {
    languageSelect.add(new Option(language.name, language.id));
  }
}

async function loadMockScan() {
  const scan = await scanSnippet("", languageSelect.value, "example");
  document.getElementById("mock-banner").hidden = !scan.mock;
  document.getElementById("raw-result").textContent = JSON.stringify(scan, null, 2);
  statusText.textContent = `${scan.findings.length} findings.`;
}

function showError(error) {
  statusText.textContent = `Something went wrong: ${error.message}`;
}

document.getElementById("load-mock").addEventListener("click", () => {
  loadMockScan().catch(showError);
});

showLanguages().catch(showError);
