function renderComment(container) {
  const params = new URLSearchParams(window.location.search);
  const comment = params.get("comment") || "";
  const paragraph = document.createElement("p");
  paragraph.textContent = comment;
  container.replaceChildren(paragraph);
}
