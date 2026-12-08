"use strict";

// Enhance only the read-only draft preview. All forms remain normal page POSTs.
document.querySelectorAll("details[data-preview]").forEach(function (row) {
  var content = row.querySelector("[data-preview-content]");
  var request;
  row.addEventListener("toggle", update);
  update();

  async function update() {
    if (!row.open) {
      if (request) request.abort();
      request = null;
      content.replaceChildren();
      return;
    }
    if (request) return;
    var current = request = new AbortController();
    content.textContent = "Loading draft…";
    try {
      var result = await fetch(row.dataset.preview, {
        credentials: "same-origin", mode: "same-origin", redirect: "error",
        headers: { "Beacon-Preview": "draft" }, signal: current.signal
      });
      if (!result.ok) throw new Error("Preview unavailable");
      var html = await result.text();
      var doc = new DOMParser().parseFromString(html, "text/html");
      var draft = doc.querySelector("[data-draft-fragment]");
      if (!draft) throw new Error("Preview unavailable");
      if (row.open && request === current) content.replaceChildren(draft);
    } catch (_) {
      if (row.open && request === current) content.textContent = "Couldn’t load this draft. Open details to review it.";
    }
  }
});
