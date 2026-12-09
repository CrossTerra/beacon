"use strict";

function bindDraftPreview(row, fresh) {
  var url = row?.dataset.preview || (fresh && row?.dataset.freshPreview);
  if (!url) return;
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
    content.replaceChildren(Object.assign(document.createElement("p"), {role: "status", textContent: "Loading draft…"}));
    try {
      var result = await fetch(url, {
        credentials: "same-origin", mode: "same-origin", redirect: "error",
        headers: { "Beacon-Fragment": "row", "Beacon-Preview": fresh ? "fresh" : "draft" }, signal: current.signal
      });
      if (!result.ok) throw new Error("Preview unavailable");
      var html = await result.text();
      var doc = new DOMParser().parseFromString(html, "text/html");
      var draft = doc.querySelector("[data-draft-fragment]");
      if (!draft) throw new Error("Preview unavailable");
      if (row.open && request === current) content.replaceChildren(draft);
    } catch (_) {
      if (row.open && request === current) {
        var note = Object.assign(document.createElement("p"), {role: "alert", textContent: "Couldn’t load this draft. Review the current list before deciding."});
        var again = Object.assign(document.createElement("button"), {type: "button", textContent: "Review again"});
        again.addEventListener("click", function () { request = null; fresh = true; update(); });
        content.replaceChildren(note, again);
      }
    }
  }
}

document.querySelectorAll("details[data-preview]").forEach(function (row) { bindDraftPreview(row, false); });
