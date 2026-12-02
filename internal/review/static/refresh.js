"use strict";

// Only GET list pages and active run detail opt in. Passkey and confirmation
// pages never load this script; a reload does not submit or repeat a POST.
(function () {
  var mode = document.currentScript.dataset.refresh;
  if (mode !== "list" && mode !== "run") return;
  var interval = mode === "list" ? 15000 : 5000;
  var timer, navigating = false;
  var pressed = new Set();
  var released = -Infinity;

  function inForm(element) {
    return element && (element.form || element.closest("form"));
  }

  function refresh() {
    if (document.visibilityState !== "visible" || navigating || pressed.size ||
        performance.now() - released < 500 || inForm(document.activeElement) ||
        document.querySelector("form button:hover, [form]:hover, input[form=home-batch]:checked, dialog[open]")) return;
    navigating = true; // visibilitychange and a persisted pageshow can both fire
    clearInterval(timer);
    location.reload();
  }

  function schedule(resumed) {
    clearInterval(timer);
    if (document.visibilityState !== "visible" || navigating) return;
    if (resumed && mode === "list") refresh();
    if (!navigating) timer = setInterval(refresh, interval);
  }

  // Safari can click a button without focusing it. Protect the press and the
  // gap between pointerup and click, including for Stop run and batch labels.
  document.addEventListener("pointerdown", function (event) {
    var label = event.target.closest("label");
    if (inForm(event.target) || label && inForm(label.control)) pressed.add(event.pointerId);
  }, true);
  function release(event) {
    if (pressed.delete(event.pointerId)) released = performance.now();
  }
  window.addEventListener("pointerup", release, true);
  window.addEventListener("pointercancel", release, true);
  window.addEventListener("submit", function (event) {
    if (event.defaultPrevented) return;
    navigating = true;
    clearInterval(timer);
  });

  // A system menu can swallow pointerup/pointercancel. A page lifecycle
  // transition must not leave that press blocking later refreshes.
  document.addEventListener("visibilitychange", function () {
    pressed.clear();
    schedule(true);
  });
  window.addEventListener("pageshow", function (event) {
    pressed.clear();
    if (event.persisted) schedule(true);
  });
  window.addEventListener("pagehide", function () {
    clearInterval(timer);
    navigating = false;
    pressed.clear();
    released = -Infinity;
  });
  schedule(false);
})();
