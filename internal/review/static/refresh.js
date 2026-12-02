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
  var typed = -Infinity, edited;

  function inForm(element) {
    return element && (element.form || element.closest("form"));
  }

  function textField(element) {
    return inForm(element) && !element.readOnly && element.matches(
      "textarea, input:is(:not([type]), [type=text], [type=search], [type=email], [type=url], [type=tel], [type=password], [type=number])");
  }

  function editing() {
    var field = document.activeElement;
    return textField(field) && (field.value !== "" || field === edited && performance.now() - typed < 5000);
  }

  function refresh() {
    // iOS can keep both focus and :hover on an unchecked Select box.
    if (document.visibilityState !== "visible" || navigating || pressed.size ||
        performance.now() - released < 500 || editing() ||
        document.querySelector("input[form=home-batch]:checked, dialog[open]")) return;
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
  function release(id) {
    if (pressed.delete(id)) released = performance.now();
  }
  window.addEventListener("pointerup", function (event) { release(event.pointerId); }, true);
  window.addEventListener("pointercancel", function (event) { release(event.pointerId); }, true);
  document.addEventListener("keydown", function (event) {
    if (textField(event.target)) {
      edited = event.target;
      typed = performance.now();
    }
    if ((event.key === "Enter" || event.key === " ") && inForm(event.target)) pressed.add(event.key);
  }, true);
  window.addEventListener("keyup", function (event) { release(event.key); }, true);
  window.addEventListener("submit", function (event) {
    if (event.defaultPrevented) return;
    navigating = true;
    clearInterval(timer);
  });

  // A system menu can swallow release events. Forget transient interaction
  // on return without blurring fields or dropping selections or typed values.
  function resetInteraction() {
    pressed.clear();
    released = typed = -Infinity;
    edited = null;
  }
  document.addEventListener("visibilitychange", function () {
    resetInteraction();
    schedule(true);
  });
  window.addEventListener("pageshow", function (event) {
    resetInteraction();
    if (event.persisted) schedule(true);
  });
  window.addEventListener("pagehide", function () {
    clearInterval(timer);
    navigating = false;
    resetInteraction();
  });
  schedule(false);
})();
