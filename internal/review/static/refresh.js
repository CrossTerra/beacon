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
  var clearedByTap;
  var paused = document.getElementById("review-paused");

  function reviewing() {
    var open = !!document.querySelector("details[data-review-row][open], .home-menu[open]");
    if (paused) paused.hidden = !open;
    return open;
  }
  if (paused) document.addEventListener("toggle", reviewing, true);

  // Following a section link can stay on this document. Let the browser
  // follow the link normally, but don't leave the menu covering the section.
  document.querySelectorAll(".home-menu-nav a[href^='/#']").forEach(function (link) {
    link.addEventListener("click", function (event) {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      link.closest("details").open = false;
    });
  });

  function inForm(element) {
    return element && (element.form || element.closest("form"));
  }

  function hasDraft(field) {
    if (field.type === "checkbox" || field.type === "radio") return field.checked !== field.defaultChecked;
    if (field.type === "textarea") return field.value !== field.defaultValue;
    var select = field.type === "select-one" || field.type === "select-multiple";
    if (!select) {
      if (field.tagName !== "INPUT" || field.type === "hidden") return false;
      if (field.validity.badInput) return true;
      if (field.value === field.defaultValue) return false;
    }
    // Let the browser resolve implicit select defaults and normalize input
    // defaults. Reset only a detached copy, never the person's form.
    var copy = field.cloneNode(true);
    copy.removeAttribute("form");
    var form = document.createElement("form");
    form.appendChild(copy);
    HTMLFormElement.prototype.reset.call(form);
    if (!select) return field.value !== copy.value;
    return Array.from(field.options).some(function (option, i) {
      return option.selected !== copy.options[i].selected;
    });
  }

  function formInUse() {
    var focused = document.activeElement;
    if (focused && focused.form && focused !== clearedByTap) return true;
    // form.elements also includes the batch checkboxes outside their form.
    for (var form of document.forms) {
      for (var field of form.elements) {
        if (hasDraft(field)) return true;
      }
    }
    return false;
  }

  function refresh() {
    if (document.visibilityState !== "visible" || navigating || pressed.size ||
        performance.now() - released < 500 || formInUse() ||
        document.querySelector("dialog[open], [data-row-busy], [data-row-fragment]") || reviewing()) return;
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
  // iOS can leave focus and hover on Select after a tap clears it. Ignore
  // only that leftover focus, not keyboard focus or other form controls.
  document.addEventListener("click", function (event) {
    var field = event.target;
    clearedByTap = event.detail > 0 && field === document.activeElement &&
      field.matches("input[form=home-batch][type=checkbox]:not(:checked)") ? field : null;
  }, true);
  document.addEventListener("focusout", function (event) {
    if (event.target === clearedByTap) clearedByTap = null;
  });
  document.addEventListener("keydown", function (event) {
    clearedByTap = null;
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
    released = -Infinity;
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
