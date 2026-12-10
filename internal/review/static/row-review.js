"use strict";

(function () {
  var selector = "[data-decision-row]";
  var actions = new Set(["/freeze", "/decline", "/playbook/prepare", "/playbook/decline/prepare",
    "/playbook/withdraw/prepare", "/questions/prepare", "/personal-restrictions/prepare"]);
  var busy, frozen;

  function begin(row) {
    if (busy) return false;
    busy = row;
    document.documentElement.dataset.rowBusy = "";
    document.querySelectorAll(selector + " button").forEach(function (button) {
      if (button.disabled) return;
      button.setAttribute("data-row-disabled", "");
      button.disabled = true;
    });
    row.setAttribute("aria-busy", "true");
    return true;
  }

  function end() {
    busy.removeAttribute("aria-busy");
    busy = null;
    delete document.documentElement.dataset.rowBusy;
    document.querySelectorAll("[data-row-disabled]").forEach(function (button) {
      button.disabled = false;
      button.removeAttribute("data-row-disabled");
    });
    if (frozen && !frozen.row.querySelector("details").open) {
      requireReview(frozen.row, "This review was closed. Review it again before deciding.");
    } else if (frozen && Date.now() >= frozen.until) expire(frozen);
  }

  function alertIn(row, target, message) {
    var note = row.querySelector("[data-client-alert]") || document.createElement("p");
    note.id = row.id + "-error";
    note.dataset.clientAlert = "";
    note.setAttribute("role", "alert");
    note.tabIndex = -1;
    note.textContent = message;
    if (target) {
      target.setAttribute("aria-describedby", note.id);
      target.before(note);
    }
    if (row.querySelector("details").open) note.focus();
    return note;
  }

  function clearFrozen(row) {
    if (!frozen || frozen.row !== row) return;
    clearTimeout(frozen.timer);
    frozen = null;
  }

  function requireReview(row, message) {
    clearFrozen(row);
    var content = row.querySelector("[data-row-content]");
    var link = content.querySelector("[data-open-details]");
    var again = Object.assign(document.createElement("button"), {type: "button", textContent: "Review again"});
    content.replaceChildren(again);
    if (link) content.append(link);
    alertIn(row, again, message);
    again.addEventListener("click", async function () {
      if (!begin(row)) return;
      try {
        // Read the same guarded list with no decision, provider preflight, or passkey.
        var result = await fetch(location.pathname + location.search, {mode: "same-origin", redirect: "error"});
        if (result.status === 401 || result.status === 403) {
          pageNotice(true);
          return;
        }
        if (!result.ok) throw new Error();
        var doc = parse(await result.text());
        var next = doc.getElementById(row.id);
        if (!next || !next.matches(selector)) {
          content.replaceChildren();
          var note = Object.assign(document.createElement("p"), {role: "alert", tabIndex: -1,
            textContent: "This item is no longer listed for review. It may have been decided elsewhere or expired."});
          content.append(note);
          if (link) content.append(link);
          note.focus();
          return;
        }
        var details = next.querySelector("details");
        details.open = true;
        row.replaceWith(next);
        bindDraftPreview(details, true);
        details.querySelector("summary").focus();
      } catch (_) {
        pageNotice(false);
      } finally {
        end();
      }
    });
  }

  function expire(review) {
    if (frozen === review && busy !== review.row) requireReview(review.row, "This review expired. Review it again before deciding.");
  }

  function parse(html) { return new DOMParser().parseFromString(html, "text/html"); }

  function showFrozen(row, fragment, milliseconds) {
    if (frozen) requireReview(frozen.row, "This review was replaced by another one.");
    // Rendered while Beacon was busy: its passkey button is disabled. Offer a new review instead.
    if (fragment.querySelector("[data-dispatcher-busy]")) {
      requireReview(row, "Beacon is busy; nothing was used. Review it again in a moment.");
      return;
    }
    var content = row.querySelector("[data-row-content]");
    var link = content.querySelector("[data-open-details]");
    content.replaceChildren(fragment);
    if (link) content.append(link);
    var heading = fragment.querySelector("[data-review-heading]");
    var review = frozen = {row: row, until: Date.now() + milliseconds};
    var until = new Date(review.until);
    var expiry = document.createElement("p");
    var time = document.createElement("time");
    time.dateTime = until.toISOString();
    time.textContent = until.toLocaleTimeString();
    expiry.append("Review expires at ", time, ".");
    heading.after(expiry);
    if (row.querySelector("details").open) heading.focus();
    review.timer = setTimeout(function () { expire(review); }, milliseconds);
    var button = fragment.querySelector("#ceremony-go, [data-passkey-go]");
    bindPasskey(fragment, {
      begin: function () {
        if (frozen !== review || Date.now() >= review.until) {
          expire(review);
          return false;
        }
        if (!begin(row)) return false;
        row.querySelector("[data-client-alert]")?.remove();
        button.removeAttribute("aria-describedby");
        return true;
      },
      post: async function (form, params) {
        if (Date.now() >= review.until) {
          requireReview(row, "This review expired. Nothing was submitted.");
          return;
        }
        await post(row, form, params, button, true);
      },
      failed: function (error, posting) {
        if (posting) {
          pageNotice(false);
          requireReview(row, "Beacon could not confirm the result. Check the current item before trying again.");
        } else {
          var cancelled = error && (error.name === "NotAllowedError" || error.name === "AbortError");
          alertIn(row, button, cancelled ? "Passkey cancelled or timed out. Nothing was submitted." : "The passkey could not complete this review. Nothing was submitted.");
        }
      },
      end: end
    });
  }

  function showResult(row, result) {
    clearFrozen(row);
    var rows = Array.from(document.querySelectorAll(selector));
    var next = rows.slice(rows.indexOf(row) + 1).find(function (other) { return other.querySelector("summary"); });
    row.replaceChildren(result);
    row.removeAttribute("data-decision-row");
    var focus = next ? next.querySelector("summary") : document.querySelector("[data-row-end]");
    (focus || result).focus();
  }

  function pageNotice(signIn) {
    var note = document.getElementById("row-page-notice");
    if (!note) {
      note = Object.assign(document.createElement("p"), {id: "row-page-notice", role: "alert", className: "row-page-notice"});
      var bar = document.querySelector(".home-bar");
      if (bar) bar.after(note);
      else document.querySelector("main").prepend(note);
    }
    var link = document.createElement("a");
    link.href = signIn ? "/sign-in" : location.pathname + location.search;
    link.textContent = signIn ? "Sign in again" : "Refresh the list";
    note.replaceChildren(signIn ? "Your review session is no longer available. " : "Beacon could not load the review or confirm its result. ", link, ".");
  }

  async function post(row, form, params, button, assertion) {
    var result = await fetch(form.getAttribute("action"), {
      method: "POST", body: params, mode: "same-origin", credentials: "same-origin", redirect: "error",
      headers: {"Beacon-Fragment": "row"}
    });
    var text = await result.text();
    var doc = parse(text);
    if (!result.ok) {
      var fixed = doc.querySelector("[data-row-error]");
      var plain = (result.headers.get("Content-Type") || "").startsWith("text/plain") ? text.trim() : "";
      if (plain === "form refused" || plain === "Session unavailable.") pageNotice(true);
      var message = fixed?.textContent || plain || "Beacon refused this review.";
      if (assertion || result.status !== 400) requireReview(row, message);
      else alertIn(row, button, message);
      return;
    }
    var outcome = doc.querySelector("[data-row-result]");
    if (outcome) {
      showResult(row, outcome);
      return;
    }
    var fragment = doc.querySelector("[data-row-fragment]");
    var remaining = result.headers.get("Beacon-Review-Milliseconds");
    if (!fragment || remaining === null || !/^\d{1,6}$/.test(remaining)) throw new Error("Invalid review response");
    showFrozen(row, fragment, Number(remaining));
  }

  document.addEventListener("submit", async function (event) {
    var form = event.target, button = event.submitter;
    var row = form.closest(selector);
    if (!row || !actions.has(form.getAttribute("action")) || event.defaultPrevented) return;
    event.preventDefault();
    if (busy) return;
    var params = new URLSearchParams(new FormData(form, button));
    if (!begin(row)) return;
    try {
      await post(row, form, params, button || form.querySelector("button"), false);
    } catch (_) {
      pageNotice(false);
      requireReview(row, "Beacon could not confirm the result. Check the current item before trying again.");
    } finally {
      end();
    }
  });

  document.addEventListener("toggle", function (event) {
    var details = event.target;
    if (frozen && !busy && details === frozen.row.querySelector("details") && !details.open) {
      requireReview(frozen.row, "This review was closed. Review it again before deciding.");
    }
  }, true);
})();
