"use strict";

function b64urlToBytes(s) {
  var pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  var bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  var out = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64url(buf) {
  var bytes = new Uint8Array(buf);
  var bin = "";
  for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function setField(form, name, value) {
  var el = form.querySelector("[name=" + name + "]");
  if (el) el.value = value;
}

function bindPasskey(root, row) {
  var el = root.querySelector("#ceremony, [data-passkey-options]");
  var form = root.querySelector("#ceremony-form, [data-passkey-form]");
  var button = root.querySelector("#ceremony-go, [data-passkey-go]");
  if (!el || !form || !button) return;
  var diagnostics = row ? {} : diagnosticsFor(root);
  var opts = JSON.parse(el.textContent);
  var presence = el.hasAttribute("data-passkey-options");
  var status = root.querySelector("[data-passkey-status]");
  var unavailable = root.querySelector("[data-passkey-unavailable]");
  if (presence) {
    opts.kind = "presence";
    if (!webAuthnAvailable() || typeof navigator.credentials.get !== "function") return;
    unavailable.hidden = true;
    button.hidden = false;
  }
  form.addEventListener("submit", function (event) { event.preventDefault(); });
  var dispatcher = waitForDispatcher(root, form, button, row);
  button.addEventListener("click", async function () {
    if (button.disabled || dispatcher && dispatcher.busy || !form.reportValidity() || row && !row.begin()) return;
    button.disabled = true;
    if (status) status.hidden = true;
    diagnostics.error = null;
    show(diagnostics);
    var assertion = opts.kind === "assert" || opts.kind === "presence";
    var posting = false, navigating = false, busy = false;
    try {
      // Start WebAuthn on the button's user gesture; nothing is fetched first.
      var fields = await (assertion ? approve(opts, diagnostics) : register(opts, diagnostics));
      Object.keys(fields).forEach(function (name) { setField(form, name, fields[name]); });
      if (presence && !row) {
        form.submit();
        navigating = true;
        return;
      }
      var params = new URLSearchParams(new FormData(form));
      form.reset();
      if (dispatcher) Object.keys(fields).forEach(function (name) { setField(form, name, ""); });
      posting = true;
      if (row) {
        busy = await row.post(form, params) === "busy";
        return;
      }
      var res = await fetch(form.getAttribute("action"), {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", "Origin": location.origin },
        body: params.toString(),
        credentials: "same-origin",
        redirect: form.dataset.returnTo ? "manual" : "follow"
      });
      if (dispatcher && dispatcherRefused(res)) {
        busy = true;
        return;
      }
      // Fetch would discard the anchor when following the 303.
      if (form.dataset.returnTo && res.type === "opaqueredirect") {
        location.assign(form.dataset.returnTo);
        navigating = true;
        return;
      }
      var body = await res.text();
      if (!res.ok && !assertion) {
        // The server already logged the fixed reason. Keep the browser's PRF and UA visible.
        diagnostics.error = problem("Registration refused", body);
        show(diagnostics);
      } else {
        replacePage(body);
      }
    } catch (err) {
      if (row) row.failed(err, posting);
      else if (presence) {
        if (err && (err.name === "NotSupportedError" || err.name === "SecurityError")) {
          button.hidden = true;
          unavailable.hidden = false;
        } else {
          status.textContent = "Passkey confirmation did not finish. Try again, or start over if this review has expired.";
          status.hidden = false;
        }
      } else failed(diagnostics, err);
    } finally {
      if (!navigating && !button.hidden) button.disabled = false;
      if (row) row.end();
      if (busy) dispatcher.wait(true);
    }
  });
}

function dispatcherRefused(res) {
  return res.status === 503 && res.headers.get("Beacon-Dispatcher") === "busy";
}

// A route that needs Beacon's dispatcher refuses while it is busy, before the
// assertion is used. Wait until it is free before asking for the passkey again,
// polling the signed-in state every 2 s for at most the review's lifetime.
function waitForDispatcher(root, form, button, row) {
  var note = form.hasAttribute("data-dispatcher") && root.querySelector("[data-dispatcher-busy]");
  if (!note) return null;
  var until = holdDeadline(form, row);
  var timer = null, refused = false;
  function expired() { return performance.now() >= until; }
  var state = { busy: false };
  function say(text) {
    note.textContent = text;
    note.hidden = !text;
  }
  async function poll() {
    timer = null;
    if (!root.isConnected) return;
    var free = false;
    if (!expired()) {
      try {
        var res = await fetch("/dispatcher", { credentials: "same-origin", mode: "same-origin", redirect: "error", cache: "no-store" });
        free = res.ok && (await res.json()).busy === false;
      } catch (_) {}
    }
    // A reply that arrives after the hold ends must not offer the passkey.
    if (expired()) {
      say("Beacon is still busy and this review has expired. Nothing was used. Start the review again.");
      return;
    }
    if (free) {
      state.busy = false;
      button.disabled = false;
      say(refused ? "Beacon is free. Press \u201c" + button.textContent + "\u201d to use your passkey." : "");
      return;
    }
    timer = setTimeout(poll, 2000);
  }
  state.wait = function (afterRefusal) {
    refused = refused || afterRefusal;
    state.busy = true;
    button.disabled = true;
    say(refused ? "Beacon was busy, so your passkey was not used and nothing was recorded. This page will ask again when Beacon is free." :
      "Beacon is busy. This page will ask for your passkey when it is free.");
    if (timer === null) timer = setTimeout(poll, 2000);
  };
  if (!note.hidden) state.wait(false);
  return state;
}

// The hold's deadline on the performance clock. The server renders the time left when it
// built the page; measure it from when the response arrived, not from when this script ran.
function holdDeadline(form, row) {
  if (row && row.until) return performance.now() + (row.until - Date.now());
  var left = Number(form.dataset.holdMs);
  if (!(left > 0)) return 0;
  var nav = performance.getEntriesByType ? performance.getEntriesByType("navigation")[0] : null;
  var arrived = nav && nav.responseStart > 0 ? Math.min(nav.responseStart, performance.now()) : performance.now();
  return arrived + left;
}

function problem(name, message) {
  var err = new Error(message);
  err.name = name;
  return err;
}

function webAuthnAvailable() {
  return window.isSecureContext && !!window.PublicKeyCredential && !!navigator.credentials;
}

function show(diagnostics) {
  if (!diagnostics.out) return;
  var err = diagnostics.error;
  var note = err ? (err.name || "Error") + ": " + (err.message || "No error message.").trim() : "No passkey error yet.";
  diagnostics.out.textContent = note.slice(0, 512) + " · PRF available: " + diagnostics.available +
    " · PRF returned: " + diagnostics.returned + " · Browser: " + navigator.userAgent.slice(0, 512);
}

function failed(diagnostics, err) {
  diagnostics.error = err || problem("Error", "No error message.");
  show(diagnostics);
  if (!diagnostics.out || diagnostics.out.dataset.flow !== "register") return;
  var names = ["NotAllowedError", "InvalidStateError", "SecurityError", "NotSupportedError", "AbortError",
    "ConstraintError", "UnknownError", "TypeError", "prf_unavailable", "prf_missing", "webauthn_unavailable"];
  // Do not serialize the error or any part of the ceremony. Only send a fixed reason to Beacon.
  var reason = names.includes(diagnostics.error.name) ? diagnostics.error.name : "other";
  fetch("/passkeys/report", {
    method: "POST", headers: { "Content-Type": "text/plain" }, body: reason,
    credentials: "omit", referrerPolicy: "origin", keepalive: true
  }).catch(function () {});
}

function requireWebAuthn() {
  if (!webAuthnAvailable()) {
    throw problem("webauthn_unavailable", "This browser or page does not offer the WebAuthn API.");
  }
}

function prfOutput(cred, diagnostics) {
  var ext = cred && cred.getClientExtensionResults ? cred.getClientExtensionResults() : {};
  var prf = ext && ext.prf && ext.prf.results && ext.prf.results.first;
  if (!prf || prf.byteLength !== 32) {
    diagnostics.returned = prf ? "invalid length" : "no";
    throw problem("prf_missing", "The passkey did not return the required PRF result.");
  }
  diagnostics.available = diagnostics.returned = "yes";
  diagnostics.authenticator = true;
  return bytesToB64url(prf);
}

async function approve(opts, diagnostics) {
  requireWebAuthn();
  var needsPRF = opts.kind !== "presence";
  diagnostics.returned = needsPRF ? "no" : "not requested";
  var publicKey = {
    challenge: b64urlToBytes(opts.challenge),
    rpId: opts.rpId,
    allowCredentials: [{ type: "public-key", id: b64urlToBytes(opts.id) }],
    userVerification: "required",
    timeout: opts.timeout || 120000
  };
  if (needsPRF) publicKey.extensions = { prf: { eval: { first: b64urlToBytes(opts.salt) } } };
  var cred = await navigator.credentials.get({ publicKey: publicKey });
  var prf = needsPRF ? prfOutput(cred, diagnostics) : "";
  return {
    nonce: opts.nonce,
    credential_id: bytesToB64url(cred.rawId),
    client_data_json: bytesToB64url(cred.response.clientDataJSON),
    authenticator_data: bytesToB64url(cred.response.authenticatorData),
    signature: bytesToB64url(cred.response.signature),
    prf_output: prf
  };
}

async function register(opts, diagnostics) {
  requireWebAuthn();
  diagnostics.returned = "not requested";
  var publicKey = {
    rp: { id: opts.rpId, name: "Beacon" },
    user: { id: b64urlToBytes(opts.userId), name: "beacon", displayName: "Beacon" },
    challenge: b64urlToBytes(opts.create),
    pubKeyCredParams: [
      { type: "public-key", alg: -7 },
      { type: "public-key", alg: -8 },
      { type: "public-key", alg: -257 }
    ],
    authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
    attestation: "none",
    timeout: 120000,
    extensions: { prf: {} }
  };
  var created = await navigator.credentials.create({ publicKey: publicKey });
  var ext = created && created.getClientExtensionResults ? created.getClientExtensionResults() : {};
  var enabled = ext && ext.prf && ext.prf.enabled === true;
  diagnostics.authenticator = true;
  diagnostics.available = enabled ? "yes" : "no";
  if (!enabled) throw problem("prf_unavailable", "This passkey did not enable PRF during registration.");
  diagnostics.returned = "no";
  var asserted = await navigator.credentials.get({ publicKey: {
    challenge: b64urlToBytes(opts.assert),
    rpId: opts.rpId,
    allowCredentials: [{ type: "public-key", id: created.rawId }],
    userVerification: "required",
    timeout: 120000,
    extensions: { prf: { eval: { first: b64urlToBytes(opts.salt) } } }
  } });
  var prf = prfOutput(asserted, diagnostics);
  return {
    credential_id: bytesToB64url(created.rawId),
    create_client_data: bytesToB64url(created.response.clientDataJSON),
    assert_client_data: bytesToB64url(asserted.response.clientDataJSON),
    attestation_object: bytesToB64url(created.response.attestationObject),
    prf_enabled: "true",
    authenticator_data: bytesToB64url(asserted.response.authenticatorData),
    signature: bytesToB64url(asserted.response.signature),
    prf_output: prf
  };
}

function replacePage(html) {
  document.open();
  document.write(html);
  document.close();
}

function bindSetup(diagnostics) {
  var form = document.querySelector('form[action="/passkeys/new"]');
  if (!form) return;
  form.dataset.bound = "1";
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var code = form.querySelector("[name=code]").value;
    fetch("/passkeys/new", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "Origin": location.origin },
      body: new URLSearchParams({ code: code }).toString(),
      credentials: "same-origin"
    }).then(function (res) { return res.text(); }).then(replacePage).catch(function (err) { failed(diagnostics, err); });
  });
}

function diagnosticsFor(root) {
  var diagnostics = {
    out: root.querySelector("#ceremony-error"),
    available: webAuthnAvailable() ? "unknown" : "no (WebAuthn unavailable)",
    returned: "not requested"
  };
  show(diagnostics);
  if (diagnostics.out && webAuthnAvailable() && typeof PublicKeyCredential.getClientCapabilities === "function") {
    Promise.resolve().then(function () { return PublicKeyCredential.getClientCapabilities(); }).then(function (caps) {
      if (!diagnostics.authenticator && caps && typeof caps["extension:prf"] === "boolean") {
        diagnostics.available = caps["extension:prf"] ? "yes (browser)" : "no (browser)";
        show(diagnostics);
      }
    }).catch(function (err) {
      if (!diagnostics.authenticator && !diagnostics.error) {
        diagnostics.error = err;
        show(diagnostics);
      }
    });
  }
  return diagnostics;
}

function start() {
  var roots = document.querySelectorAll("[data-passkey]:not([data-row-fragment])");
  if (roots.length) roots.forEach(function (root) { bindPasskey(root); });
  else {
    var setup = document.querySelector('form[action="/passkeys/new"]');
    if (setup) bindSetup(diagnosticsFor(document));
    else bindPasskey(document);
  }
}

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
else start();
