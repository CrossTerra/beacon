"use strict";

(function () {
  if (!window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials ||
      typeof navigator.credentials.get !== "function") return;

  var opts = JSON.parse(document.getElementById("sign-in-options").textContent);
  var form = document.getElementById("sign-in-form");
  var button = document.getElementById("sign-in-go");
  var status = document.getElementById("sign-in-status");

  function decode(s) {
    var pad = "=".repeat((4 - s.length % 4) % 4);
    var bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
    return Uint8Array.from(bin, function (c) { return c.charCodeAt(0); });
  }

  function encode(buf) {
    var bin = "";
    new Uint8Array(buf).forEach(function (byte) { bin += String.fromCharCode(byte); });
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  button.addEventListener("click", async function () {
    button.disabled = true;
    status.hidden = true;
    try {
      // Start during the click, without a fetch first, for Safari's user-gesture check.
      // Sign-in does not request extensions or read extension results.
      var cred = await navigator.credentials.get({ publicKey: {
        challenge: decode(opts.challenge), rpId: opts.rpId,
        allowCredentials: [{ type: "public-key", id: decode(opts.id) }],
        userVerification: "required", timeout: 120000
      } });
      form.elements.namedItem("nonce").value = opts.nonce;
      form.elements.namedItem("credential_id").value = encode(cred.rawId);
      form.elements.namedItem("client_data_json").value = encode(cred.response.clientDataJSON);
      form.elements.namedItem("authenticator_data").value = encode(cred.response.authenticatorData);
      form.elements.namedItem("signature").value = encode(cred.response.signature);
      form.submit(); // navigate through the server's 303; no client-controlled return URL
    } catch (err) {
      if (err && (err.name === "NotSupportedError" || err.name === "SecurityError")) {
        button.hidden = true;
        document.getElementById("sign-in-unavailable").hidden = false;
      } else {
        status.textContent = "Passkey sign-in did not finish. Try again, or reload this page if it has been open for a while.";
        status.hidden = false;
        button.disabled = false;
      }
    }
  });
  document.getElementById("sign-in-unavailable").hidden = true;
  button.hidden = false;
})();
