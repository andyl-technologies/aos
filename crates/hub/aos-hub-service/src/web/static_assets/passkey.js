// Passkey sign-in and enrollment.
//
// Pages mark an element with data-passkey="sign-in" or "register" and hold what
// the ceremony needs in data attributes. The button stays hidden until this
// script knows the browser supports passkeys, so it never does nothing.
(function () {
  "use strict";

  function decode(text) {
    var base64 = text.replace(/-/g, "+").replace(/_/g, "/");
    while (base64.length % 4) base64 += "=";
    return Uint8Array.from(atob(base64), function (character) { return character.charCodeAt(0); }).buffer;
  }

  function encode(buffer) {
    var text = "";
    new Uint8Array(buffer).forEach(function (byte) { text += String.fromCharCode(byte); });
    return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function credentialIds(ids) {
    return (ids || []).map(function (id) { return { type: "public-key", id: decode(id) }; });
  }

  // A failure whose message was written for the person using the page.
  function Explained(message) { this.message = message; }

  // Some failures, such as an expired form, answer with a page and not JSON.
  async function send(url, options, fallback) {
    var response = await fetch(url, Object.assign({ method: "POST", credentials: "same-origin" }, options));
    var body = null;
    try { body = await response.json(); } catch (error) { body = null; }
    if (response.ok && body) return body;
    // A signed-out session answers with a redirect to the sign-in page.
    if (response.redirected) throw new Explained("You've been signed out. Reload this page to sign in again.");
    if (body && body.reauth_url) { window.location.assign(body.reauth_url); return null; }
    if (body && body.redirect) return body;
    if (response.status === 429) throw new Explained("Too many attempts. Wait a minute, then try again.");
    if (response.status === 403 && !body) throw new Explained("This page is out of date. Reload it and try again.");
    throw new Explained((body && body.error) || fallback);
  }

  function json(body) {
    return { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  }

  async function signIn(widget) {
    var next = widget.getAttribute("data-next") || "/";
    var failed = "That passkey didn't work. Try again, or sign in another way.";
    var options = await send("/auth/passkey/begin", { headers: { "connect-protocol-version": "1" } }, failed);
    var request = {
      challenge: decode(options.challenge), rpId: options.rp_id, userVerification: "preferred", timeout: 60000
    };
    if (options.allow_credentials && options.allow_credentials.length) {
      request.allowCredentials = credentialIds(options.allow_credentials);
    }

    var credential = await navigator.credentials.get({ publicKey: request });
    var result = await send("/auth/passkey/finish", json({
      credential_id: encode(credential.rawId),
      client_data_json: encode(credential.response.clientDataJSON),
      authenticator_data: encode(credential.response.authenticatorData),
      signature: encode(credential.response.signature)
    }), failed);
    if (!result.redirect) { window.location.assign(next); return; }

    // The organization requires its own sign-in, so continue there.
    var separator = result.redirect.indexOf("?") < 0 ? "?" : "&";
    window.location.assign(result.redirect + separator + "next=" + encodeURIComponent(next));
  }

  async function register(widget) {
    var csrf = widget.getAttribute("data-csrf");
    var failed = "The passkey wasn't added. Try again.";
    var options = await send("/-/account/passkeys/begin", {
      headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: "csrf=" + encodeURIComponent(csrf)
    }, failed);
    if (!options) return;

    var credential = await navigator.credentials.create({ publicKey: {
      challenge: decode(options.challenge),
      rp: { id: options.rp_id, name: options.rp_name },
      user: { id: decode(options.user_handle), name: options.user_name, displayName: options.user_name },
      pubKeyCredParams: [-7, -8, -257].map(function (alg) { return { type: "public-key", alg: alg }; }),
      authenticatorSelection: { residentKey: "required", userVerification: "preferred" },
      attestation: "none",
      excludeCredentials: credentialIds(options.exclude_credentials),
      timeout: 60000
    } });
    var result = await send("/-/account/passkeys/finish", json({
      csrf: csrf,
      label: widget.querySelector("[data-passkey-label]").value.trim(),
      client_data_json: encode(credential.response.clientDataJSON),
      attestation_object: encode(credential.response.attestationObject)
    }), failed);
    if (result) window.location.assign("/-/account/passkeys?status=added");
  }

  function explain(error) {
    if (error instanceof Explained) return error.message;
    switch (error && error.name) {
      case "NotAllowedError": return "The passkey request was cancelled or timed out.";
      case "InvalidStateError": return "This device already has a passkey for your account.";
      case "SecurityError": return "Passkeys don't work at this address. Open the Hub at its usual address.";
      case "TypeError": return "The Hub can't be reached. Check your connection and try again.";
      default: return "The passkey request didn't finish. Try again.";
    }
  }

  document.querySelectorAll("[data-passkey]").forEach(function (widget) {
    var button = widget.querySelector("[data-passkey-run]");
    var status = widget.querySelector("[data-passkey-status]");
    var run = widget.getAttribute("data-passkey") === "register" ? register : signIn;
    if (!window.PublicKeyCredential) {
      status.textContent = "This browser doesn't support passkeys.";
      status.classList.add("quiet");
      return;
    }

    button.hidden = false;
    button.addEventListener("click", async function () {
      button.disabled = true;
      status.textContent = "";
      try { await run(widget); } catch (error) { status.textContent = explain(error); }
      button.disabled = false;
    });
  });
})();
