(() => {
  "use strict";

  const lib = globalThis.LightwardenWebAuthnConnector;
  const msgEl = document.getElementById("msg");
  const btnEl = document.getElementById("webauthn-button");
  const rememberEl = document.getElementById("remember");

  let parsed = null;
  let completed = false;
  let inFlight = false;

  function showMessage(text, kind) {
    if (!msgEl) return;
    msgEl.textContent = String(text);
    msgEl.classList.remove("hidden", "ok", "err");
    msgEl.classList.add(kind);
  }

  function clearMessage() {
    if (!msgEl) return;
    msgEl.textContent = "";
    msgEl.classList.remove("ok", "err");
    msgEl.classList.add("hidden");
  }

  function init() {
    try {
      parsed = lib.parseFallbackParams(window.location.search, window.location.origin);
    } catch (err) {
      showMessage(err instanceof Error ? err.message : String(err), "err");
      if (btnEl) btnEl.disabled = true;
      return;
    }

    // Remove the one-time challenge parameters from browser history immediately.
    window.history.replaceState(null, "", window.location.pathname);

    if (btnEl) {
      btnEl.addEventListener("click", handleVerifyClick);
    }
  }

  async function handleVerifyClick() {
    if (completed || inFlight || !parsed) return;
    if (!("credentials" in navigator) || typeof navigator.credentials.get !== "function") {
      showMessage("WebAuthn is not supported in this browser.", "err");
      return;
    }

    let publicKey;
    try {
      publicKey = lib.parsePublicKeyOptions(parsed.rawOptionsJson);
    } catch (err) {
      showMessage(err instanceof Error ? err.message : String(err), "err");
      return;
    }

    clearMessage();
    inFlight = true;
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = "Waiting for security key…";
    }

    try {
      const credential = await navigator.credentials.get({ publicKey });
      if (completed) return;
      const serialized = lib.serializeAssertion(credential);
      const remember = Boolean(rememberEl && rememberEl.checked);
      window.postMessage(
        { command: "webAuthnResult", data: serialized, remember },
        window.location.origin,
      );
      completed = true;
      if (rememberEl) rememberEl.disabled = true;
      if (btnEl) {
        btnEl.disabled = true;
        btnEl.textContent = "Verified";
      }
      showMessage(
        "Security key verified. You can close this tab and return to Bitwarden.",
        "ok",
      );
    } catch (err) {
      showMessage(err instanceof Error ? err.message : String(err), "err");
      if (btnEl) {
        btnEl.disabled = false;
        btnEl.textContent = "Read security key";
      }
    } finally {
      inFlight = false;
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
