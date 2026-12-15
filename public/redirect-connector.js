(() => {
  "use strict";

  const lib = globalThis.LightwardenWebAuthnConnector;
  const msgEl = document.getElementById("msg");

  try {
    const target = lib.resolveRedirectHash(window.location.hash, window.location.origin);
    window.location.replace(target);
  } catch (err) {
    if (msgEl) {
      msgEl.textContent = err instanceof Error ? err.message : "Invalid redirect target.";
    }
  }
})();
