(() => {
  const query = new URLSearchParams(window.location.search);
  const code = query.get("code");
  const state = query.get("state");
  const error = query.get("error");
  const errorDescription = query.get("error_description");
  const content = document.getElementById("content");

  // Remove the one-time OIDC code or error params from browser history immediately.
  window.history.replaceState(null, "", window.location.pathname);

  if (error) {
    const safeCode = /^[a-z0-9_.-]{1,64}$/i.test(error) ? error : "sso_error";
    const msg = safeCode === "access_denied"
      ? "SSO sign-in was cancelled."
      : `SSO sign-in failed (${safeCode}).`;
    if (state && state.includes(":clientId=browser")) {
      if (content) content.textContent = `${msg} Close this tab and try again from the extension.`;
      return;
    }
    window.location.replace(`/#/sso?error=${encodeURIComponent(safeCode)}`);
    return;
  }

  if (!code || !state) {
    if (content) content.textContent = "The SSO response is incomplete. Close this page and try again.";
    return;
  }

  if (state.includes(":clientId=browser")) {
    window.postMessage({ command: "authResult", code, state }, window.location.origin);
    return;
  }

  // Lightwarden's web app validates the matching state and finishes the code exchange.
  window.location.replace(`/#/sso?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`);
})();
