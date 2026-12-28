(() => {
  "use strict";

  const lib = globalThis.LightwardenWebAuthnConnector;
  const headerEl = document.getElementById("webauthn-header");
  const btnEl = document.getElementById("webauthn-button");
  const msgEl = document.getElementById("msg");

  let config = null;
  let publicKeyOptions = null;
  let stopped = false;
  let sentSuccess = false;
  let inFlight = false;

  function showError(text) {
    if (!msgEl) return;
    msgEl.textContent = String(text);
    msgEl.classList.remove("hidden", "ok");
    msgEl.classList.add("err");
  }

  function clearError() {
    if (!msgEl) return;
    msgEl.textContent = "";
    msgEl.classList.remove("err", "ok");
    msgEl.classList.add("hidden");
  }

  function setButtonReady() {
    if (!btnEl || !config) return;
    btnEl.disabled = false;
    btnEl.textContent = config.btnText;
    btnEl.onclick = executeWebAuthn;
  }

  function setButtonAwaiting() {
    if (!btnEl || !config) return;
    btnEl.disabled = true;
    btnEl.textContent = config.btnAwaitingInteractionText;
    btnEl.onclick = null;
  }

  function setButtonReturn(callbackUrl) {
    if (!btnEl || !config) return;
    btnEl.disabled = false;
    btnEl.textContent = config.btnReturnText;
    btnEl.onclick = () => {
      document.location.replace(callbackUrl);
    };
  }

  const isMobileOnly = Boolean(document.body && document.body.dataset.mobileOnly === "true");

  function canPostToParent(parentInfo) {
    if (!parentInfo || window.parent === window) return false;
    if (parentInfo.isFile) {
      const ref = String(document.referrer || "");
      if (/^https?:\/\//i.test(ref)) return false;
      const ancestors = window.location.ancestorOrigins;
      if (ancestors && ancestors.length > 0) {
        for (let i = 0; i < ancestors.length; i++) {
          const origin = String(ancestors[i] || "");
          if (origin !== "file://" && origin !== "null") return false;
        }
      }
    }
    return true;
  }

  function sendError(err) {
    const message = err instanceof Error ? err.message : String(err);
    showError(message);
    if (config && config.deeplink) {
      const target = `${config.deeplink}?error=${encodeURIComponent(message)}`;
      document.location.replace(target);
      setButtonReturn(target);
    } else if (config && canPostToParent(config.parentInfo)) {
      window.parent.postMessage(`error|${message}`, config.parentInfo.targetOrigin);
      setButtonReady();
    }
  }

  function sendSuccess(credential) {
    if (sentSuccess) return;
    const serialized = lib.serializeAssertion(credential);
    if (config && config.deeplink) {
      sentSuccess = true;
      const target = `${config.deeplink}?data=${encodeURIComponent(serialized)}`;
      document.location.replace(target);
      setButtonReturn(target);
    } else if (config && canPostToParent(config.parentInfo)) {
      sentSuccess = true;
      window.parent.postMessage(`success|${serialized}`, config.parentInfo.targetOrigin);
    }
  }

  async function executeWebAuthn() {
    if (stopped || inFlight || sentSuccess || !publicKeyOptions) {
      if (stopped) setButtonReady();
      return;
    }
    inFlight = true;
    clearError();
    setButtonAwaiting();
    try {
      const credential = await navigator.credentials.get({ publicKey: publicKeyOptions });
      if (!stopped) {
        sendSuccess(credential);
      }
    } catch (err) {
      if (!stopped) {
        sendError(err);
      }
    } finally {
      inFlight = false;
    }
  }

  function startFlow() {
    sentSuccess = false;
    stopped = false;
    if (!config) {
      try {
        config = lib.parseConnectorParams(
          window.location.search,
          window.location.hostname,
          window.location.origin,
          isMobileOnly,
        );
      } catch (err) {
        showError(err instanceof Error ? err.message : String(err));
        if (btnEl) btnEl.disabled = true;
        return;
      }
      if (window.location.search) {
        window.history.replaceState(null, "", window.location.pathname);
      }
    }

    if (!config.isMobile && !canPostToParent(config.parentInfo)) {
      showError("Invalid parent framing context.");
      if (btnEl) btnEl.disabled = true;
      return;
    }

    if (headerEl && config.headerText) {
      headerEl.textContent = config.headerText;
    }

    if (!("credentials" in navigator) || typeof navigator.credentials.get !== "function") {
      sendError("WebAuthn is not supported in this browser.");
      return;
    }

    setButtonReady();

    try {
      publicKeyOptions = lib.parsePublicKeyOptions(config.rawOptionsJson);
    } catch (err) {
      sendError(err);
      return;
    }

    const isSafari =
      navigator.userAgent.includes(" Safari/") && !navigator.userAgent.includes("Chrome");
    if (!config.isMobile && !isSafari) {
      void executeWebAuthn();
    }
  }

  function init() {
    startFlow();

    window.addEventListener(
      "message",
      (event) => {
        if (!config || !config.parentInfo) return;
        if (event.source !== window.parent) return;
        if (config.parentInfo.expectedOrigin && event.origin !== config.parentInfo.expectedOrigin) {
          return;
        }
        if (event.data === "stop") {
          stopped = true;
          setButtonReady();
        } else if (event.data === "start" && stopped) {
          startFlow();
        }
      },
      false,
    );

    if (config && !config.isMobile && canPostToParent(config.parentInfo)) {
      window.parent.postMessage("info|ready", config.parentInfo.targetOrigin);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
