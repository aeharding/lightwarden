(() => {
  "use strict";

  const ALLOWED_PARENT_PROTOCOLS = new Set([
    "https:",
    "file:",
    "chrome-extension:",
    "moz-extension:",
    "safari-web-extension:",
    "ms-browser-extension:",
  ]);

  const OFFICIAL_BITWARDEN_DOMAINS = [
    ".bitwarden.com",
    ".bitwarden.eu",
    ".bitwarden.pw",
    ".bitwarden-gov.com",
  ];

  function isOfficialBitwardenHost(hostname) {
    const h = String(hostname || "").toLowerCase();
    return OFFICIAL_BITWARDEN_DOMAINS.some((suffix) => h.endsWith(suffix));
  }

  function decodeBase64ToBytes(input) {
    if (typeof input !== "string" || input.length === 0) {
      throw new Error("Missing base64 input.");
    }
    const normalized = input
      .trim()
      .replace(/ /g, "+")
      .replace(/-/g, "+")
      .replace(/_/g, "/");
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + "=".repeat(padLen);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function decodeUtf8Base64(input) {
    const bytes = decodeBase64ToBytes(input);
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  }

  function bytesToBase64Url(input) {
    let bytes;
    if (input instanceof Uint8Array) {
      bytes = input;
    } else if (input instanceof ArrayBuffer) {
      bytes = new Uint8Array(input);
    } else if (ArrayBuffer.isView(input)) {
      bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    } else if (Array.isArray(input)) {
      bytes = Uint8Array.from(input);
    } else {
      throw new Error("Expected binary buffer.");
    }
    let binary = "";
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function safeDecodeURIComponent(value) {
    if (value == null) return null;
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  }

  function validateParentOrigin(rawParent) {
    if (!rawParent || typeof rawParent !== "string") {
      return null;
    }
    const decoded = safeDecodeURIComponent(rawParent);
    let url;
    try {
      url = new URL(decoded);
    } catch {
      throw new Error("Invalid parent URL.");
    }
    const isLocalHttp =
      url.protocol === "http:" &&
      (url.hostname === "localhost" || url.hostname === "127.0.0.1");
    if (!ALLOWED_PARENT_PROTOCOLS.has(url.protocol) && !isLocalHttp) {
      throw new Error(`Unsupported parent URL protocol: ${url.protocol}`);
    }
    const isFile = url.protocol === "file:";
    const computedOrigin =
      url.origin && url.origin !== "null"
        ? url.origin
        : url.host
          ? `${url.protocol}//${url.host}`
          : null;
    if (!isFile && !computedOrigin) {
      throw new Error("Invalid parent origin.");
    }
    const targetOrigin = isFile ? "*" : computedOrigin;
    const expectedOrigin = isFile ? null : computedOrigin;
    return { parentUrl: decoded, targetOrigin, expectedOrigin, isFile };
  }

  function resolveDeeplinkCallback(deeplinkScheme, payloadObj, hostname) {
    const scheme = String(deeplinkScheme || "").toLowerCase();
    const wantsMobile =
      Boolean(scheme) ||
      Boolean(payloadObj && (payloadObj.mobile === true || payloadObj.callbackUri != null));
    if (!wantsMobile) {
      return null;
    }
    if (scheme === "https" && isOfficialBitwardenHost(hostname)) {
      const h = String(hostname || "").toLowerCase();
      const host = h.endsWith("bitwarden.eu")
        ? "bitwarden.eu"
        : h.endsWith("bitwarden-gov.com")
          ? "bitwarden-gov.com"
          : h.endsWith("bitwarden.pw")
            ? "bitwarden.pw"
            : "bitwarden.com";
      return `https://${host}/webauthn-callback`;
    }
    // Always pin custom-scheme callbacks to Bitwarden's fixed URI (never trust arbitrary callbackUri).
    return "bitwarden://webauthn-callback";
  }

  function parsePublicKeyOptions(rawJson) {
    let parsed;
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      throw new Error("Cannot parse WebAuthn options.");
    }
    if (!parsed || typeof parsed !== "object" || typeof parsed.challenge !== "string") {
      throw new Error("Invalid WebAuthn challenge.");
    }
    if (parsed.extensions == null) {
      delete parsed.extensions;
    }
    parsed.challenge = decodeBase64ToBytes(parsed.challenge);
    if (Array.isArray(parsed.allowCredentials)) {
      parsed.allowCredentials = parsed.allowCredentials.map((cred) => {
        if (!cred || typeof cred !== "object" || typeof cred.id !== "string") {
          throw new Error("Invalid WebAuthn credential descriptor.");
        }
        const normalized = {
          ...cred,
          id: decodeBase64ToBytes(cred.id),
        };
        if (normalized.transports == null) {
          delete normalized.transports;
        }
        return normalized;
      });
    }
    return parsed;
  }

  function serializeAssertion(credential) {
    if (!credential || !credential.response) {
      throw new Error("Invalid WebAuthn credential response.");
    }
    const resp = credential.response;
    const extensions =
      typeof credential.getClientExtensionResults === "function"
        ? credential.getClientExtensionResults()
        : {};
    return JSON.stringify({
      id: credential.id,
      rawId: bytesToBase64Url(credential.rawId),
      type: credential.type,
      extensions,
      response: {
        authenticatorData: bytesToBase64Url(resp.authenticatorData),
        clientDataJson: bytesToBase64Url(resp.clientDataJSON),
        signature: bytesToBase64Url(resp.signature),
      },
    });
  }

  function parseFallbackParams(search) {
    const params = new URLSearchParams(search || "");
    const rawParent = params.get("parent");
    if (!rawParent) {
      throw new Error("No parent origin provided.");
    }
    const parentInfo = validateParentOrigin(rawParent);
    const rawData = params.get("data");
    if (!rawData) {
      throw new Error("No WebAuthn challenge data provided.");
    }
    let rawOptionsJson;
    if (params.get("v") === "1") {
      rawOptionsJson = decodeUtf8Base64(rawData);
    } else {
      let wrapper;
      try {
        wrapper = JSON.parse(decodeUtf8Base64(rawData));
      } catch {
        throw new Error("Cannot parse WebAuthn payload.");
      }
      if (!wrapper || typeof wrapper.data !== "string") {
        throw new Error("Missing WebAuthn options in payload.");
      }
      rawOptionsJson = wrapper.data;
    }
    return {
      parentInfo,
      rawOptionsJson,
      locale: params.get("locale") || "en",
    };
  }

  function parseConnectorParams(search, hostname) {
    const params = new URLSearchParams(search || "");
    const rawParent = params.get("parent");
    const rawData = params.get("data");
    if (!rawData) {
      throw new Error("No WebAuthn challenge data provided.");
    }

    let rawOptionsJson = null;
    let headerText = null;
    let btnText = null;
    let btnAwaitingInteractionText = null;
    let btnReturnText = null;
    let deeplink = null;

    if (params.get("v") === "1") {
      rawOptionsJson = decodeUtf8Base64(rawData);
      headerText = safeDecodeURIComponent(params.get("headerText"));
      btnText = safeDecodeURIComponent(params.get("btnText"));
      btnAwaitingInteractionText = safeDecodeURIComponent(
        params.get("btnAwaitingInteractionText"),
      );
      btnReturnText = safeDecodeURIComponent(params.get("btnReturnText"));
      deeplink = resolveDeeplinkCallback(params.get("deeplinkScheme"), null, hostname);
    } else {
      let wrapper;
      try {
        wrapper = JSON.parse(decodeUtf8Base64(rawData));
      } catch {
        throw new Error("Cannot parse WebAuthn payload.");
      }
      if (!wrapper || typeof wrapper.data !== "string") {
        throw new Error("Missing WebAuthn options in payload.");
      }
      rawOptionsJson = wrapper.data;
      headerText = safeDecodeURIComponent(wrapper.headerText);
      btnText = safeDecodeURIComponent(wrapper.btnText);
      btnAwaitingInteractionText = safeDecodeURIComponent(
        wrapper.btnAwaitingInteractionText,
      );
      btnReturnText = safeDecodeURIComponent(wrapper.btnReturnText);
      deeplink = resolveDeeplinkCallback(params.get("deeplinkScheme"), wrapper, hostname);
    }

    // Mobile deeplink flows (e.g. Bitwarden iOS passing v=2&parent=bitwarden://webauthn-callback)
    // always return via the pinned deeplink URI and never use window.parent.postMessage.
    const parentInfo = !deeplink && rawParent ? validateParentOrigin(rawParent) : null;

    if (!parentInfo && !deeplink) {
      throw new Error("No return target provided.");
    }

    return {
      parentInfo,
      deeplink,
      isMobile: deeplink !== null,
      rawOptionsJson,
      headerText,
      btnText: btnText || "Read security key",
      btnAwaitingInteractionText: btnAwaitingInteractionText || "Waiting for security key…",
      btnReturnText: btnReturnText || "Return to Bitwarden",
    };
  }

  function resolveRedirectHash(hash, origin) {
    const fragment = String(hash || "").replace(/^#\/?/, "");
    if (!fragment) {
      throw new Error("No fragment found in URL.");
    }
    if (
      fragment.startsWith("/") ||
      fragment.includes("\\") ||
      /[\u0000-\u001f\u007f]/.test(fragment) ||
      /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(fragment)
    ) {
      throw new Error("Invalid redirect fragment.");
    }
    return `${origin}/#/${fragment}`;
  }

  const api = {
    decodeBase64ToBytes,
    decodeUtf8Base64,
    bytesToBase64Url,
    validateParentOrigin,
    resolveDeeplinkCallback,
    parsePublicKeyOptions,
    serializeAssertion,
    parseFallbackParams,
    parseConnectorParams,
    resolveRedirectHash,
  };

  if (typeof globalThis !== "undefined") {
    globalThis.LightwardenWebAuthnConnector = api;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})();
