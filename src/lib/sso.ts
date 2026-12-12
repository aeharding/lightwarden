export interface SsoRequest {
  state: string;
  codeChallenge: string;
  redirectUri: string;
  clientId: string;
  identifier?: string;
}

const PKCE_S256_RE = /^[A-Za-z0-9_-]{43}$/;
const DESKTOP_ALLOWED_REDIRECT_URIS = new Set([
  "bitwarden://sso-callback",
  ...Array.from({ length: 6 }, (_, index) => "http://localhost:" + (8065 + index)),
]);

export function parseBrowserSsoRequest(hash: string, origin: string): SsoRequest {
  const queryStart = hash.indexOf("?");
  if (queryStart < 0) throw new Error("The browser extension did not provide SSO parameters.");
  const query = new URLSearchParams(hash.slice(queryStart + 1));
  const state = query.get("state");
  const codeChallenge = query.get("codeChallenge") ?? query.get("code_challenge");
  const redirectUri = query.get("redirectUri") ?? query.get("redirect_uri");
  const rawClientId = query.get("clientId") ?? "";
  const clientId = rawClientId === "brow" ? "browser" : rawClientId;

  if (clientId !== "browser") {
    throw new Error("This SSO hand-off was not started by the Bitwarden browser extension.");
  }
  if (!state || state.length > 512 || !codeChallenge || !PKCE_S256_RE.test(codeChallenge) || !redirectUri) {
    throw new Error("The browser extension's SSO request is incomplete. Restart SSO from the extension.");
  }
  const callback = new URL(redirectUri, origin);
  if (callback.origin !== origin || callback.pathname !== "/sso-connector.html") {
    throw new Error("The SSO callback URL is invalid for this vault.");
  }
  return {
    state,
    codeChallenge,
    redirectUri: callback.href,
    clientId,
    identifier: query.get("identifier") ?? undefined,
  };
}

export function parseDesktopSsoRequest(hash: string): SsoRequest {
  const queryStart = hash.indexOf("?");
  if (queryStart < 0) throw new Error("The desktop app did not provide SSO parameters.");
  const query = new URLSearchParams(hash.slice(queryStart + 1));
  const state = query.get("state");
  const codeChallenge = query.get("codeChallenge") ?? query.get("code_challenge");
  const rawRedirectUri = query.get("redirectUri") ?? query.get("redirect_uri");
  if (!state || state.length > 512 || !codeChallenge || !PKCE_S256_RE.test(codeChallenge) || !rawRedirectUri) {
    throw new Error("The desktop app's SSO request is incomplete. Restart SSO from the desktop app.");
  }

  // Bitwarden desktop normally supplies bitwarden://sso-callback. AppImage
  // and development builds instead use one of Vaultwarden's localhost ports.
  // Some launchers encode redirectUri twice, so allow one additional decode
  // but only accept the exact callback forms Vaultwarden supports.
  const redirectCandidates = [rawRedirectUri];
  try {
    const decoded = decodeURIComponent(rawRedirectUri);
    if (decoded !== rawRedirectUri) redirectCandidates.push(decoded);
  } catch {
    // The undecoded candidate will fail the exact allowlist below.
  }
  const redirectUri = redirectCandidates.find((candidate) => DESKTOP_ALLOWED_REDIRECT_URIS.has(candidate));
  if (!redirectUri) {
    throw new Error("The desktop app supplied an unsupported SSO callback URL.");
  }

  return {
    state,
    codeChallenge,
    redirectUri,
    clientId: "desktop",
    identifier: query.get("identifier") ?? undefined,
  };
}
