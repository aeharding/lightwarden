import { useEffect, useState } from "preact/hooks";
import { parseBrowserSsoRequest, parseDesktopSsoRequest, type SsoRequest } from "../lib/sso";

export interface WebSsoResult {
  email: string;
  code: string;
  codeVerifier: string;
  redirectUri: string;
}

const WEB_SSO_STORAGE_KEY = "lightwarden.sso.pending";

export function isSsoBridgeLocation(): boolean {
  return window.location.hash.startsWith("#/sso");
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function randomToken(length = 32): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(length)));
}

async function startWebSso(email: string): Promise<string> {
  const state = randomToken();
  const codeVerifier = randomToken(48);
  const codeChallenge = toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier))));
  const redirectUri = `${window.location.origin}/sso-connector.html`;
  sessionStorage.setItem(WEB_SSO_STORAGE_KEY, JSON.stringify({ email, state, codeVerifier, redirectUri }));
  // Vaultwarden requires its SSO identifier in the authorize request. Keep it
  // distinct from the account email: email is supplied at token exchange.
  return buildAuthorizeUrl({
    state,
    codeChallenge,
    redirectUri,
    clientId: "web",
    identifier: "00000000-01DC-01DC-01DC-000000000000",
  });
}

async function buildAuthorizeUrl(request: SsoRequest): Promise<string> {
  const prevalidateUrl = new URL("/identity/sso/prevalidate", window.location.origin);
  if (request.identifier) prevalidateUrl.searchParams.set("domainHint", request.identifier);
  const prevalidate = await fetch(prevalidateUrl, { credentials: "same-origin", cache: "no-store" });
  const prevalidateBody = await prevalidate.json().catch(() => ({}));
  if (!prevalidate.ok || typeof prevalidateBody.token !== "string") {
    throw new Error(prevalidateBody.message ?? "Vaultwarden could not prepare the SSO login.");
  }

  const authorize = new URL("/identity/connect/authorize", window.location.origin);
  authorize.searchParams.set("client_id", request.clientId);
  authorize.searchParams.set("redirect_uri", request.redirectUri);
  authorize.searchParams.set("response_type", "code");
  authorize.searchParams.set("scope", "api offline_access");
  authorize.searchParams.set("state", request.state);
  authorize.searchParams.set("code_challenge", request.codeChallenge);
  authorize.searchParams.set("code_challenge_method", "S256");
  authorize.searchParams.set("response_mode", "query");
  if (request.identifier) authorize.searchParams.set("domain_hint", request.identifier);
  authorize.searchParams.set("ssoToken", prevalidateBody.token);
  return authorize.href;
}

const SSO_ERROR_MESSAGES: Record<string, string> = {
  access_denied: "SSO sign-in was cancelled.",
  invalid_request: "The SSO sign-in request was invalid. Please try again.",
  unauthorized_client: "This client is not authorized for SSO sign-in.",
  server_error: "The identity provider encountered an error. Please try again.",
  temporarily_unavailable: "The identity provider is temporarily unavailable. Please try again.",
};

function mapSsoErrorCode(rawCode: string): string {
  const code = rawCode.trim().toLowerCase();
  return SSO_ERROR_MESSAGES[code] ?? "SSO sign-in failed. Please try again.";
}

export function SsoBridge({
  onWebCode,
  onCancel,
}: {
  onWebCode: (result: WebSsoResult) => void;
  onCancel?: () => void;
}) {
  const [message, setMessage] = useState("Starting SSO sign-in…");
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const hashQuery = new URLSearchParams(window.location.hash.split("?")[1] ?? "");
        const returnedError = hashQuery.get("error");
        if (returnedError) {
          const hadPending = Boolean(sessionStorage.getItem(WEB_SSO_STORAGE_KEY));
          if (hadPending) {
            sessionStorage.removeItem(WEB_SSO_STORAGE_KEY);
          }
          window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
          throw new Error(mapSsoErrorCode(returnedError));
        }
        const code = hashQuery.get("code");
        const returnedState = hashQuery.get("state");
        if (code && returnedState) {
          const pending = JSON.parse(sessionStorage.getItem(WEB_SSO_STORAGE_KEY) ?? "null");
          if (
            !pending ||
            pending.state !== returnedState ||
            typeof pending.codeVerifier !== "string" ||
            typeof pending.email !== "string" ||
            typeof pending.redirectUri !== "string"
          ) {
            throw new Error("This SSO response does not match a sign-in started in this browser. Try again.");
          }
          sessionStorage.removeItem(WEB_SSO_STORAGE_KEY);
          window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
          if (active) {
            onWebCode({
              email: pending.email,
              code,
              codeVerifier: pending.codeVerifier,
              redirectUri: pending.redirectUri,
            });
          }
          return;
        }

        if (hashQuery.has("clientId")) {
          const clientId = hashQuery.get("clientId");
          const request =
            clientId === "desktop"
              ? parseDesktopSsoRequest(window.location.hash)
              : parseBrowserSsoRequest(window.location.hash, window.location.origin);
          const authorizeUrl = await buildAuthorizeUrl(request);
          if (active) window.location.replace(authorizeUrl);
          return;
        }
        const email = hashQuery.get("email")?.trim();
        if (!email) throw new Error("Enter your email on the Lightwarden login screen, then choose Continue with SSO.");
        const authorizeUrl = await startWebSso(email);
        if (active) window.location.replace(authorizeUrl);
      } catch (error) {
        if (active) {
          setFailed(true);
          setMessage(error instanceof Error ? error.message : "Could not start SSO sign-in.");
        }
      }
    })();
    return () => { active = false; };
  }, []);

  return (
    <main className="auth-shell">
      <section className="auth-panel">
        <div className="auth-card">
          <h1 className="auth-title">SSO sign-in</h1>
          <p className="auth-subtitle" role="status">{message}</p>
          {failed && (
            <button
              type="button"
              className="btn btn-primary btn-full"
              onClick={() => {
                window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
                onCancel?.();
              }}
            >
              Back to sign in
            </button>
          )}
        </div>
      </section>
    </main>
  );
}
