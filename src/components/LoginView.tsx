import { useEffect, useRef, useState } from "preact/hooks";
import type { PasskeyAuthResult, PasskeyPendingUnlock } from "../hooks/useVaultSession";
import { isWebAuthnSupported, runWebAuthnAssertion } from "../lib/webauthn";
import type { TwoFactorChallenge } from "../lib/types";
import { FeatherVaultLogo } from "./FeatherVaultLogo";
import { IconEye, IconEyeOff, IconKey, IconLock, IconMoon, IconSun } from "./Icons";

interface LoginViewProps {
  ssoPending?: { code: string; codeVerifier: string; redirectUri: string };
  ssoOnly?: boolean;
  onStartSso?: (email: string) => void;
  onCancelSso?: () => void;
  onAuthenticateSso?: (params: { email: string; password: string; code: string; codeVerifier: string; redirectUri: string; twoFactorToken?: string; twoFactorProvider?: number; rememberDevice?: boolean }) => Promise<TwoFactorChallenge | null>;
  passkeyPending?: PasskeyPendingUnlock | null;
  onPasskeyLogin?: () => Promise<PasskeyAuthResult>;
  onCompletePasskeyUnlock?: (pending: PasskeyPendingUnlock, password: string) => Promise<void>;
  onCancelPasskey?: () => void;
  instanceName: string;
  welcomeImage: string;
  initialEmail?: string;
  theme: "dark" | "light";
  onToggleTheme: () => void;
  onAuthenticate: (params: {
    email: string;
    password: string;
    twoFactorToken?: string;
    twoFactorProvider?: number;
    rememberDevice?: boolean;
  }) => Promise<TwoFactorChallenge | null>;
  onRequestEmail2fa: (email: string, password: string) => Promise<void>;
}

const PROVIDER_LABELS: Record<number, string> = {
  7: "Hardware Security Key (WebAuthn / FIDO2)",
  0: "Authenticator App (TOTP)",
  3: "YubiKey OTP",
  1: "Email Verification Code",
};

const PROVIDER_PRIORITY = [7, 0, 3, 1];

export function LoginView({
  instanceName,
  welcomeImage,
  ssoPending,
  ssoOnly = false,
  onStartSso,
  onCancelSso,
  onAuthenticateSso,
  passkeyPending,
  onPasskeyLogin,
  onCompletePasskeyUnlock,
  onCancelPasskey,
  initialEmail = "",
  theme,
  onToggleTheme,
  onAuthenticate,
  onRequestEmail2fa,
}: LoginViewProps) {
  const [email, setEmail] = useState(initialEmail);
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [challenge, setChallenge] = useState<TwoFactorChallenge | null>(null);
  const [selectedProvider, setSelectedProvider] = useState<number>(0);
  const [twoFactorToken, setTwoFactorToken] = useState("");
  const [rememberDevice, setRememberDevice] = useState(false);
  const [busy, setBusy] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [emailSent, setEmailSent] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [welcomeFailed, setWelcomeFailed] = useState(false);
  const [welcomeLoaded, setWelcomeLoaded] = useState(false);
  const welcomeImgRef = useRef<HTMLImageElement>(null);
  const autoTriggeredWebAuthnRef = useRef<TwoFactorChallenge | null>(null);
  const inFlightRef = useRef(false);

  useEffect(() => {
    if (passkeyPending?.email) {
      setEmail(passkeyPending.email);
      setPassword("");
      setError(passkeyPending.notice ?? null);
    } else if (initialEmail && (!email || ssoPending)) {
      setEmail(initialEmail);
    }
  }, [initialEmail, ssoPending, passkeyPending]);

  useEffect(() => {
    setWelcomeFailed(false);
    setWelcomeLoaded(false);
    let raf1 = 0;
    let raf2 = 0;
    const img = welcomeImgRef.current;
    if (img && img.complete && img.naturalWidth > 0) {
      raf1 = requestAnimationFrame(() => {
        raf2 = requestAnimationFrame(() => setWelcomeLoaded(true));
      });
    }
    return () => {
      if (raf1) cancelAnimationFrame(raf1);
      if (raf2) cancelAnimationFrame(raf2);
    };
  }, [welcomeImage]);

  const isInsecureHttp =
    typeof window !== "undefined" &&
    window.location.protocol === "http:" &&
    window.location.hostname !== "localhost" &&
    window.location.hostname !== "127.0.0.1";

  const triggerWebAuthn = async (activeChallenge: TwoFactorChallenge) => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setError(null);
    setBusy(true);
    try {
      const assertionJson = await runWebAuthnAssertion(activeChallenge.providersData["7"]);
      const webAuthnParams = {
        email: email.trim(),
        password,
        twoFactorProvider: 7,
        twoFactorToken: assertionJson,
        rememberDevice,
      };
      const nextChallenge = ssoPending && onAuthenticateSso
        ? await onAuthenticateSso({
            ...webAuthnParams,
            code: ssoPending.code,
            codeVerifier: ssoPending.codeVerifier,
            redirectUri: ssoPending.redirectUri,
          })
        : await onAuthenticate(webAuthnParams);
      if (nextChallenge) {
        autoTriggeredWebAuthnRef.current = nextChallenge;
        setChallenge(nextChallenge);
        setError(
          nextChallenge.errorDescription ||
            "Hardware security key verification failed. Tap Use Security Key to retry.",
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Hardware security key verification failed.");
    } finally {
      inFlightRef.current = false;
      setBusy(false);
    }
  };

  useEffect(() => {
    if (
      challenge &&
      selectedProvider === 7 &&
      isWebAuthnSupported() &&
      autoTriggeredWebAuthnRef.current !== challenge
    ) {
      autoTriggeredWebAuthnRef.current = challenge;
      void triggerWebAuthn(challenge);
    }
  }, [challenge, selectedProvider]);

  const handleSendEmailCode = async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setError(null);
    setBusy(true);
    try {
      await onRequestEmail2fa(email.trim(), password);
      setEmailSent(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to send verification email.");
    } finally {
      inFlightRef.current = false;
      setBusy(false);
    }
  };

  const handlePasskeySignIn = async () => {
    if (!onPasskeyLogin || inFlightRef.current) return;
    inFlightRef.current = true;
    setError(null);
    setBusy(true);
    setPasskeyBusy(true);
    try {
      await onPasskeyLogin();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Passkey sign-in failed.");
    } finally {
      inFlightRef.current = false;
      setBusy(false);
      setPasskeyBusy(false);
    }
  };

  const handleSubmit = async (e: Event) => {
    e.preventDefault();
    if (inFlightRef.current) return;
    setError(null);
    if (passkeyPending && onCompletePasskeyUnlock) {
      if (!password) {
        setError("Enter your master password to decrypt your vault.");
        return;
      }
      inFlightRef.current = true;
      setBusy(true);
      try {
        await onCompletePasskeyUnlock(passkeyPending, password);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Incorrect master password.");
      } finally {
        inFlightRef.current = false;
        setBusy(false);
      }
      return;
    }
    if (ssoOnly && !ssoPending && !challenge && onStartSso) {
      if (!email.trim()) {
        setError("Enter your email address to continue with SSO.");
        return;
      }
      onStartSso(email.trim());
      return;
    }
    if (!email.trim() || !password) {
      setError("Enter your email and master password.");
      return;
    }

    if (challenge && selectedProvider === 7) {
      await triggerWebAuthn(challenge);
      return;
    }

    const normalizedToken =
      challenge && selectedProvider !== 3
        ? twoFactorToken.replace(/\s+/g, "")
        : twoFactorToken.trim();

    if (challenge && !normalizedToken) {
      setError("Enter your verification code.");
      return;
    }

    inFlightRef.current = true;
    setBusy(true);
    try {
      const authParams = {
        email: email.trim(),
        password,
        twoFactorToken: challenge ? normalizedToken : undefined,
        twoFactorProvider: challenge ? selectedProvider : undefined,
        rememberDevice: challenge ? rememberDevice : false,
      };
      const nextChallenge = ssoPending && onAuthenticateSso
        ? await onAuthenticateSso({ ...authParams, code: ssoPending.code, codeVerifier: ssoPending.codeVerifier, redirectUri: ssoPending.redirectUri })
        : await onAuthenticate(authParams);
      if (nextChallenge) {
        const wasChallenged = Boolean(challenge);
        if (wasChallenged) {
          autoTriggeredWebAuthnRef.current = nextChallenge;
          setError(nextChallenge.errorDescription || "Invalid verification code. Please try again.");
        }
        setChallenge(nextChallenge);
        const preferred =
          PROVIDER_PRIORITY.find(
            (p) => nextChallenge.providers.includes(p) && (p !== 7 || isWebAuthnSupported()),
          ) ??
          PROVIDER_PRIORITY.find((p) => nextChallenge.providers.includes(p)) ??
          nextChallenge.providers[0] ??
          0;
        setSelectedProvider(wasChallenged ? selectedProvider : preferred);
        setTwoFactorToken("");
        setEmailSent(false);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      inFlightRef.current = false;
      setBusy(false);
    }
  };

  const isWebAuthnSelected = Boolean(challenge && selectedProvider === 7);
  const showWelcome = Boolean(welcomeImage && !welcomeFailed);

  return (
    <div className={`auth-shell ${showWelcome ? "auth-split" : ""}`}>
      <div className="auth-panel">
        <div className="auth-card">
          <div className="auth-header">
            <FeatherVaultLogo size={56} />
            <div>
              <h1 className="auth-title">{instanceName}</h1>
              <p className="auth-subtitle">
                {challenge
                  ? "Verify your second factor to unlock"
                  : passkeyPending
                    ? "Passkey verified — enter your master password to decrypt your vault"
                    : ssoPending
                      ? "SSO complete — enter your master password to unlock"
                      : ssoOnly
                        ? "Sign in with SSO"
                        : "Sign in to unlock your vault"}
              </p>
            </div>
          </div>

          {isInsecureHttp && (
            <div className="alert alert-warn" role="status">
              Unencrypted HTTP connection detected. Serve behind HTTPS in production (required for WebAuthn hardware keys).
            </div>
          )}

          {error && (
            <div className="alert alert-danger" role="alert">
              {error}
            </div>
          )}

          <form className="auth-form" onSubmit={handleSubmit}>
            {!challenge ? (
              <>
                <div className="field">
                  <label htmlFor="lw-email">Email address</label>
                  <input
                    id="lw-email"
                    className="input"
                    type="email"
                    autoComplete="username"
                    autoFocus={!initialEmail}
                    placeholder="you@example.com"
                    value={email}
                    onInput={(e) => setEmail((e.target as HTMLInputElement).value)}
                    disabled={busy || Boolean(ssoPending) || Boolean(passkeyPending)}
                  />
                </div>

                {(!ssoOnly || ssoPending || passkeyPending) && <div className="field">
                  <label htmlFor="lw-password">Master password</label>
                  <div className="input-with-btn">
                    <input
                      id="lw-password"
                      className="input"
                      type={showPw ? "text" : ("password" as "text")}
                      autoComplete="current-password"
                      autoFocus={Boolean(initialEmail) || Boolean(passkeyPending)}
                      placeholder="••••••••••••••••"
                      value={password}
                      onInput={(e) => setPassword((e.target as HTMLInputElement).value)}
                      disabled={busy}
                    />
                    <button
                      type="button"
                      className="btn btn-icon"
                      title={showPw ? "Hide password" : "Show password"}
                      aria-label={showPw ? "Hide password" : "Show password"}
                      onClick={() => setShowPw((v) => !v)}
                      disabled={busy}
                    >
                      {showPw ? <IconEyeOff size={18} /> : <IconEye size={18} />}
                    </button>
                  </div>
                </div>}
              </>
            ) : (
              <>
                {challenge.providers.length > 1 && (
                  <div className="field">
                    <label htmlFor="lw-2fa-provider">Verification method</label>
                    <select
                      id="lw-2fa-provider"
                      className="select"
                      value={selectedProvider}
                      onChange={(e) => {
                        setSelectedProvider(Number((e.target as HTMLSelectElement).value));
                        setTwoFactorToken("");
                        setError(null);
                      }}
                      disabled={busy}
                    >
                      {challenge.providers.map((p) => (
                        <option key={p} value={p}>
                          {PROVIDER_LABELS[p] ?? `Provider #${p}`}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                {isWebAuthnSelected ? (
                  <div className="hwkey-box">
                    <div className="hwkey-icon">
                      <IconKey size={20} />
                    </div>
                    <div className="hwkey-title">
                      {busy ? "Waiting for security key…" : "Hardware Security Key"}
                    </div>
                    <p className="hwkey-hint">
                      Insert or tap your FIDO2 security key (YubiKey, Touch ID, or Passkey) to complete sign-in.
                    </p>
                  </div>
                ) : (
                  <>
                    {selectedProvider === 1 && (
                      <div className="detail-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={handleSendEmailCode}
                          disabled={busy}
                        >
                          {emailSent ? "Resend Email Code" : "Send Email Code"}
                        </button>
                        {emailSent && <span className="muted">Code sent to {email}</span>}
                      </div>
                    )}

                    <div className="field">
                      <label htmlFor="lw-2fa-code">
                        {PROVIDER_LABELS[selectedProvider] ?? "Verification code"}
                      </label>
                      <input
                        id="lw-2fa-code"
                        className="input mono"
                        type="text"
                        inputMode={selectedProvider === 3 ? "text" : "numeric"}
                        autoComplete="one-time-code"
                        autoFocus
                        placeholder={selectedProvider === 3 ? "Touch YubiKey to insert OTP…" : "123 456"}
                        value={twoFactorToken}
                        onInput={(e) => setTwoFactorToken((e.target as HTMLInputElement).value)}
                        disabled={busy}
                      />
                    </div>
                  </>
                )}

                <label className="check-row">
                  <input
                    type="checkbox"
                    className="lw-checkbox"
                    checked={rememberDevice}
                    onChange={(e) => setRememberDevice((e.target as HTMLInputElement).checked)}
                    disabled={busy}
                  />
                  Remember this device (30 days)
                </label>
              </>
            )}

            {(!ssoOnly || ssoPending || passkeyPending || challenge) && (
              <button type="submit" className="btn btn-primary btn-full" disabled={busy}>
                {isWebAuthnSelected ? <IconKey size={15} /> : <IconLock size={15} />}
                {busy
                  ? passkeyBusy
                    ? "Waiting for passkey…"
                    : isWebAuthnSelected
                      ? "Touch your security key…"
                      : "Deriving keys & unlocking…"
                  : isWebAuthnSelected
                    ? "Use Security Key"
                    : challenge
                      ? "Verify & Unlock"
                      : "Unlock Vault"}
              </button>
            )}

            {(() => {
              const showPasskeyBtn = Boolean(
                !challenge && !ssoPending && !passkeyPending && !ssoOnly && onPasskeyLogin,
              );
              const showSsoBtn = Boolean(!challenge && !ssoPending && !passkeyPending && onStartSso);
              if (ssoOnly && showSsoBtn) {
                return (
                  <button
                    type="button"
                    className="btn btn-primary btn-full"
                    disabled={busy}
                    onClick={() => {
                      if (!email.trim()) {
                        setError("Enter your email address to continue with SSO.");
                        return;
                      }
                      onStartSso?.(email.trim());
                    }}
                  >
                    Continue with SSO
                  </button>
                );
              }
              if (!showPasskeyBtn && !showSsoBtn) return null;
              return (
                <>
                  <div className="auth-divider" aria-hidden="true">
                    <span>or</span>
                  </div>
                  <div className={`auth-alt-row ${showPasskeyBtn && showSsoBtn ? "two-col" : ""}`}>
                    {showPasskeyBtn && (
                      <button
                        type="button"
                        className="btn btn-full"
                        disabled={busy || !isWebAuthnSupported()}
                        title={
                          isWebAuthnSupported()
                            ? "Sign in with a FIDO2 passkey or hardware security key"
                            : "Passkey sign-in requires HTTPS (or localhost)"
                        }
                        onClick={handlePasskeySignIn}
                      >
                        <IconKey size={15} />
                        {passkeyBusy
                          ? "Touch passkey…"
                          : showSsoBtn
                            ? "Passkey"
                            : "Sign in with Passkey"}
                      </button>
                    )}
                    {showSsoBtn && (
                      <button
                        type="button"
                        className="btn btn-full"
                        disabled={busy}
                        onClick={() => {
                          if (!email.trim()) {
                            setError("Enter your email address to continue with SSO.");
                            return;
                          }
                          onStartSso?.(email.trim());
                        }}
                      >
                        {showPasskeyBtn ? "SSO" : "Continue with SSO"}
                      </button>
                    )}
                  </div>
                </>
              );
            })()}

            {passkeyPending && onCancelPasskey && !challenge && (
              <button
                type="button"
                className="btn btn-ghost btn-full"
                disabled={busy}
                onClick={() => {
                  setEmail(initialEmail);
                  setPassword("");
                  setError(null);
                  onCancelPasskey();
                }}
              >
                Cancel
              </button>
            )}

            {ssoPending && onCancelSso && !challenge && (
              <button type="button" className="btn btn-ghost btn-full" disabled={busy} onClick={() => {
                setChallenge(null);
                setTwoFactorToken("");
                setError(null);
                onCancelSso();
              }}>
                Cancel
              </button>
            )}

            {challenge && (
              <button
                type="button"
                className="btn btn-ghost btn-full"
                onClick={() => {
                  if (ssoPending) {
                    setChallenge(null);
                    setTwoFactorToken("");
                    setError(null);
                    onCancelSso?.();
                  } else {
                    setChallenge(null);
                    setTwoFactorToken("");
                    setError(null);
                  }
                }}
                disabled={busy}
              >
                {ssoPending ? "Cancel" : "Back to password"}
              </button>
            )}
          </form>
        </div>

        <div className="auth-footer">
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={onToggleTheme}
            title="Toggle color theme"
          >
            {theme === "dark" ? <IconSun size={14} /> : <IconMoon size={14} />}
            {theme === "dark" ? "Light mode" : "Dark mode"}
          </button>
        </div>
      </div>

      {showWelcome && (
        <div className="auth-welcome-pane" aria-hidden="true">
          <div className="auth-welcome-frame">
            <img
              ref={welcomeImgRef}
              key={welcomeImage}
              src={welcomeImage}
              alt=""
              decoding="async"
              className={`auth-welcome-img ${welcomeLoaded ? "is-loaded" : ""}`}
              onLoad={() => setWelcomeLoaded(true)}
              onError={() => setWelcomeFailed(true)}
            />
          </div>
        </div>
      )}
    </div>
  );
}
