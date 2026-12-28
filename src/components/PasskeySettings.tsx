import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { ApiError } from "../lib/api";
import type { WebAuthnCredentialItem } from "../lib/types";
import { isPasskeyCreationSupported } from "../lib/webauthn";
import { IconKey, IconPlus, IconShield, IconTrash } from "./Icons";

const MAX_PASSKEYS = 5;

interface PasskeySettingsProps {
  ssoOnly?: boolean;
  hasMasterPassword?: boolean;
  onListPasskeys: () => Promise<WebAuthnCredentialItem[]>;
  onEnrollPasskey: (params: {
    name: string;
    masterPassword: string;
    enablePrf: boolean;
    onStatus?: (msg: string) => void;
  }) => Promise<WebAuthnCredentialItem>;
  onEnablePasskeyPrf: (params: {
    masterPassword: string;
    onStatus?: (msg: string) => void;
  }) => Promise<void>;
  onDeletePasskey: (params: {
    credentialId: string;
    masterPassword: string;
  }) => Promise<void>;
}

type ActiveForm =
  | null
  | { kind: "add" }
  | { kind: "enablePrf"; credential: WebAuthnCredentialItem }
  | { kind: "delete"; credential: WebAuthnCredentialItem };

export function PasskeySettings({
  ssoOnly = false,
  hasMasterPassword = true,
  onListPasskeys,
  onEnrollPasskey,
  onEnablePasskeyPrf,
  onDeletePasskey,
}: PasskeySettingsProps) {
  const [credentials, setCredentials] = useState<WebAuthnCredentialItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);
  const [unavailableReason, setUnavailableReason] = useState<string | null>(null);
  const [activeForm, setActiveForm] = useState<ActiveForm>(null);
  const [name, setName] = useState("");
  const [masterPassword, setMasterPassword] = useState("");
  const [enablePrf, setEnablePrf] = useState(true);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const inFlightRef = useRef(false);
  const webAuthnReady = isPasskeyCreationSupported();

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const refresh = useCallback(async (): Promise<WebAuthnCredentialItem[] | null> => {
    if (ssoOnly) {
      setLoading(false);
      setLoadFailed(false);
      setUnavailableReason("Passkey login is disabled when SSO-only mode is enabled.");
      return null;
    }
    setLoading(true);
    setLoadFailed(false);
    setError(null);
    try {
      const list = await onListPasskeys();
      if (!mountedRef.current) return null;
      setCredentials(list);
      setUnavailableReason(null);
      return list;
    } catch (err) {
      if (!mountedRef.current) return null;
      if (err instanceof ApiError && (err.status === 404 || err.status === 405)) {
        setUnavailableReason("Passkey login requires Vaultwarden 1.38.0 or newer.");
      } else if (
        err instanceof ApiError &&
        err.status === 400 &&
        /passkey|webauthn|sso/i.test(err.message)
      ) {
        setUnavailableReason(err.message);
      } else {
        setLoadFailed(true);
        setError(err instanceof Error ? err.message : "Failed to load passkeys.");
      }
      return null;
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  }, [onListPasskeys, ssoOnly]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const closeForm = () => {
    setActiveForm(null);
    setName("");
    setMasterPassword("");
    setEnablePrf(true);
    setStatus(null);
    setError(null);
  };

  const handleAddSubmit = async (e: Event) => {
    e.preventDefault();
    if (inFlightRef.current) return;
    if (!name.trim()) {
      setError("Enter a name for this passkey.");
      return;
    }
    if (!masterPassword) {
      setError("Enter your master password to authorize passkey creation.");
      return;
    }
    inFlightRef.current = true;
    setBusy(true);
    setError(null);
    try {
      await onEnrollPasskey({
        name: name.trim(),
        masterPassword,
        enablePrf,
        onStatus: (msg) => {
          if (mountedRef.current) setStatus(msg);
        },
      });
      if (!mountedRef.current) return;
      closeForm();
      await refresh();
    } catch (err) {
      if (mountedRef.current) {
        setMasterPassword("");
        setError(err instanceof Error ? err.message : "Passkey registration failed.");
      }
    } finally {
      inFlightRef.current = false;
      if (mountedRef.current) {
        setBusy(false);
        setStatus(null);
      }
    }
  };

  const handleEnablePrfSubmit = async (e: Event) => {
    e.preventDefault();
    if (inFlightRef.current || !activeForm || activeForm.kind !== "enablePrf") return;
    if (!masterPassword) {
      setError("Enter your master password to continue.");
      return;
    }
    const targetCred = activeForm.credential;
    inFlightRef.current = true;
    setBusy(true);
    setError(null);
    try {
      await onEnablePasskeyPrf({
        masterPassword,
        onStatus: (msg) => {
          if (mountedRef.current) setStatus(msg);
        },
      });
      if (!mountedRef.current) return;
      closeForm();
      const updatedList = await refresh();
      if (mountedRef.current && updatedList) {
        const refreshedTarget = updatedList.find((c) => c.id === targetCred.id);
        if (refreshedTarget && refreshedTarget.prfStatus !== 0) {
          setError(
            `A different passkey was touched in the browser prompt, so "${targetCred.name}" is still login-only. Retry and select "${targetCred.name}" when prompted.`,
          );
        }
      }
    } catch (err) {
      if (mountedRef.current) {
        setMasterPassword("");
        setError(err instanceof Error ? err.message : "Could not enable passkey vault encryption.");
      }
    } finally {
      inFlightRef.current = false;
      if (mountedRef.current) {
        setBusy(false);
        setStatus(null);
      }
    }
  };

  const handleDeleteSubmit = async (e: Event) => {
    e.preventDefault();
    if (inFlightRef.current || !activeForm || activeForm.kind !== "delete") return;
    if (!masterPassword) {
      setError("Enter your master password to confirm deletion.");
      return;
    }
    inFlightRef.current = true;
    setBusy(true);
    setError(null);
    try {
      await onDeletePasskey({
        credentialId: activeForm.credential.id,
        masterPassword,
      });
      if (!mountedRef.current) return;
      closeForm();
      await refresh();
    } catch (err) {
      if (mountedRef.current) {
        setMasterPassword("");
        setError(err instanceof Error ? err.message : "Failed to remove passkey.");
      }
    } finally {
      inFlightRef.current = false;
      if (mountedRef.current) setBusy(false);
    }
  };

  const limitReached = credentials.length >= MAX_PASSKEYS;
  const canManage = !unavailableReason && !loadFailed && hasMasterPassword;

  return (
    <div className="card">
      <div className="card-header">
        <span>Passkeys (Passwordless Login)</span>
        <div className="detail-actions">
          {!unavailableReason && !loading && !loadFailed && (
            <span className="badge">
              {credentials.length} / {MAX_PASSKEYS}
            </span>
          )}
          {canManage && !loading && !limitReached && activeForm?.kind !== "add" && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={!webAuthnReady || busy}
              title={
                webAuthnReady
                  ? "Register a new FIDO2 passkey or hardware security key"
                  : "Passkey enrollment requires HTTPS (or localhost)"
              }
              onClick={() => {
                setError(null);
                setMasterPassword("");
                setName("");
                setEnablePrf(true);
                setActiveForm({ kind: "add" });
              }}
            >
              <IconPlus size={14} /> Add Passkey
            </button>
          )}
        </div>
      </div>

      <div className="card-body">
        {unavailableReason ? (
          <p className="muted">{unavailableReason}</p>
        ) : (
          <>
            <p className="muted">
              Sign in without typing your email or master password using a FIDO2 hardware key
              (e.g. YubiKey) or platform passkey. Keys that support WebAuthn PRF also decrypt your
              vault automatically.
            </p>

            {!hasMasterPassword && (
              <div className="alert alert-warn" role="status">
                Passkey management requires a master password to authorize changes.
              </div>
            )}

            {!webAuthnReady && (
              <div className="alert alert-warn" role="status">
                Passkey enrollment requires HTTPS (or localhost). Serve Vaultwarden behind HTTPS to
                register and sign in with passkeys.
              </div>
            )}

            {error && (
              <div className="alert alert-danger" role="alert">
                {error}
                {loadFailed && (
                  <div className="detail-actions mt-10">
                    <button type="button" className="btn btn-sm" onClick={() => void refresh()}>
                      Retry
                    </button>
                  </div>
                )}
              </div>
            )}

            {status && (
              <div className="alert" role="status">
                {status}
              </div>
            )}

            {activeForm?.kind === "add" && (
              <form className="passkey-inline-form" onSubmit={handleAddSubmit}>
                <div className="form-row">
                  <div className="field">
                    <label htmlFor="pk-name">Passkey name</label>
                    <input
                      id="pk-name"
                      className="input"
                      type="text"
                      maxLength={50}
                      autoFocus
                      placeholder="e.g. YubiKey C NFC"
                      value={name}
                      onInput={(e) => setName((e.target as HTMLInputElement).value)}
                      disabled={busy}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="pk-add-mpw">Master password</label>
                    <input
                      id="pk-add-mpw"
                      className="input"
                      type="password"
                      autoComplete="current-password"
                      placeholder="Confirm master password"
                      value={masterPassword}
                      onInput={(e) => setMasterPassword((e.target as HTMLInputElement).value)}
                      disabled={busy}
                    />
                  </div>
                </div>
                <label className="check-row">
                  <input
                    type="checkbox"
                    className="lw-checkbox"
                    checked={enablePrf}
                    onChange={(e) => setEnablePrf((e.target as HTMLInputElement).checked)}
                    disabled={busy}
                  />
                  Use for vault encryption (WebAuthn PRF — skip master password on login)
                </label>
                <div className="detail-actions">
                  <button
                    type="submit"
                    className="btn btn-primary btn-sm"
                    disabled={busy || !name.trim() || !masterPassword}
                  >
                    <IconKey size={14} /> {busy ? "Registering…" : "Register Passkey"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    disabled={busy}
                    onClick={closeForm}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}

            {activeForm?.kind === "enablePrf" && (
              <form className="passkey-inline-form" onSubmit={handleEnablePrfSubmit}>
                <div>
                  Enable WebAuthn PRF vault encryption for{" "}
                  <strong>{activeForm.credential.name}</strong>. Confirm your master password, then
                  touch <strong>{activeForm.credential.name}</strong> when prompted.
                  {credentials.length > 1 && (
                    <span>
                      {" "}
                      (The browser prompt accepts any registered passkey — make sure to choose{" "}
                      <strong>{activeForm.credential.name}</strong>, as whichever passkey you touch
                      will be updated.)
                    </span>
                  )}
                </div>
                <div className="field mt-10">
                  <label htmlFor="pk-prf-mpw">Master password</label>
                  <input
                    id="pk-prf-mpw"
                    className="input"
                    type="password"
                    autoComplete="current-password"
                    autoFocus
                    placeholder="Confirm master password"
                    value={masterPassword}
                    onInput={(e) => setMasterPassword((e.target as HTMLInputElement).value)}
                    disabled={busy}
                  />
                </div>
                <div className="detail-actions mt-10">
                  <button
                    type="submit"
                    className="btn btn-primary btn-sm"
                    disabled={busy || !masterPassword}
                  >
                    <IconShield size={14} /> {busy ? "Enabling…" : "Touch Passkey & Enable"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    disabled={busy}
                    onClick={closeForm}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}

            {activeForm?.kind === "delete" && (
              <form className="passkey-inline-form alert alert-danger" onSubmit={handleDeleteSubmit}>
                <div>
                  Remove passkey <strong>{activeForm.credential.name}</strong>? You will no longer
                  be able to sign in with it.
                </div>
                <div className="field mt-10">
                  <label htmlFor="pk-del-mpw">Master password</label>
                  <input
                    id="pk-del-mpw"
                    className="input"
                    type="password"
                    autoComplete="current-password"
                    autoFocus
                    placeholder="Confirm master password"
                    value={masterPassword}
                    onInput={(e) => setMasterPassword((e.target as HTMLInputElement).value)}
                    disabled={busy}
                  />
                </div>
                <div className="detail-actions mt-10">
                  <button
                    type="submit"
                    className="btn btn-danger btn-sm"
                    disabled={busy || !masterPassword}
                  >
                    <IconTrash size={14} /> {busy ? "Removing…" : "Remove Passkey"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    disabled={busy}
                    onClick={closeForm}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}

            {loading ? (
              <p className="muted">Loading passkeys…</p>
            ) : loadFailed ? null : credentials.length === 0 ? (
              <p className="muted">No passkeys registered yet.</p>
            ) : (
              <div className="passkey-list">
                {credentials.map((cred) => (
                  <div className="kv-row" key={cred.id}>
                    <div className="kv-left">
                      <div className="passkey-row-title">
                        <IconKey size={15} />
                        <strong>{cred.name}</strong>
                        {cred.prfStatus === 0 ? (
                          <span className="badge badge-ok">Vault unlock (PRF)</span>
                        ) : cred.prfStatus === 1 ? (
                          <span className="badge badge-warn">Login only</span>
                        ) : (
                          <span className="badge">Login only (no PRF)</span>
                        )}
                      </div>
                    </div>
                    <div className="kv-actions">
                      {cred.prfStatus === 1 && webAuthnReady && hasMasterPassword && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={() => {
                            setError(null);
                            setMasterPassword("");
                            setActiveForm({ kind: "enablePrf", credential: cred });
                          }}
                        >
                          <IconShield size={14} /> Enable Unlock
                        </button>
                      )}
                      {hasMasterPassword && (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm btn-danger"
                          title={`Remove ${cred.name}`}
                          aria-label={`Remove ${cred.name}`}
                          disabled={busy}
                          onClick={() => {
                            setError(null);
                            setMasterPassword("");
                            setActiveForm({ kind: "delete", credential: cred });
                          }}
                        >
                          <IconTrash size={14} />
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
