import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import * as api from "../lib/api";
import { sanitizeFilename } from "../lib/export";
import {
  clearRememberedTwoFactorToken,
  loadPersistentDeviceId,
  loadRememberedTwoFactorToken,
  savePersistentDeviceId,
  saveRememberedTwoFactorToken,
} from "../lib/prefs";
import {
  buildKdfConfig,
  createVaultCryptoSession,
  deriveMasterPasswordHash,
  getPasskeyPrfSalt,
  unwrapUserKeyWithPrf,
  type VaultCryptoSession,
} from "../lib/sdk";
import { runPasskeyLoginAssertion, runPasskeyRegistration } from "../lib/webauthn";
import type {
  CipherView,
  PreloginResponse,
  RawSyncResponse,
  TokenResponse,
  TwoFactorChallenge,
  VaultState,
  WebAuthnCredentialItem,
} from "../lib/types";

export interface ActiveSession {
  readonly sessionId: number;
  accessToken: string;
  refreshToken?: string;
  crypto: VaultCryptoSession;
  vault: VaultState;
}

export type NavFilter =
  | { kind: "all" }
  | { kind: "favorites" }
  | { kind: "type"; type: number }
  | { kind: "folder"; folderId: string }
  | { kind: "trash" }
  | { kind: "health" }
  | { kind: "generator" }
  | { kind: "settings" };

export interface VaultCounts {
  all: number;
  fav: number;
  trash: number;
  byType: Map<number, number>;
  byFolder: Map<string, number>;
}

export function cipherSubtitle(c: CipherView): string {
  if (c.type === 1) return c.login?.username || c.login?.uris?.[0]?.uri || "";
  if (c.type === 3) {
    const last4 = c.card?.number ? `•••• ${c.card.number.slice(-4)}` : "";
    return [c.card?.brand, last4].filter(Boolean).join(" ") || c.card?.cardholderName || "";
  }
  if (c.type === 4) {
    return [c.identity?.firstName, c.identity?.lastName].filter(Boolean).join(" ") || c.identity?.email || "";
  }
  if (c.type === 5) return c.sshKey?.fingerprint || "SSH Key";
  return c.notes?.split("\n")[0]?.slice(0, 60) || "";
}

export function filterCiphers(ciphers: readonly CipherView[], nav: NavFilter, search: string): CipherView[] {
  let list = nav.kind === "trash"
    ? ciphers.filter((c) => Boolean(c.deletedDate))
    : ciphers.filter((c) => !c.deletedDate);

  if (nav.kind === "favorites") list = list.filter((c) => c.favorite);
  else if (nav.kind === "type") list = list.filter((c) => c.type === nav.type);
  else if (nav.kind === "folder") list = list.filter((c) => c.folderId === nav.folderId);

  const q = search.trim().toLowerCase();
  if (!q) return list;

  return list.filter((c) => {
    const hay = [
      c.name,
      c.notes,
      c.login?.username,
      ...(c.login?.uris ?? []).map((u) => u.uri),
      c.card?.cardholderName,
      c.card?.brand,
      c.identity?.firstName,
      c.identity?.lastName,
      c.identity?.email,
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    return hay.includes(q);
  });
}

export function computeVaultCounts(ciphers: readonly CipherView[]): VaultCounts {
  const byType = new Map<number, number>();
  const byFolder = new Map<string, number>();
  let all = 0;
  let fav = 0;
  let trash = 0;
  for (const c of ciphers) {
    if (c.deletedDate) {
      trash++;
      continue;
    }
    all++;
    if (c.favorite) fav++;
    byType.set(c.type, (byType.get(c.type) ?? 0) + 1);
    if (c.folderId) byFolder.set(c.folderId, (byFolder.get(c.folderId) ?? 0) + 1);
  }
  return { all, fav, trash, byType, byFolder };
}

export interface AuthParams {
  email: string;
  password: string;
  twoFactorToken?: string;
  twoFactorProvider?: number;
  rememberDevice?: boolean;
}

export interface PasskeyPendingUnlock {
  email: string;
  token: TokenResponse;
  rawSync: RawSyncResponse;
  expiresAt: number;
  notice?: string;
}

export type PasskeyAuthResult =
  | { kind: "unlocked" }
  | { kind: "needsMasterPassword"; pending: PasskeyPendingUnlock };

function resolveKdfAndSalt(
  token: TokenResponse,
  rawSync: RawSyncResponse,
  fallbackPre?: PreloginResponse,
) {
  const syncDec = rawSync.userDecryption;
  const tokDec = token.UserDecryptionOptions;
  const mpUnlock =
    syncDec?.masterPasswordUnlock ??
    syncDec?.MasterPasswordUnlock ??
    tokDec?.masterPasswordUnlock ??
    tokDec?.MasterPasswordUnlock ??
    null;
  const mpKdf = mpUnlock?.kdf ?? mpUnlock?.Kdf ?? null;
  const kdfType = token.Kdf ?? mpKdf?.kdfType ?? mpKdf?.KdfType ?? fallbackPre?.kdf;
  const kdfIterations =
    token.KdfIterations ?? mpKdf?.iterations ?? mpKdf?.Iterations ?? fallbackPre?.kdfIterations;
  const kdfMemory =
    token.KdfMemory ?? mpKdf?.memory ?? mpKdf?.Memory ?? fallbackPre?.kdfMemory ?? null;
  const kdfParallelism =
    token.KdfParallelism ??
    mpKdf?.parallelism ??
    mpKdf?.Parallelism ??
    fallbackPre?.kdfParallelism ??
    null;

  const hasExplicitKdf = kdfType !== undefined && kdfIterations !== undefined;
  const kdf = buildKdfConfig({
    kdf: kdfType ?? 0,
    kdfIterations: kdfIterations ?? 600000,
    kdfMemory,
    kdfParallelism,
  });
  const masterPasswordSalt = mpUnlock?.salt ?? mpUnlock?.Salt ?? null;
  const encryptedUserKey =
    rawSync.profile.key ||
    mpUnlock?.masterKeyWrappedUserKey ||
    mpUnlock?.MasterKeyWrappedUserKey ||
    mpUnlock?.masterKeyEncryptedUserKey ||
    mpUnlock?.MasterKeyEncryptedUserKey ||
    token.Key ||
    "";
  const hasMasterPassword =
    (syncDec?.hasMasterPassword ??
      syncDec?.HasMasterPassword ??
      tokDec?.hasMasterPassword ??
      tokDec?.HasMasterPassword) !== false && Boolean(encryptedUserKey);
  const v2UpgradeToken =
    syncDec?.v2UpgradeToken ??
    syncDec?.V2UpgradeToken ??
    tokDec?.v2UpgradeToken ??
    tokDec?.V2UpgradeToken ??
    null;

  return {
    kdf,
    hasExplicitKdf,
    masterPasswordSalt,
    encryptedUserKey,
    hasMasterPassword,
    v2UpgradeToken,
  };
}

export interface UseVaultSessionOptions {
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  showToast: (msg: string) => void;
  onLock?: () => void;
  onUnlocked?: (vault: VaultState) => void;
}

async function decryptSyncPayload(
  crypto: VaultCryptoSession,
  rawSync: RawSyncResponse,
): Promise<VaultState> {
  const orgKeys = new Map<string, string>();
  for (const org of rawSync.profile.organizations ?? []) {
    if (org.id && org.key) {
      orgKeys.set(org.id, org.key);
    }
  }
  if (orgKeys.size > 0) {
    try {
      await crypto.initOrgCrypto(orgKeys);
    } catch {
      // Personal vault still decrypts even if an org key fails
    }
  }

  const rawCiphers = rawSync.ciphers ?? [];
  const rawCiphersById = new Map<string, Record<string, unknown>>();
  const sdkCiphers = rawCiphers.map((rc) => {
    if (typeof rc.id === "string") rawCiphersById.set(rc.id, rc);
    return api.normalizeRawCipherForSdk(rc);
  });

  const { successes, failures } = await crypto.decryptCiphers(sdkCiphers);
  successes.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));

  const sdkFolders = (rawSync.folders ?? []).map(api.normalizeRawFolderForSdk);
  const folders = crypto.decryptFolders(sdkFolders);
  folders.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));

  return {
    profile: rawSync.profile,
    ciphers: successes,
    rawCiphersById,
    failedCiphers: failures,
    folders,
    lastSyncedAt: new Date(),
  };
}

function copyViaExecCommand(text: string): boolean {
  const ta = document.createElement("textarea");
  ta.className = "sr-only";
  ta.value = text;
  ta.setAttribute("readonly", "");
  document.body.appendChild(ta);
  try {
    ta.select();
    return document.execCommand("copy");
  } finally {
    ta.value = "";
    ta.remove();
  }
}

export function useVaultSession({
  autoLockMinutes,
  clipboardClearSeconds,
  showToast,
  onLock,
  onUnlocked,
}: UseVaultSessionOptions) {
  const [session, setSession] = useState<ActiveSession | null>(null);
  const [syncing, setSyncing] = useState(false);

  const sessionRef = useRef<ActiveSession | null>(null);
  const nextSessionIdRef = useRef(0);
  const authEpochRef = useRef(0);
  const refreshInFlightRef = useRef<{ sessionId: number; promise: Promise<string> } | null>(null);
  const clipTimerRef = useRef<number | null>(null);
  const lastCopiedSecretRef = useRef<string | null>(null);
  const copyGenRef = useRef(0);
  const pendingClipClearRef = useRef<string | null>(null);
  const lockTimerRef = useRef<number | null>(null);
  const lastActivityAtRef = useRef<number>(Date.now());

  const onLockRef = useRef(onLock);
  onLockRef.current = onLock;
  const onUnlockedRef = useRef(onUnlocked);
  onUnlockedRef.current = onUnlocked;

  const updateSession = useCallback(
    (updater: ActiveSession | null | ((prev: ActiveSession | null) => ActiveSession | null)) => {
      const next = typeof updater === "function" ? updater(sessionRef.current) : updater;
      sessionRef.current = next;
      setSession(next);
    },
    [],
  );

  const attemptClipboardClear = useCallback(async (expectedSecret: string): Promise<boolean> => {
    try {
      if (navigator.clipboard?.readText && navigator.clipboard?.writeText) {
        const current = await navigator.clipboard.readText();
        if (current === expectedSecret) {
          await navigator.clipboard.writeText("");
        }
        return true;
      }
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText("");
        return true;
      }
    } catch {
      // Document may be unfocused or readText restricted (Safari/Firefox)
    }
    return false;
  }, []);

  const clearTimers = useCallback(() => {
    if (clipTimerRef.current) {
      window.clearTimeout(clipTimerRef.current);
      clipTimerRef.current = null;
    }
    if (lockTimerRef.current) {
      window.clearTimeout(lockTimerRef.current);
      lockTimerRef.current = null;
    }
    lastCopiedSecretRef.current = null;
  }, []);

  const lockVault = useCallback(
    (reason?: string) => {
      const prev = sessionRef.current;
      const secretToClear = lastCopiedSecretRef.current ?? pendingClipClearRef.current;
      authEpochRef.current += 1;
      sessionRef.current = null;
      refreshInFlightRef.current = null;
      copyGenRef.current += 1;
      setSession(null);
      prev?.crypto.destroy();
      clearTimers();
      if (secretToClear) {
        pendingClipClearRef.current = null;
        void attemptClipboardClear(secretToClear);
      }
      onLockRef.current?.();
      if (reason) showToast(reason);
    },
    [attemptClipboardClear, clearTimers, showToast],
  );

  // Clean up timers, WASM crypto memory, in-flight auths, and BFCache state on unmount or pagehide
  useEffect(() => {
    const onPageHide = () => {
      authEpochRef.current += 1;
      if (sessionRef.current) {
        lockVault();
      } else {
        onLockRef.current?.();
      }
    };
    window.addEventListener("pagehide", onPageHide);
    return () => {
      window.removeEventListener("pagehide", onPageHide);
      authEpochRef.current += 1;
      clearTimers();
      sessionRef.current?.crypto.destroy();
      sessionRef.current = null;
    };
  }, [clearTimers, lockVault]);

  // Retry any pending clipboard auto-clear when the tab regains focus
  useEffect(() => {
    const retryClear = () => {
      const pending = pendingClipClearRef.current;
      if (!pending || document.hidden) return;
      void attemptClipboardClear(pending).then((done) => {
        if (done && pendingClipClearRef.current === pending) {
          pendingClipClearRef.current = null;
        }
      });
    };
    window.addEventListener("focus", retryClear);
    document.addEventListener("visibilitychange", retryClear);
    return () => {
      window.removeEventListener("focus", retryClear);
      document.removeEventListener("visibilitychange", retryClear);
    };
  }, [attemptClipboardClear]);

  // Wall-clock-enforced auto-lock inactivity timer (survives laptop sleep & frozen tabs)
  const isUnlocked = session !== null;
  useEffect(() => {
    if (!isUnlocked || autoLockMinutes <= 0) return;

    const autoLockMs = autoLockMinutes * 60 * 1000;
    lastActivityAtRef.current = Date.now();
    let lastSchedule = 0;

    const scheduleLock = (force = false) => {
      const now = Date.now();
      if (!force && now - lastActivityAtRef.current >= autoLockMs) {
        lockVault("Vault locked after inactivity");
        return;
      }
      lastActivityAtRef.current = now;
      if (!force && now - lastSchedule < 1000) return;
      lastSchedule = now;
      if (lockTimerRef.current) window.clearTimeout(lockTimerRef.current);
      lockTimerRef.current = window.setTimeout(() => {
        if (Date.now() - lastActivityAtRef.current >= autoLockMs - 250) {
          lockVault("Vault locked after inactivity");
        } else {
          scheduleLock(true);
        }
      }, autoLockMs);
    };

    const checkElapsed = () => {
      if (Date.now() - lastActivityAtRef.current >= autoLockMs) {
        lockVault("Vault locked after inactivity");
      }
    };

    const onActivity = () => scheduleLock(false);
    const onVisibility = () => {
      if (!document.hidden) checkElapsed();
    };
    scheduleLock(true);

    const events = ["pointerdown", "keydown", "mousemove"] as const;
    events.forEach((ev) => window.addEventListener(ev, onActivity, { passive: true }));
    window.addEventListener("focus", checkElapsed);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      if (lockTimerRef.current) {
        window.clearTimeout(lockTimerRef.current);
        lockTimerRef.current = null;
      }
      events.forEach((ev) => window.removeEventListener(ev, onActivity));
      window.removeEventListener("focus", checkElapsed);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [isUnlocked, autoLockMinutes, lockVault]);

  const copyToClipboard = useCallback(
    async (text: string, label: string, sensitive = false) => {
      let copied = false;
      if (navigator.clipboard?.writeText) {
        try {
          await navigator.clipboard.writeText(text);
          copied = true;
        } catch {
          // Fall back to execCommand on non-HTTPS or restricted contexts
        }
      }
      if (!copied) {
        try {
          copied = copyViaExecCommand(text);
        } catch {
          copied = false;
        }
      }

      if (!copied) {
        showToast("Clipboard permission denied");
        return;
      }

      showToast(
        sensitive && clipboardClearSeconds > 0
          ? `${label} copied (clears in ${clipboardClearSeconds}s)`
          : `${label} copied`,
      );

      if (sensitive && clipboardClearSeconds > 0) {
        const gen = ++copyGenRef.current;
        const expectedSecret = text;
        lastCopiedSecretRef.current = expectedSecret;
        pendingClipClearRef.current = null;
        if (clipTimerRef.current) window.clearTimeout(clipTimerRef.current);
        clipTimerRef.current = window.setTimeout(async () => {
          if (copyGenRef.current !== gen) return;
          const cleared = await attemptClipboardClear(expectedSecret);
          if (copyGenRef.current !== gen) return;
          if (!cleared) {
            pendingClipClearRef.current = expectedSecret;
          }
          if (lastCopiedSecretRef.current === expectedSecret) {
            lastCopiedSecretRef.current = null;
          }
        }, clipboardClearSeconds * 1000);
      }
    },
    [attemptClipboardClear, clipboardClearSeconds, showToast],
  );

  const runAuthed = useCallback(
    async <T,>(fn: (token: string) => Promise<T>): Promise<T> => {
      const startingSession = sessionRef.current;
      if (!startingSession) throw new Error("Vault is locked");
      const startingSessionId = startingSession.sessionId;
      const attemptedToken = startingSession.accessToken;
      try {
        return await fn(attemptedToken);
      } catch (err) {
        if (!(err instanceof api.ApiError) || err.status !== 401) {
          throw err;
        }
        const current = sessionRef.current;
        if (!current || current.sessionId !== startingSessionId) {
          throw new Error("Vault is locked");
        }
        // Another concurrent request already rotated the access token for this same session
        if (current.accessToken !== attemptedToken) {
          return await fn(current.accessToken);
        }
        if (!current.refreshToken) {
          lockVault("Session expired — please sign in again");
          throw new Error("Session expired — please sign in again");
        }
        if (!refreshInFlightRef.current || refreshInFlightRef.current.sessionId !== startingSessionId) {
          const refreshToken = current.refreshToken;
          let entry: { sessionId: number; promise: Promise<string> };
          const promise = api
            .refreshAccessToken(refreshToken)
            .then((refreshed) => {
              if (sessionRef.current?.sessionId !== startingSessionId) {
                throw new Error("Vault is locked");
              }
              updateSession((prev) =>
                prev && prev.sessionId === startingSessionId
                  ? {
                      ...prev,
                      accessToken: refreshed.access_token,
                      refreshToken: refreshed.refresh_token ?? prev.refreshToken,
                    }
                  : prev,
              );
              return refreshed.access_token;
            })
            .catch((refreshErr) => {
              if (sessionRef.current?.sessionId === startingSessionId) {
                lockVault("Session expired — please sign in again");
              }
              throw refreshErr;
            })
            .finally(() => {
              if (refreshInFlightRef.current === entry) {
                refreshInFlightRef.current = null;
              }
            });
          entry = { sessionId: startingSessionId, promise };
          refreshInFlightRef.current = entry;
        }
        const freshToken = await refreshInFlightRef.current.promise;
        if (sessionRef.current?.sessionId !== startingSessionId) {
          throw new Error("Vault is locked");
        }
        return await fn(freshToken);
      }
    },
    [lockVault, updateSession],
  );

  const refreshVault = useCallback(
    async (silent = false) => {
      const active = sessionRef.current;
      if (!active) return;
      const activeSessionId = active.sessionId;
      setSyncing(true);
      try {
        const rawSync = await runAuthed((tok) => api.syncVault(tok));
        const current = sessionRef.current;
        if (!current || current.sessionId !== activeSessionId) return;
        const nextVault = await decryptSyncPayload(current.crypto, rawSync);
        if (sessionRef.current?.sessionId !== activeSessionId) return;
        updateSession((prev) =>
          prev && prev.sessionId === activeSessionId ? { ...prev, vault: nextVault } : prev,
        );
        if (!silent) showToast("Vault synced");
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Sync failed");
      } finally {
        setSyncing(false);
      }
    },
    [runAuthed, updateSession, showToast],
  );

  const requestEmail2fa = useCallback(async (email: string, password: string) => {
    const pre = await api.prelogin(email);
    const kdf = buildKdfConfig(pre);
    const masterPasswordHash = await deriveMasterPasswordHash(password, email, kdf);
    await api.sendTwoFactorEmail({ email, masterPasswordHash });
  }, []);

  const commitUnlockedSession = useCallback(
    (epoch: number, token: TokenResponse, cryptoSession: VaultCryptoSession, vault: VaultState) => {
      if (authEpochRef.current !== epoch) {
        cryptoSession.destroy();
        throw new Error("Sign-in cancelled.");
      }
      sessionRef.current?.crypto.destroy();
      refreshInFlightRef.current = null;
      const nextSession: ActiveSession = {
        sessionId: ++nextSessionIdRef.current,
        accessToken: token.access_token,
        refreshToken: token.refresh_token,
        crypto: cryptoSession,
        vault,
      };
      sessionRef.current = nextSession;
      setSession(nextSession);
      onUnlockedRef.current?.(vault);
    },
    [],
  );

  const authenticate = useCallback(
    async (params: AuthParams): Promise<TwoFactorChallenge | null> => {
      const epoch = ++authEpochRef.current;
      const pre = await api.prelogin(params.email);
      const kdf = buildKdfConfig(pre);
      const passwordHash = await deriveMasterPasswordHash(params.password, params.email, kdf);
      const deviceId = api.getDeviceIdentifier(loadPersistentDeviceId());

      // Automatically use Vaultwarden's 30-day TwoFactorToken (provider = 5) if previously remembered
      let effectiveProvider = params.twoFactorProvider;
      let effectiveToken = params.twoFactorToken;
      let usedRememberedToken = false;
      if (effectiveToken === undefined && effectiveProvider === undefined) {
        const saved2fa = loadRememberedTwoFactorToken(params.email);
        if (saved2fa) {
          effectiveProvider = 5;
          effectiveToken = saved2fa;
          usedRememberedToken = true;
        }
      }

      const loginRes = await api.loginWithPassword({
        email: params.email,
        passwordHash,
        twoFactorToken: effectiveToken,
        twoFactorProvider: effectiveProvider,
        twoFactorRemember: usedRememberedToken ? false : Boolean(params.rememberDevice),
        deviceIdentifier: deviceId,
      });

      if (loginRes.kind === "twoFactor") {
        if (usedRememberedToken) {
          // Stored 30-day 2FA remember token expired or was revoked — clear & prompt cleanly
          clearRememberedTwoFactorToken(params.email);
          return { ...loginRes.challenge, errorDescription: undefined };
        }
        return loginRes.challenge;
      }

      const token = loginRes.token;
      if (params.rememberDevice && token.TwoFactorToken) {
        savePersistentDeviceId(deviceId);
        saveRememberedTwoFactorToken(params.email, token.TwoFactorToken);
      }
      const rawSync = await api.syncVault(token.access_token);
      const {
        kdf: tokenKdf,
        masterPasswordSalt,
        encryptedUserKey,
        hasMasterPassword,
        v2UpgradeToken,
      } = resolveKdfAndSalt(token, rawSync, pre);

      const cryptoSession = await createVaultCryptoSession({
        userId: rawSync.profile.id,
        email: rawSync.profile.email || params.email,
        masterPasswordSalt,
        hasMasterPassword,
        password: params.password,
        kdf: tokenKdf,
        encryptedUserKey,
        encryptedPrivateKey: rawSync.profile.privateKey ?? token.PrivateKey ?? null,
        accountKeys: rawSync.profile.accountKeys ?? token.AccountKeys ?? null,
        v2UpgradeToken,
      });

      let vault: VaultState;
      try {
        vault = await decryptSyncPayload(cryptoSession, rawSync);
      } catch (err) {
        cryptoSession.destroy();
        throw err;
      }
      commitUnlockedSession(epoch, token, cryptoSession, vault);
      return null;
    },
    [commitUnlockedSession],
  );

  const authenticateWithSso = useCallback(async (params: {
    email: string;
    password: string;
    code: string;
    codeVerifier: string;
    redirectUri: string;
    twoFactorToken?: string;
    twoFactorProvider?: number;
    rememberDevice?: boolean;
  }): Promise<TwoFactorChallenge | null> => {
    const epoch = ++authEpochRef.current;
    const deviceId = api.getDeviceIdentifier(loadPersistentDeviceId());
    let effectiveTwoFactorToken = params.twoFactorToken;
    let effectiveTwoFactorProvider = params.twoFactorProvider;
    let usedRememberedToken = false;
    if (effectiveTwoFactorToken === undefined && effectiveTwoFactorProvider === undefined) {
      const saved2fa = loadRememberedTwoFactorToken(params.email);
      if (saved2fa) {
        effectiveTwoFactorToken = saved2fa;
        effectiveTwoFactorProvider = 5;
        usedRememberedToken = true;
      }
    }
    const loginRes = await api.loginWithSsoCode({
      email: params.email,
      code: params.code,
      codeVerifier: params.codeVerifier,
      redirectUri: params.redirectUri,
      twoFactorToken: effectiveTwoFactorToken,
      twoFactorProvider: effectiveTwoFactorProvider,
      twoFactorRemember: usedRememberedToken ? false : Boolean(params.rememberDevice),
      deviceIdentifier: deviceId,
    });
    if (loginRes.kind === "twoFactor") {
      if (usedRememberedToken) {
        clearRememberedTwoFactorToken(params.email);
        return { ...loginRes.challenge, errorDescription: undefined };
      }
      return loginRes.challenge;
    }
    const token = loginRes.token;
    if (params.rememberDevice && token.TwoFactorToken) {
      savePersistentDeviceId(deviceId);
      saveRememberedTwoFactorToken(params.email, token.TwoFactorToken);
    }
    const rawSync = await api.syncVault(token.access_token);
    const pre = await api.prelogin(params.email);
    const {
      kdf: tokenKdf,
      masterPasswordSalt,
      encryptedUserKey,
      hasMasterPassword,
      v2UpgradeToken,
    } = resolveKdfAndSalt(token, rawSync, pre);
    const cryptoSession = await createVaultCryptoSession({
      userId: rawSync.profile.id,
      email: rawSync.profile.email || params.email,
      masterPasswordSalt,
      hasMasterPassword,
      password: params.password,
      kdf: tokenKdf,
      encryptedUserKey,
      encryptedPrivateKey: rawSync.profile.privateKey ?? token.PrivateKey ?? null,
      accountKeys: rawSync.profile.accountKeys ?? token.AccountKeys ?? null,
      v2UpgradeToken,
    });
    let vault: VaultState;
    try {
      vault = await decryptSyncPayload(cryptoSession, rawSync);
    } catch (err) {
      cryptoSession.destroy();
      throw err;
    }
    commitUnlockedSession(epoch, token, cryptoSession, vault);
    return null;
  }, [commitUnlockedSession]);

  const authenticateWithPasskey = useCallback(async (): Promise<PasskeyAuthResult> => {
    const epoch = ++authEpochRef.current;
    const assertionOpts = await api.getWebAuthnLoginAssertionOptions();
    const prfSalt = await getPasskeyPrfSalt();
    const { deviceResponse, prfOutput } = await runPasskeyLoginAssertion(
      assertionOpts.options,
      prfSalt,
    );

    try {
      const deviceId = api.getDeviceIdentifier(loadPersistentDeviceId());
      const token = await api.loginWithPasskey({
        token: assertionOpts.token,
        deviceResponse,
        deviceIdentifier: deviceId,
      });
      if (authEpochRef.current !== epoch) {
        throw new Error("Sign-in cancelled.");
      }
      const rawSync = await api.syncVault(token.access_token);
      let resolved = resolveKdfAndSalt(token, rawSync);
      if (!resolved.hasExplicitKdf && rawSync.profile.email) {
        try {
          const pre = await api.prelogin(rawSync.profile.email);
          resolved = resolveKdfAndSalt(token, rawSync, pre);
        } catch {
          // Fall back to resolved defaults if prelogin is unavailable
        }
      }

      const prfOption =
        token.UserDecryptionOptions?.WebAuthnPrfOption ??
        token.UserDecryptionOptions?.webAuthnPrfOption ??
        null;
      const encPriv = prfOption?.EncryptedPrivateKey ?? prfOption?.encryptedPrivateKey;
      const encUser = prfOption?.EncryptedUserKey ?? prfOption?.encryptedUserKey;

      let prfFailureNotice: string | undefined;
      if (prfOutput && encPriv && encUser) {
        try {
          const decryptedUserKeyB64 = await unwrapUserKeyWithPrf({
            prfOutput,
            encryptedPrivateKey: encPriv,
            encryptedUserKey: encUser,
          });
          const cryptoSession = await createVaultCryptoSession({
            userId: rawSync.profile.id,
            email: rawSync.profile.email,
            masterPasswordSalt: resolved.masterPasswordSalt,
            hasMasterPassword: resolved.hasMasterPassword,
            decryptedUserKeyB64,
            kdf: resolved.kdf,
            encryptedUserKey: resolved.encryptedUserKey,
            encryptedPrivateKey: rawSync.profile.privateKey ?? token.PrivateKey ?? null,
            accountKeys: rawSync.profile.accountKeys ?? token.AccountKeys ?? null,
            v2UpgradeToken: resolved.v2UpgradeToken,
          });
          let vault: VaultState;
          try {
            vault = await decryptSyncPayload(cryptoSession, rawSync);
          } catch (err) {
            cryptoSession.destroy();
            throw err;
          }
          commitUnlockedSession(epoch, token, cryptoSession, vault);
          return { kind: "unlocked" };
        } catch (err) {
          if (authEpochRef.current !== epoch) throw err;
          prfFailureNotice =
            "Passkey verified, but vault encryption key could not be unwrapped — enter your master password to unlock.";
        }
      }

      if (authEpochRef.current !== epoch) {
        throw new Error("Sign-in cancelled.");
      }
      const ttlMs = Math.min(
        (autoLockMinutes > 0 ? autoLockMinutes : 5) * 60_000,
        5 * 60_000,
        Math.max(30, token.expires_in || 300) * 1000,
      );
      return {
        kind: "needsMasterPassword",
        pending: {
          email: rawSync.profile.email,
          token,
          rawSync,
          expiresAt: Date.now() + ttlMs,
          notice: prfFailureNotice,
        },
      };
    } finally {
      prfOutput?.fill(0);
    }
  }, [autoLockMinutes, commitUnlockedSession]);

  const completePasskeyUnlock = useCallback(
    async (pending: PasskeyPendingUnlock, password: string): Promise<void> => {
      if (Date.now() >= pending.expiresAt) {
        throw new Error("Passkey session expired — please sign in again.");
      }
      const epoch = ++authEpochRef.current;
      const { token, rawSync } = pending;
      let resolved = resolveKdfAndSalt(token, rawSync);
      if (!resolved.hasExplicitKdf && rawSync.profile.email) {
        try {
          const pre = await api.prelogin(rawSync.profile.email);
          resolved = resolveKdfAndSalt(token, rawSync, pre);
        } catch {
          // Use resolved defaults
        }
      }
      const cryptoSession = await createVaultCryptoSession({
        userId: rawSync.profile.id,
        email: rawSync.profile.email,
        masterPasswordSalt: resolved.masterPasswordSalt,
        hasMasterPassword: resolved.hasMasterPassword,
        password,
        kdf: resolved.kdf,
        encryptedUserKey: resolved.encryptedUserKey,
        encryptedPrivateKey: rawSync.profile.privateKey ?? token.PrivateKey ?? null,
        accountKeys: rawSync.profile.accountKeys ?? token.AccountKeys ?? null,
        v2UpgradeToken: resolved.v2UpgradeToken,
      });
      let vault: VaultState;
      try {
        vault = await decryptSyncPayload(cryptoSession, rawSync);
      } catch (err) {
        cryptoSession.destroy();
        throw err;
      }
      commitUnlockedSession(epoch, token, cryptoSession, vault);
    },
    [commitUnlockedSession],
  );

  const saveCipher = useCallback(
    async (view: CipherView, isNew: boolean): Promise<string | undefined> => {
      const active = sessionRef.current;
      if (!active) return undefined;
      const { cipher: encrypted, encryptedFor, encryptedByKeyId } =
        await active.crypto.encryptCipher(view);
      if (isNew) {
        const created = await runAuthed((tok) =>
          api.createCipher(tok, encrypted, encryptedFor, "", encryptedByKeyId),
        );
        await refreshVault(true);
        showToast(`Created "${view.name}"`);
        return typeof created?.id === "string" ? created.id : undefined;
      }
      if (view.id) {
        const originalRaw = active.vault.rawCiphersById.get(view.id);
        await runAuthed((tok) =>
          api.updateCipher(tok, view.id!, encrypted, encryptedFor, originalRaw, "", encryptedByKeyId),
        );
        await refreshVault(true);
        showToast(`Saved "${view.name}"`);
        return view.id;
      }
      return undefined;
    },
    [runAuthed, refreshVault, showToast],
  );

  const toggleFavorite = useCallback(
    async (cipher: CipherView) => {
      if (!cipher.id) return;
      try {
        await runAuthed((tok) =>
          api.updateCipherPartial(tok, cipher.id!, {
            folderId: cipher.folderId ?? null,
            favorite: !cipher.favorite,
          }),
        );
        await refreshVault(true);
        showToast(cipher.favorite ? "Removed from Favorites" : "Added to Favorites");
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to update favorite");
      }
    },
    [runAuthed, refreshVault, showToast],
  );

  const trashCipher = useCallback(
    async (cipher: CipherView): Promise<boolean> => {
      if (!cipher.id) return false;
      try {
        await runAuthed((tok) => api.softDeleteCipher(tok, cipher.id!));
        await refreshVault(true);
        showToast(`Moved "${cipher.name}" to Trash`);
        return true;
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to move to Trash");
        return false;
      }
    },
    [runAuthed, refreshVault, showToast],
  );

  const restoreCipher = useCallback(
    async (cipher: CipherView) => {
      if (!cipher.id) return;
      try {
        await runAuthed((tok) => api.restoreCipher(tok, cipher.id!));
        await refreshVault(true);
        showToast(`Restored "${cipher.name}"`);
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to restore item");
      }
    },
    [runAuthed, refreshVault, showToast],
  );

  const permanentDeleteCipher = useCallback(
    async (cipher: CipherView): Promise<boolean> => {
      if (!cipher.id) return false;
      if (!window.confirm(`Permanently delete "${cipher.name}"? This cannot be undone.`)) {
        return false;
      }
      try {
        await runAuthed((tok) => api.permanentDeleteCipher(tok, cipher.id!));
        await refreshVault(true);
        showToast(`Deleted "${cipher.name}"`);
        return true;
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to delete item");
        return false;
      }
    },
    [runAuthed, refreshVault, showToast],
  );

  const bulkMoveCiphers = useCallback(
    async (ids: string[], folderId: string | null) => {
      if (ids.length === 0) return;
      try {
        await runAuthed((tok) => api.bulkMoveCiphers(tok, ids, folderId));
        await refreshVault(true);
        showToast(`Moved ${ids.length} item(s)`);
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to move items");
      }
    },
    [runAuthed, refreshVault, showToast],
  );

  const bulkTrashCiphers = useCallback(
    async (ids: string[]) => {
      if (ids.length === 0) return;
      try {
        await runAuthed((tok) => api.bulkSoftDeleteCiphers(tok, ids));
        await refreshVault(true);
        showToast(`Moved ${ids.length} item(s) to Trash`);
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to trash items");
      }
    },
    [runAuthed, refreshVault, showToast],
  );

  const bulkRestoreCiphers = useCallback(
    async (ids: string[]) => {
      if (ids.length === 0) return;
      try {
        await runAuthed((tok) => api.bulkRestoreCiphers(tok, ids));
        await refreshVault(true);
        showToast(`Restored ${ids.length} item(s)`);
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to restore items");
      }
    },
    [runAuthed, refreshVault, showToast],
  );

  const createFolder = useCallback(
    async (name: string): Promise<boolean> => {
      const active = sessionRef.current;
      const trimmed = name.trim();
      if (!active || !trimmed) return false;
      try {
        const encFolder = active.crypto.encryptFolder({
          id: undefined,
          name: trimmed,
          revisionDate: new Date().toISOString(),
        });
        await runAuthed((tok) => api.createFolder(tok, encFolder.name));
        await refreshVault(true);
        showToast("Folder created");
        return true;
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to create folder");
        return false;
      }
    },
    [runAuthed, refreshVault, showToast],
  );

  const renameFolder = useCallback(
    async (id: string, name: string): Promise<boolean> => {
      const active = sessionRef.current;
      const trimmed = name.trim();
      if (!active || !trimmed) return false;
      try {
        const encFolder = active.crypto.encryptFolder({
          id,
          name: trimmed,
          revisionDate: new Date().toISOString(),
        });
        await runAuthed((tok) => api.updateFolder(tok, id, encFolder.name));
        await refreshVault(true);
        showToast(`Renamed folder to "${trimmed}"`);
        return true;
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to rename folder");
        return false;
      }
    },
    [runAuthed, refreshVault, showToast],
  );

  const deleteFolder = useCallback(
    async (id: string, name: string): Promise<boolean> => {
      if (!window.confirm(`Delete folder "${name}"? Items inside will stay in your vault.`)) {
        return false;
      }
      try {
        await runAuthed((tok) => api.deleteFolder(tok, id));
        await refreshVault(true);
        showToast(`Deleted folder "${name}"`);
        return true;
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to delete folder");
        return false;
      }
    },
    [runAuthed, refreshVault, showToast],
  );

  const uploadAttachments = useCallback(
    async (cipher: CipherView, files: File[]): Promise<boolean> => {
      const active = sessionRef.current;
      if (!active || !cipher.id || files.length === 0) return false;
      try {
        const raw = active.vault.rawCiphersById.get(cipher.id);
        const normalized = raw ? api.normalizeRawCipherForSdk(raw) : undefined;
        for (const file of files) {
          const plainBytes = new Uint8Array(await file.arrayBuffer());
          let encrypted: Awaited<ReturnType<VaultCryptoSession["encryptAttachment"]>>;
          try {
            encrypted = await active.crypto.encryptAttachment(
              cipher,
              normalized,
              sanitizeFilename(file.name),
              plainBytes,
            );
          } finally {
            plainBytes.fill(0);
          }
          await runAuthed((tok) => api.uploadAttachment(tok, cipher.id!, encrypted));
        }
        await refreshVault(true);
        showToast(
          files.length === 1
            ? `Attached "${files[0].name}"`
            : `Attached ${files.length} files`,
        );
        return true;
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to upload attachment");
        return false;
      }
    },
    [runAuthed, refreshVault, showToast],
  );

  const downloadAttachment = useCallback(
    async (
      cipher: CipherView,
      attachment: NonNullable<CipherView["attachments"]>[number],
    ): Promise<void> => {
      const active = sessionRef.current;
      if (!active || !cipher.id || !attachment.id) return;
      try {
        const raw = active.vault.rawCiphersById.get(cipher.id);
        if (!raw) throw new Error("Raw cipher not found");
        const normalized = api.normalizeRawCipherForSdk(raw);
        const encryptedBytes = await runAuthed((tok) =>
          api.downloadAttachmentBytes(tok, cipher.id!, attachment.id!, attachment.url),
        );
        const plainBytes = active.crypto.decryptAttachment(normalized, attachment, encryptedBytes);
        const copy = new Uint8Array(plainBytes.byteLength);
        let blob: Blob;
        try {
          copy.set(plainBytes);
          blob = new Blob([copy.buffer], { type: "application/octet-stream" });
        } finally {
          plainBytes.fill(0);
          copy.fill(0);
        }
        const safeName = sanitizeFilename(attachment.fileName);
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = safeName;
        a.click();
        window.setTimeout(() => URL.revokeObjectURL(url), 1500);
        showToast(`Downloaded "${safeName}"`);
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to download attachment");
      }
    },
    [runAuthed, showToast],
  );

  const deleteAttachments = useCallback(
    async (
      cipher: CipherView,
      attachments: Array<NonNullable<CipherView["attachments"]>[number]>,
    ): Promise<boolean> => {
      const targets = attachments.filter((a) => Boolean(a.id));
      if (!cipher.id || targets.length === 0) return false;
      const msg =
        targets.length === 1
          ? `Delete attachment "${targets[0].fileName || "this file"}"? This cannot be undone.`
          : `Delete ${targets.length} attachments? This cannot be undone.`;
      if (!window.confirm(msg)) return false;
      try {
        for (const att of targets) {
          await runAuthed((tok) => api.deleteAttachment(tok, cipher.id!, att.id!));
        }
        await refreshVault(true);
        showToast(
          targets.length === 1
            ? `Deleted "${targets[0].fileName || "attachment"}"`
            : `Deleted ${targets.length} attachments`,
        );
        return true;
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to delete attachment");
        return false;
      }
    },
    [runAuthed, refreshVault, showToast],
  );

  const listPasskeys = useCallback(async (): Promise<WebAuthnCredentialItem[]> => {
    return runAuthed((tok) => api.listWebAuthnCredentials(tok));
  }, [runAuthed]);

  const enrollPasskey = useCallback(
    async (params: {
      name: string;
      masterPassword: string;
      enablePrf: boolean;
      onStatus?: (msg: string) => void;
    }): Promise<WebAuthnCredentialItem> => {
      const active = sessionRef.current;
      if (!active) throw new Error("Vault is locked");
      const activeSessionId = active.sessionId;
      const trimmedName = params.name.trim();
      if (!trimmedName || trimmedName.length > 50) {
        throw new Error("Passkey name must be 1 to 50 characters.");
      }
      if (!active.crypto.hasMasterPassword) {
        throw new Error("This account does not have a master password configured.");
      }
      if (!active.crypto.verifyMasterPassword(params.masterPassword)) {
        throw new Error("Incorrect master password.");
      }
      params.onStatus?.("Verifying master password…");
      const mpHash = await active.crypto.deriveMasterPasswordHash(params.masterPassword);
      if (sessionRef.current?.sessionId !== activeSessionId) throw new Error("Vault is locked");
      const opts = await runAuthed((tok) => api.getWebAuthnAttestationOptions(tok, mpHash));
      const prfSalt = await getPasskeyPrfSalt();
      const reg = await runPasskeyRegistration(
        opts.options,
        prfSalt,
        params.enablePrf,
        params.onStatus,
      );
      let prfKeySet:
        | { encryptedUserKey: string; encryptedPublicKey: string; encryptedPrivateKey: string }
        | undefined;
      try {
        if (params.enablePrf && reg.supportsPrf && reg.prfOutput) {
          params.onStatus?.("Wrapping vault encryption key with passkey PRF…");
          const current = sessionRef.current;
          if (!current || current.sessionId !== activeSessionId) throw new Error("Vault is locked");
          prfKeySet = await current.crypto.createPasskeyPrfKeySet(reg.prfOutput);
        }
      } finally {
        reg.prfOutput?.fill(0);
      }

      if (sessionRef.current?.sessionId !== activeSessionId) throw new Error("Vault is locked");
      params.onStatus?.("Saving passkey to Vaultwarden…");
      const saved = await runAuthed((tok) =>
        api.createWebAuthnCredential(tok, {
          name: trimmedName,
          token: opts.token,
          deviceResponse: reg.deviceResponse,
          supportsPrf: reg.supportsPrf,
          ...(prfKeySet
            ? {
                encryptedUserKey: prfKeySet.encryptedUserKey,
                encryptedPublicKey: prfKeySet.encryptedPublicKey,
                encryptedPrivateKey: prfKeySet.encryptedPrivateKey,
              }
            : {}),
        }),
      );
      showToast(
        prfKeySet
          ? `Passkey "${saved.name}" added with vault unlock`
          : reg.prfFollowUpSkipped
            ? `Passkey "${saved.name}" saved — click Enable Unlock to finish vault encryption`
            : `Passkey "${saved.name}" added (login only)`,
      );
      return saved;
    },
    [runAuthed, showToast],
  );

  const enablePasskeyPrf = useCallback(
    async (params: {
      masterPassword: string;
      onStatus?: (msg: string) => void;
    }): Promise<void> => {
      const active = sessionRef.current;
      if (!active) throw new Error("Vault is locked");
      const activeSessionId = active.sessionId;
      if (!active.crypto.hasMasterPassword) {
        throw new Error("This account does not have a master password configured.");
      }
      if (!active.crypto.verifyMasterPassword(params.masterPassword)) {
        throw new Error("Incorrect master password.");
      }
      params.onStatus?.("Requesting passkey verification challenge…");
      const mpHash = await active.crypto.deriveMasterPasswordHash(params.masterPassword);
      if (sessionRef.current?.sessionId !== activeSessionId) throw new Error("Vault is locked");
      const opts = await runAuthed((tok) => api.getWebAuthnUpdateAssertionOptions(tok, mpHash));
      const prfSalt = await getPasskeyPrfSalt();
      params.onStatus?.("Touch your passkey / security key to enable vault encryption…");
      const { deviceResponse, prfOutput } = await runPasskeyLoginAssertion(opts.options, prfSalt);
      try {
        if (!prfOutput) {
          throw new Error(
            "This passkey or browser did not return a WebAuthn PRF secret. Vault encryption could not be enabled.",
          );
        }
        const current = sessionRef.current;
        if (!current || current.sessionId !== activeSessionId) throw new Error("Vault is locked");
        params.onStatus?.("Wrapping vault encryption key with passkey PRF…");
        const keySet = await current.crypto.createPasskeyPrfKeySet(prfOutput);
        if (sessionRef.current?.sessionId !== activeSessionId) throw new Error("Vault is locked");
        await runAuthed((tok) =>
          api.enableWebAuthnCredentialEncryption(tok, {
            token: opts.token,
            deviceResponse,
            ...keySet,
          }),
        );
        showToast("Enabled passkey vault unlock (PRF)");
      } finally {
        prfOutput?.fill(0);
      }
    },
    [runAuthed, showToast],
  );

  const deletePasskey = useCallback(
    async (params: { credentialId: string; masterPassword: string }): Promise<void> => {
      const active = sessionRef.current;
      if (!active) throw new Error("Vault is locked");
      const activeSessionId = active.sessionId;
      if (!active.crypto.hasMasterPassword) {
        throw new Error("This account does not have a master password configured.");
      }
      if (!active.crypto.verifyMasterPassword(params.masterPassword)) {
        throw new Error("Incorrect master password.");
      }
      const mpHash = await active.crypto.deriveMasterPasswordHash(params.masterPassword);
      if (sessionRef.current?.sessionId !== activeSessionId) throw new Error("Vault is locked");
      await runAuthed((tok) =>
        api.deleteWebAuthnCredential(tok, params.credentialId, mpHash),
      );
      showToast("Passkey removed");
    },
    [runAuthed, showToast],
  );

  return {
    session,
    syncing,
    authenticate,
    authenticateWithSso,
    authenticateWithPasskey,
    completePasskeyUnlock,
    requestEmail2fa,
    refreshVault,
    lockVault,
    runAuthed,
    copyToClipboard,
    saveCipher,
    toggleFavorite,
    trashCipher,
    restoreCipher,
    permanentDeleteCipher,
    bulkMoveCiphers,
    bulkTrashCiphers,
    bulkRestoreCiphers,
    createFolder,
    renameFolder,
    deleteFolder,
    uploadAttachments,
    downloadAttachment,
    deleteAttachments,
    listPasskeys,
    enrollPasskey,
    enablePasskeyPrf,
    deletePasskey,
  };
}
