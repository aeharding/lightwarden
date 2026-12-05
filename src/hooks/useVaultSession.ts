import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import * as api from "../lib/api";
import {
  buildKdfConfig,
  createVaultCryptoSession,
  deriveMasterPasswordHash,
  type VaultCryptoSession,
} from "../lib/sdk";
import type { CipherView, RawSyncResponse, TwoFactorChallenge, VaultState } from "../lib/types";

export interface ActiveSession {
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
  ta.value = text;
  ta.setAttribute("readonly", "");
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand("copy");
  document.body.removeChild(ta);
  return ok;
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
  const refreshInFlightRef = useRef<Promise<string> | null>(null);
  const clipTimerRef = useRef<number | null>(null);
  const lastCopiedSecretRef = useRef<string | null>(null);
  const lockTimerRef = useRef<number | null>(null);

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
      sessionRef.current = null;
      refreshInFlightRef.current = null;
      setSession(null);
      prev?.crypto.destroy();
      clearTimers();
      onLockRef.current?.();
      if (reason) showToast(reason);
    },
    [clearTimers, showToast],
  );

  // Clean up timers and WASM crypto memory on unmount
  useEffect(() => {
    return () => {
      clearTimers();
      sessionRef.current?.crypto.destroy();
      sessionRef.current = null;
    };
  }, [clearTimers]);

  // Auto-lock inactivity timer (throttled resets avoid high-frequency mousemove churn)
  const isUnlocked = session !== null;
  useEffect(() => {
    if (!isUnlocked || autoLockMinutes <= 0) return;

    let lastReset = 0;
    const scheduleLock = (force = false) => {
      const now = Date.now();
      if (!force && now - lastReset < 1000) return;
      lastReset = now;
      if (lockTimerRef.current) window.clearTimeout(lockTimerRef.current);
      lockTimerRef.current = window.setTimeout(() => {
        lockVault("Vault locked after inactivity");
      }, autoLockMinutes * 60 * 1000);
    };

    const onActivity = () => scheduleLock(false);
    scheduleLock(true);

    const events = ["pointerdown", "keydown", "mousemove"] as const;
    events.forEach((ev) => window.addEventListener(ev, onActivity, { passive: true }));
    return () => {
      if (lockTimerRef.current) {
        window.clearTimeout(lockTimerRef.current);
        lockTimerRef.current = null;
      }
      events.forEach((ev) => window.removeEventListener(ev, onActivity));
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
        lastCopiedSecretRef.current = text;
        if (clipTimerRef.current) window.clearTimeout(clipTimerRef.current);
        clipTimerRef.current = window.setTimeout(async () => {
          try {
            const current = await navigator.clipboard?.readText?.();
            if (current === lastCopiedSecretRef.current) {
              await navigator.clipboard.writeText("");
            }
          } catch {
            // Clipboard read may be restricted when tab is unfocused
          }
          lastCopiedSecretRef.current = null;
        }, clipboardClearSeconds * 1000);
      }
    },
    [clipboardClearSeconds, showToast],
  );

  const runAuthed = useCallback(
    async <T,>(fn: (token: string) => Promise<T>): Promise<T> => {
      const active = sessionRef.current;
      if (!active) throw new Error("Vault is locked");
      try {
        return await fn(active.accessToken);
      } catch (err) {
        const latest = sessionRef.current;
        if (err instanceof api.ApiError && err.status === 401 && latest?.refreshToken) {
          if (!refreshInFlightRef.current) {
            const refreshToken = latest.refreshToken;
            refreshInFlightRef.current = api
              .refreshAccessToken(refreshToken)
              .then((refreshed) => {
                updateSession((prev) =>
                  prev
                    ? {
                        ...prev,
                        accessToken: refreshed.access_token,
                        refreshToken: refreshed.refresh_token ?? prev.refreshToken,
                      }
                    : null,
                );
                return refreshed.access_token;
              })
              .finally(() => {
                refreshInFlightRef.current = null;
              });
          }
          const freshToken = await refreshInFlightRef.current;
          return await fn(freshToken);
        }
        throw err;
      }
    },
    [updateSession],
  );

  const refreshVault = useCallback(
    async (silent = false) => {
      const active = sessionRef.current;
      if (!active) return;
      setSyncing(true);
      try {
        const rawSync = await runAuthed((tok) => api.syncVault(tok));
        const current = sessionRef.current;
        if (!current) return;
        const nextVault = await decryptSyncPayload(current.crypto, rawSync);
        updateSession((prev) => (prev ? { ...prev, vault: nextVault } : null));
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

  const authenticate = useCallback(
    async (params: AuthParams): Promise<TwoFactorChallenge | null> => {
      const pre = await api.prelogin(params.email);
      const kdf = buildKdfConfig(pre);
      const passwordHash = await deriveMasterPasswordHash(params.password, params.email, kdf);
      const loginRes = await api.loginWithPassword({
        email: params.email,
        passwordHash,
        twoFactorToken: params.twoFactorToken,
        twoFactorProvider: params.twoFactorProvider,
      });

      if (loginRes.kind === "twoFactor") {
        return loginRes.challenge;
      }

      const token = loginRes.token;
      const rawSync = await api.syncVault(token.access_token);

      const tokenKdf = buildKdfConfig({
        kdf: token.Kdf ?? pre.kdf,
        kdfIterations: token.KdfIterations ?? pre.kdfIterations,
        kdfMemory: token.KdfMemory ?? pre.kdfMemory,
        kdfParallelism: token.KdfParallelism ?? pre.kdfParallelism,
      });

      const cryptoSession = await createVaultCryptoSession({
        userId: rawSync.profile.id,
        email: rawSync.profile.email || params.email,
        password: params.password,
        kdf: tokenKdf,
        encryptedUserKey: rawSync.profile.key || token.Key,
        encryptedPrivateKey: rawSync.profile.privateKey ?? token.PrivateKey ?? null,
      });

      const vault = await decryptSyncPayload(cryptoSession, rawSync);
      sessionRef.current?.crypto.destroy();
      const nextSession: ActiveSession = {
        accessToken: token.access_token,
        refreshToken: token.refresh_token,
        crypto: cryptoSession,
        vault,
      };
      sessionRef.current = nextSession;
      setSession(nextSession);
      onUnlockedRef.current?.(vault);
      return null;
    },
    [],
  );

  const saveCipher = useCallback(
    async (view: CipherView, isNew: boolean): Promise<string | undefined> => {
      const active = sessionRef.current;
      if (!active) return undefined;
      const { cipher: encrypted, encryptedFor } = await active.crypto.encryptCipher(view);
      if (isNew) {
        const created = await runAuthed((tok) => api.createCipher(tok, encrypted, encryptedFor));
        await refreshVault(true);
        showToast(`Created "${view.name}"`);
        return typeof created?.id === "string" ? created.id : undefined;
      }
      if (view.id) {
        const originalRaw = active.vault.rawCiphersById.get(view.id);
        await runAuthed((tok) => api.updateCipher(tok, view.id!, encrypted, encryptedFor, originalRaw));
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
      try {
        const updated: CipherView = { ...structuredClone(cipher), favorite: !cipher.favorite };
        await saveCipher(updated, false);
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed to update favorite");
      }
    },
    [saveCipher, showToast],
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
          const encrypted = await active.crypto.encryptAttachment(
            cipher,
            normalized,
            file.name,
            plainBytes,
          );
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
        copy.set(plainBytes);
        const blob = new Blob([copy.buffer], { type: "application/octet-stream" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = attachment.fileName || "attachment";
        a.click();
        window.setTimeout(() => URL.revokeObjectURL(url), 1500);
        showToast(`Downloaded "${attachment.fileName || "attachment"}"`);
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

  return {
    session,
    syncing,
    authenticate,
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
  };
}
