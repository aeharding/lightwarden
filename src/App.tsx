import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { CipherDetail } from "./components/CipherDetail";
import { CipherEditorModal } from "./components/CipherEditorModal";
import { CommandPalette } from "./components/CommandPalette";
import { ExportView } from "./components/ExportView";
import { FeatherVaultLogo } from "./components/FeatherVaultLogo";
import { FolderModal } from "./components/FolderModal";
import { GeneratorView } from "./components/GeneratorView";
import { HealthView } from "./components/HealthView";
import {
  IconCard, IconCheck, IconCopy, IconDownload, IconEdit, IconFolder, IconKey,
  IconLayers, IconLock, IconMoon, IconNote, IconPlus, IconRefresh,
  IconRestore, IconSearch, IconShield, IconSparkles, IconStar, IconSun,
  IconTerminal, IconTrash, IconUser, IconX,
} from "./components/Icons";
import { LoginView } from "./components/LoginView";
import { SsoBridge, isSsoBridgeLocation, type WebSsoResult } from "./components/SsoBridge";
import { applyRangeToggle, useKeyboardNav } from "./hooks/useKeyboardNav";
import {
  cipherSubtitle, computeVaultCounts, filterCiphers, useVaultSession,
  type NavFilter, type PasskeyPendingUnlock, type VaultCounts,
} from "./hooks/useVaultSession";
import { getCipherAvatar } from "./lib/avatar";
import {
  applyDocumentPrefs,
  clearRememberedTwoFactorToken,
  loadRememberedEmail,
  loadRememberedTwoFactorToken,
  mergePrefs,
  resolveEffectiveTheme,
  saveRememberedEmail,
  type GeneratorPrefs,
  type PartialPrefs,
} from "./lib/prefs";
import type { CipherView, VaultState } from "./lib/types";

const PRIMARY_NAV: ReadonlyArray<{ kind: "all" | "favorites" | "trash"; label: string; Icon: typeof IconLayers; count: (c: VaultCounts) => number }> = [
  { kind: "all", label: "All Items", Icon: IconLayers, count: (c) => c.all },
  { kind: "favorites", label: "Favorites", Icon: IconStar, count: (c) => c.fav },
  { kind: "trash", label: "Trash", Icon: IconTrash, count: (c) => c.trash },
];

const CIPHER_TYPES = [
  { type: 1, label: "Logins", Icon: IconKey },
  { type: 3, label: "Cards", Icon: IconCard },
  { type: 4, label: "Identities", Icon: IconUser },
  { type: 2, label: "Secure Notes", Icon: IconNote },
  { type: 5, label: "SSH Keys", Icon: IconTerminal },
] as const;

const TOOL_NAV = [
  { kind: "health", label: "Vault Health", Icon: IconShield },
  { kind: "generator", label: "Generator", Icon: IconSparkles },
  { kind: "settings", label: "Settings & Export", Icon: IconDownload },
] as const;

export function App({
  initialInstanceConfig = {},
  serverSsoEnabled = false,
}: {
  initialInstanceConfig?: PartialPrefs;
  serverSsoEnabled?: boolean;
}) {
  const [ssoPending, setSsoPending] = useState<WebSsoResult | null>(null);
  const [passkeyPending, setPasskeyPending] = useState<PasskeyPendingUnlock | null>(null);
  const [onSsoBridgeRoute, setOnSsoBridgeRoute] = useState(isSsoBridgeLocation);
  useEffect(() => {
    const updateSsoRoute = () => setOnSsoBridgeRoute(isSsoBridgeLocation());
    window.addEventListener("hashchange", updateSsoRoute);
    return () => window.removeEventListener("hashchange", updateSsoRoute);
  }, []);
  const [instanceDefaults] = useState<PartialPrefs>(initialInstanceConfig);
  const [previewOverrides, setPreviewOverrides] = useState<PartialPrefs>({});
  const [previewWelcomeImage, setPreviewWelcomeImage] = useState<string | null>(null);
  const [remember2faTick, setRemember2faTick] = useState(0);
  const [systemTick, setSystemTick] = useState(0);
  const [nav, setNav] = useState<NavFilter>({ kind: "all" });
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [checkedIds, setCheckedIds] = useState<Set<string>>(() => new Set());
  const [bulkFolderId, setBulkFolderId] = useState("");
  const [editorState, setEditorState] = useState<{ open: boolean; cipher: CipherView | null }>({ open: false, cipher: null });
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [folderModal, setFolderModal] = useState<
    | { mode: "create" }
    | { mode: "rename"; id: string; name: string }
    | null
  >(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const searchRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const detailPaneRef = useRef<HTMLElement>(null);
  const toastTimerRef = useRef<number | null>(null);
  const lastCheckedIdRef = useRef<string | null>(null);

  const prefs = useMemo(
    () => mergePrefs(instanceDefaults, previewOverrides),
    [instanceDefaults, previewOverrides],
  );
  const effectiveTheme = useMemo(
    () => resolveEffectiveTheme(prefs.theme),
    [prefs.theme, systemTick],
  );

  useEffect(() => {
    const mq = window.matchMedia?.("(prefers-color-scheme: light)");
    const onChange = () => setSystemTick((n) => n + 1);
    mq?.addEventListener?.("change", onChange);
    return () => {
      mq?.removeEventListener?.("change", onChange);
    };
  }, []);

  useEffect(() => {
    applyDocumentPrefs(prefs, effectiveTheme);
  }, [effectiveTheme, prefs]);

  const updatePrefs = useCallback((patch: PartialPrefs) => {
    setPreviewOverrides((prev) => ({
      ...prev,
      ...patch,
      ...(patch.generator
        ? { generator: { ...(prev.generator ?? {}), ...patch.generator } }
        : {}),
    }));
    if (patch.rememberEmail === false) {
      saveRememberedEmail(null);
    }
  }, []);

  const updateGeneratorPrefs = useCallback(
    (patch: Partial<GeneratorPrefs>) => updatePrefs({ generator: patch }),
    [updatePrefs],
  );

  const resetPrefs = useCallback(() => {
    setPreviewOverrides({});
    setPreviewWelcomeImage(null);
    showToast("Preview reset to instance config");
  }, []);

  useEffect(() => () => {
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
  }, []);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToast(null), 2600);
  }, []);

  const resetUiOnLock = useCallback(() => {
    setPasskeyPending(null);
    setSsoPending(null);
    setSelectedId(null);
    setCheckedIds(new Set());
    setSearch("");
    setNav({ kind: "all" });
    setEditorState({ open: false, cipher: null });
    setPaletteOpen(false);
    setFolderModal(null);
    setMobileMenuOpen(false);
  }, []);

  // Expire pending non-PRF passkey sessions automatically (wall-clock enforced)
  useEffect(() => {
    if (!passkeyPending) return;
    const expireIfDue = () => {
      if (Date.now() >= passkeyPending.expiresAt) {
        setPasskeyPending(null);
        showToast("Passkey session expired — please sign in again");
      }
    };
    const remaining = Math.max(0, passkeyPending.expiresAt - Date.now());
    const timer = window.setTimeout(expireIfDue, remaining);
    const onVis = () => {
      if (!document.hidden) expireIfDue();
    };
    window.addEventListener("focus", expireIfDue);
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", expireIfDue);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [passkeyPending, showToast]);

  const handleUnlocked = useCallback(
    (vaultState: VaultState) => {
      setSelectedId(vaultState.ciphers.find((c) => !c.deletedDate)?.id ?? null);
      if (prefs.rememberEmail && vaultState.profile.email) {
        saveRememberedEmail(vaultState.profile.email);
      }
    },
    [prefs.rememberEmail],
  );

  const vault = useVaultSession({
    autoLockMinutes: prefs.autoLockMinutes,
    clipboardClearSeconds: prefs.clipboardClearSeconds,
    showToast,
    onLock: resetUiOnLock,
    onUnlocked: handleUnlocked,
  });

  const { session, syncing, lockVault, refreshVault, copyToClipboard } = vault;

  const toggleTheme = useCallback(
    () => updatePrefs({ theme: effectiveTheme === "dark" ? "light" : "dark" }),
    [effectiveTheme, updatePrefs],
  );
  const handleLockNow = useCallback(() => lockVault("Vault locked"), [lockVault]);
  const handleTogglePalette = useCallback(() => setPaletteOpen((v) => !v), []);

  const selectNav = useCallback((next: NavFilter) => {
    setNav(next);
    setCheckedIds((prev) => (prev.size > 0 ? new Set() : prev));
    lastCheckedIdRef.current = null;
    setMobileMenuOpen(false);
  }, []);

  const filteredCiphers = useMemo(
    () => (session ? filterCiphers(session.vault.ciphers, nav, search) : []),
    [session, nav, search],
  );

  const filteredIds = useMemo(
    () => filteredCiphers.map((c) => c.id).filter((id): id is string => Boolean(id)),
    [filteredCiphers],
  );

  const counts = useMemo(
    () => computeVaultCounts(session ? session.vault.ciphers : []),
    [session],
  );

  const selectedCipher = useMemo(
    () => session?.vault.ciphers.find((c) => c.id === selectedId) ?? null,
    [session, selectedId],
  );

  const isToolView = nav.kind === "health" || nav.kind === "generator" || nav.kind === "settings";

  // Bitwarden browser extension hand-off and Lightwarden web SSO use this callback route.
  // Keep the selected item scrolled into view whenever selectedId changes (e.g. via Cmd/Ctrl+K or Vault Health)
  useEffect(() => {
    if (!selectedId || isToolView) return;
    const raf = requestAnimationFrame(() => {
      const container = listRef.current;
      if (!container) return;
      const rows = container.querySelectorAll<HTMLElement>("[data-cipher-id]");
      for (const row of rows) {
        if (row.dataset.cipherId === selectedId) {
          row.scrollIntoView({ block: "nearest", behavior: "smooth" });
          break;
        }
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [selectedId, isToolView, filteredIds.length]);

  useKeyboardNav({
    enabled: Boolean(session),
    modalOpen: paletteOpen || editorState.open || folderModal !== null,
    listVisible: !isToolView,
    cipherIds: filteredIds,
    selectedId,
    searchRef,
    listRef,
    onTogglePalette: handleTogglePalette,
    onLockVault: handleLockNow,
    onSelectCipher: setSelectedId,
    onEditItem: () => {
      if (
        selectedCipher &&
        !selectedCipher.deletedDate &&
        selectedCipher.edit &&
        selectedCipher.viewPassword !== false &&
        selectedCipher.reprompt !== 1
      ) {
        setEditorState({ open: true, cipher: selectedCipher });
      }
    },
    onNewItem: () => setEditorState({ open: true, cipher: null }),
    onCopyPassword: () => {
      if (
        selectedCipher?.login?.password &&
        selectedCipher.viewPassword !== false &&
        selectedCipher.reprompt !== 1
      ) {
        copyToClipboard(selectedCipher.login.password, `${selectedCipher.name} password`, true);
      }
    },
    onCopyUsername: () => {
      if (selectedCipher?.login?.username) {
        copyToClipboard(selectedCipher.login.username, `${selectedCipher.name} username`, false);
      }
    },
    onCopyTotp: () => {
      if (
        selectedCipher?.login?.totp &&
        selectedCipher.viewPassword !== false &&
        selectedCipher.reprompt !== 1 &&
        session
      ) {
        try {
          const { code } = session.crypto.generateTotp(selectedCipher.login.totp);
          copyToClipboard(code, `${selectedCipher.name} TOTP code`, true);
        } catch {
          showToast("Invalid TOTP secret");
        }
      }
    },
    onToggleFavorite: () => {
      if (selectedCipher && !selectedCipher.deletedDate) {
        void vault.toggleFavorite(selectedCipher);
      }
    },
    onRestoreItem: () => {
      if (selectedCipher?.deletedDate) {
        void vault.restoreCipher(selectedCipher);
      }
    },
  });

  useEffect(() => {
    detailPaneRef.current?.scrollTo({ top: 0 });
  }, [selectedId, nav.kind]);

  const handleSaveCipher = useCallback(async (view: CipherView, isNew: boolean) => {
    const savedId = await vault.saveCipher(view, isNew);
    if (isNew && savedId) setSelectedId(savedId);
  }, [vault.saveCipher]);

  const handleTrash = useCallback(async (cipher: CipherView) => {
    if (await vault.trashCipher(cipher)) setSelectedId(null);
  }, [vault.trashCipher]);

  const handlePermanentDelete = useCallback(async (cipher: CipherView) => {
    if (await vault.permanentDeleteCipher(cipher)) setSelectedId(null);
  }, [vault.permanentDeleteCipher]);

  const toggleCheck = useCallback((id: string, shiftKey = false) => {
    setCheckedIds((prev) =>
      applyRangeToggle(filteredIds, prev, lastCheckedIdRef.current, id, shiftKey),
    );
    lastCheckedIdRef.current = id;
  }, [filteredIds]);

  const handleBulkMove = useCallback(async () => {
    const ids = [...checkedIds];
    if (ids.length === 0) return;
    await vault.bulkMoveCiphers(ids, bulkFolderId || null);
    setCheckedIds(new Set());
  }, [checkedIds, bulkFolderId, vault.bulkMoveCiphers]);

  const handleBulkTrashOrRestore = useCallback(async () => {
    const ids = [...checkedIds];
    if (ids.length === 0) return;
    if (nav.kind === "trash") await vault.bulkRestoreCiphers(ids);
    else await vault.bulkTrashCiphers(ids);
    setCheckedIds(new Set());
  }, [checkedIds, nav.kind, vault.bulkRestoreCiphers, vault.bulkTrashCiphers]);

  const handleSubmitFolderModal = useCallback(async (name: string) => {
    if (!folderModal) return;
    if (folderModal.mode === "create") {
      await vault.createFolder(name);
    } else {
      await vault.renameFolder(folderModal.id, name);
    }
  }, [folderModal, vault.createFolder, vault.renameFolder]);

  const handleDeleteFolder = useCallback(async (id: string, name: string) => {
    if (await vault.deleteFolder(id, name)) {
      setNav((prev) => (prev.kind === "folder" && prev.folderId === id ? { kind: "all" } : prev));
    }
  }, [vault.deleteFolder]);

  const handleOpenCipher = useCallback((id: string) => {
    setNav({ kind: "all" });
    setSearch("");
    setSelectedId(id);
  }, []);

  const handleEditCipher = useCallback((cipher: CipherView) => setEditorState({ open: true, cipher }), []);
  const handleCloseEditor = useCallback(() => setEditorState({ open: false, cipher: null }), []);
  const handleClosePalette = useCallback(() => setPaletteOpen(false), []);
  const handleOpenTool = useCallback((v: "generator" | "health" | "settings") => setNav({ kind: v }), []);
  const handleCopyPassword = useCallback((c: CipherView) => {
    if (c.login?.password) copyToClipboard(c.login.password, `${c.name} password`, true);
  }, [copyToClipboard]);

  const handleCopyUsername = useCallback((c: CipherView) => {
    if (c.login?.username) copyToClipboard(c.login.username, `${c.name} username`, false);
  }, [copyToClipboard]);

  const handleCopyTotp = useCallback((c: CipherView) => {
    if (!session || !c.login?.totp) return;
    try {
      const { code } = session.crypto.generateTotp(c.login.totp);
      copyToClipboard(code, `${c.name} TOTP code`, true);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Invalid TOTP secret");
    }
  }, [session, copyToClipboard, showToast]);

  const handleCopySshPublicKey = useCallback((c: CipherView) => {
    if (c.sshKey?.publicKey) copyToClipboard(c.sshKey.publicKey, `${c.name} public key`, false);
  }, [copyToClipboard]);

  if (onSsoBridgeRoute) {
    return (
      <SsoBridge
        onWebCode={(result) => {
          setPasskeyPending(null);
          setSsoPending(result);
          setOnSsoBridgeRoute(false);
        }}
        onCancel={() => {
          setPasskeyPending(null);
          setSsoPending(null);
          setOnSsoBridgeRoute(false);
        }}
      />
    );
  }

  if (!session) {
    return (
      <>
        <LoginView
          instanceName={prefs.instanceName}
          welcomeImage={previewWelcomeImage ?? prefs.welcomeImage}
          initialEmail={ssoPending?.email ?? (prefs.rememberEmail ? loadRememberedEmail() : "")}
          ssoPending={ssoPending ? { code: ssoPending.code, codeVerifier: ssoPending.codeVerifier, redirectUri: ssoPending.redirectUri } : undefined}
          ssoOnly={prefs.ssoOnly}
          onStartSso={
            serverSsoEnabled || prefs.ssoOnly
              ? (email) => {
                  setPasskeyPending(null);
                  window.location.hash = `/sso?email=${encodeURIComponent(email)}`;
                }
              : undefined
          }
          onCancelSso={() => setSsoPending(null)}
          onAuthenticateSso={async (params) => {
            try {
              const result = await vault.authenticateWithSso(params);
              if (!result) setSsoPending(null);
              return result;
            } catch (err) {
              // One-time OIDC authorization codes cannot be reused after a failed token exchange or decryption.
              setSsoPending(null);
              throw err;
            }
          }}
          passkeyPending={passkeyPending}
          onPasskeyLogin={async () => {
            const result = await vault.authenticateWithPasskey();
            if (result.kind === "needsMasterPassword") {
              setPasskeyPending(result.pending);
            } else {
              setPasskeyPending(null);
            }
            return result;
          }}
          onCompletePasskeyUnlock={async (pending, password) => {
            await vault.completePasskeyUnlock(pending, password);
            setPasskeyPending(null);
          }}
          onCancelPasskey={() => setPasskeyPending(null)}
          theme={effectiveTheme}
          onToggleTheme={toggleTheme}
          onAuthenticate={async (params) => {
            setPasskeyPending(null);
            return vault.authenticate(params);
          }}
          onRequestEmail2fa={vault.requestEmail2fa}
        />
        {toast && <div className="toast">{toast}</div>}
      </>
    );
  }

  return (
    <>
      <div className="mobile-bar">
        <button type="button" className="btn btn-sm" onClick={() => setMobileMenuOpen((v) => !v)}>
          <IconLayers size={14} /> Menu
        </button>
        <div className="brand-lockup">
          <FeatherVaultLogo size={24} />
          <span className="brand-name">{prefs.instanceName}</span>
        </div>
        <button type="button" className="btn btn-sm" onClick={handleLockNow}><IconLock size={13} /></button>
      </div>

      <div className={`workspace ${isToolView ? "workspace-wide" : ""}`}>
        <aside className={`sidebar ${mobileMenuOpen ? "mobile-open" : ""}`}>
          <div className="sidebar-brand">
            <div className="brand-lockup">
              <FeatherVaultLogo size={28} />
              <span className="brand-name">{prefs.instanceName}</span>
            </div>
            <div className="detail-actions">
              <button type="button" className="btn btn-icon btn-ghost" title="Sync vault" onClick={() => refreshVault(false)} disabled={syncing}>
                <IconRefresh size={16} />
              </button>
              <button type="button" className="btn btn-icon btn-ghost" title="Toggle theme" onClick={toggleTheme}>
                {effectiveTheme === "dark" ? <IconSun size={16} /> : <IconMoon size={16} />}
              </button>
              {mobileMenuOpen && (
                <button type="button" className="btn btn-icon btn-ghost" onClick={() => setMobileMenuOpen(false)}>
                  <IconX size={14} />
                </button>
              )}
            </div>
          </div>

          <div className="sidebar-scroll">
            <div className="nav-group">
              {PRIMARY_NAV.map(({ kind, label, Icon, count }) => (
                <button key={kind} type="button" className={`nav-item ${nav.kind === kind ? "active" : ""}`} onClick={() => selectNav({ kind })}>
                  <span className="nav-item-left"><Icon /> <span className="nav-item-label">{label}</span></span>
                  <span className="nav-count">{count(counts)}</span>
                </button>
              ))}
            </div>

            <div className="nav-group">
              <div className="nav-heading">Types</div>
              {CIPHER_TYPES.map(({ type, label, Icon }) => (
                <button key={type} type="button" className={`nav-item ${nav.kind === "type" && nav.type === type ? "active" : ""}`} onClick={() => selectNav({ kind: "type", type })}>
                  <span className="nav-item-left"><Icon /> <span className="nav-item-label">{label}</span></span>
                  <span className="nav-count">{counts.byType.get(type) ?? 0}</span>
                </button>
              ))}
            </div>

            <div className="nav-group">
              <div className="nav-heading">
                <span>Folders</span>
                <button
                  type="button"
                  className="btn btn-icon btn-ghost btn-sm"
                  title="New folder"
                  aria-label="New folder"
                  onClick={() => setFolderModal({ mode: "create" })}
                >
                  <IconPlus size={14} />
                </button>
              </div>
              {session.vault.folders.map((f) => (
                <div className="folder-row" key={f.id ?? f.name}>
                  <button type="button" className={`nav-item ${nav.kind === "folder" && nav.folderId === f.id ? "active" : ""}`} onClick={() => f.id && selectNav({ kind: "folder", folderId: f.id })}>
                    <span className="nav-item-left"><IconFolder /> <span className="nav-item-label">{f.name}</span></span>
                    <span className="nav-count">{f.id ? counts.byFolder.get(f.id) ?? 0 : 0}</span>
                  </button>
                  {f.id && (
                    <div className="folder-actions">
                      <button
                        type="button"
                        className="btn btn-icon btn-ghost btn-sm"
                        title={`Rename ${f.name}`}
                        aria-label={`Rename ${f.name}`}
                        onClick={() => setFolderModal({ mode: "rename", id: f.id!, name: f.name })}
                      >
                        <IconEdit size={16} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-icon btn-ghost btn-sm folder-del"
                        title={`Delete ${f.name}`}
                        aria-label={`Delete ${f.name}`}
                        onClick={() => handleDeleteFolder(f.id!, f.name)}
                      >
                        <IconX size={16} />
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>

            <div className="nav-group">
              <div className="nav-heading">Tools</div>
              {TOOL_NAV.map(({ kind, label, Icon }) => (
                <button key={kind} type="button" className={`nav-item ${nav.kind === kind ? "active" : ""}`} onClick={() => selectNav({ kind })}>
                  <span className="nav-item-left"><Icon /> <span className="nav-item-label">{label}</span></span>
                </button>
              ))}
            </div>
          </div>

          <div className="sidebar-footer">
            <div className="user-chip">
              <span className="user-email" title={session.vault.profile.email}>{session.vault.profile.email}</span>
              <button type="button" className="btn btn-ghost btn-sm" title="Lock Vault (⌘⇧L)" onClick={handleLockNow}>
                <IconLock size={13} /> Lock
              </button>
            </div>
          </div>
        </aside>

        {!isToolView && (
          <section className="list-pane">
            <div className="list-header">
              <div className="search-wrap">
                <span className="search-icon"><IconSearch /></span>
                <input
                  ref={searchRef}
                  className="search-input"
                  placeholder="Search vault…"
                  value={search}
                  onInput={(e) => setSearch((e.target as HTMLInputElement).value)}
                />
                <span className="kbd-hint">⌘K</span>
              </div>
              <div className="list-toolbar">
                {checkedIds.size > 0 ? (
                  <>
                    <span>{checkedIds.size} selected</span>
                    <div className="bulk-actions">
                      {nav.kind !== "trash" && (
                        <>
                          <select className="select select-compact" aria-label="Target folder" value={bulkFolderId} onChange={(e) => setBulkFolderId((e.target as HTMLSelectElement).value)}>
                            <option value="">No Folder</option>
                            {session.vault.folders.map((f) => <option key={f.id} value={f.id ?? ""}>{f.name}</option>)}
                          </select>
                          <button type="button" className="btn btn-sm" onClick={handleBulkMove}>Move</button>
                        </>
                      )}
                      <button type="button" className="btn btn-sm btn-danger" onClick={handleBulkTrashOrRestore}>
                        {nav.kind === "trash" ? <><IconRestore size={12} /> Restore</> : <><IconTrash size={12} /> Trash</>}
                      </button>
                      <button type="button" className="btn btn-ghost btn-icon btn-sm" title="Clear selection" onClick={() => setCheckedIds(new Set())}>
                        <IconX size={12} />
                      </button>
                    </div>
                  </>
                ) : (
                  <>
                    <span>{filteredCiphers.length} item{filteredCiphers.length === 1 ? "" : "s"}</span>
                    <button type="button" className="btn btn-primary btn-sm" title="New item (N)" onClick={() => setEditorState({ open: true, cipher: null })}>
                      <IconPlus size={15} /> <span><span className="mnemonic">N</span>ew</span>
                    </button>
                  </>
                )}
              </div>
            </div>

            <div ref={listRef} className={`cipher-list ${checkedIds.size > 0 ? "selection-mode" : ""}`}>
              {filteredCiphers.map((c) => {
                const isSelected = c.id === selectedId;
                const isChecked = c.id ? checkedIds.has(c.id) : false;
                const avatar = getCipherAvatar(c);
                const hasTotp = Boolean(c.type === 1 && c.login?.totp);
                const hasPasskey = Boolean(c.type === 1 && c.login?.fido2Credentials && c.login.fido2Credentials.length > 0);
                const hasPassword = Boolean(c.type === 1 && c.login?.password);
                const hasUsername = Boolean(c.type === 1 && c.login?.username);
                const hasSshPublicKey = Boolean(c.type === 5 && c.sshKey?.publicKey);
                const showUsernameQuick = hasUsername && !(hasPassword && hasTotp);
                const showQuickActions =
                  !c.deletedDate &&
                  checkedIds.size === 0 &&
                  (hasPassword || hasTotp || showUsernameQuick || hasSshPublicKey);

                return (
                  <div
                    key={c.id}
                    data-cipher-id={c.id}
                    className={`cipher-row ${isSelected ? "selected" : ""} ${isChecked ? "is-checked" : ""}`}
                    onClick={() => c.id && setSelectedId(c.id)}
                  >
                    <div className="cipher-leading" onClick={(e) => e.stopPropagation()}>
                      <div className={`item-avatar tone-${avatar.tone}`} aria-hidden="true">
                        {avatar.initials}
                      </div>
                      <label
                        className={`cipher-check-wrap ${isChecked ? "checked" : ""}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          if (e.target === e.currentTarget && c.id) {
                            e.preventDefault();
                            toggleCheck(c.id, e.shiftKey);
                          }
                        }}
                      >
                        <input
                          type="checkbox"
                          className="cipher-check lw-checkbox"
                          checked={isChecked}
                          aria-label={`Select ${c.name}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            if (c.id) toggleCheck(c.id, e.shiftKey);
                          }}
                          onChange={() => {}}
                        />
                      </label>
                    </div>
                    <div className="cipher-row-body">
                      <div className="cipher-row-title">
                        <span className="cipher-row-name">{c.name}</span>
                        {c.favorite && <IconStar size={11} filled />}
                        {hasTotp && <span className="micro-pill">TOTP</span>}
                        {hasPasskey && <span className="micro-pill">Passkey</span>}
                      </div>
                      <div className="cipher-row-sub">{cipherSubtitle(c)}</div>
                    </div>
                    {showQuickActions && (
                      <div className="cipher-quick-actions" onClick={(e) => e.stopPropagation()}>
                        {showUsernameQuick && (
                          <button
                            type="button"
                            className="btn btn-icon btn-ghost btn-sm"
                            title="Copy username"
                            aria-label={`Copy ${c.name} username`}
                            onClick={(e) => {
                              e.stopPropagation();
                              handleCopyUsername(c);
                            }}
                          >
                            <IconUser size={17} />
                          </button>
                        )}
                        {hasPassword && c.viewPassword !== false && c.reprompt !== 1 && (
                          <button
                            type="button"
                            className="btn btn-icon btn-ghost btn-sm"
                            title="Copy password"
                            aria-label={`Copy ${c.name} password`}
                            onClick={(e) => {
                              e.stopPropagation();
                              handleCopyPassword(c);
                            }}
                          >
                            <IconKey size={17} />
                          </button>
                        )}
                        {hasTotp && c.viewPassword !== false && c.reprompt !== 1 && (
                          <button
                            type="button"
                            className="btn btn-icon btn-ghost btn-sm"
                            title="Copy TOTP code"
                            aria-label={`Copy ${c.name} TOTP code`}
                            onClick={(e) => {
                              e.stopPropagation();
                              handleCopyTotp(c);
                            }}
                          >
                            <IconShield size={17} />
                          </button>
                        )}
                        {hasSshPublicKey && (
                          <button
                            type="button"
                            className="btn btn-icon btn-ghost btn-sm"
                            title="Copy public key"
                            aria-label={`Copy ${c.name} public key`}
                            onClick={(e) => {
                              e.stopPropagation();
                              handleCopySshPublicKey(c);
                            }}
                          >
                            <IconCopy size={17} />
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}

              {filteredCiphers.length === 0 && (
                <div className="empty-state">
                  <h3>No items</h3>
                  <p>{search ? "Try a different search query." : "Create a new item to store in your vault."}</p>
                </div>
              )}
            </div>
          </section>
        )}

        <main ref={detailPaneRef} className="detail-pane">
          {nav.kind === "health" ? (
            <HealthView ciphers={session.vault.ciphers} onOpenCipher={handleOpenCipher} />
          ) : nav.kind === "generator" ? (
            <GeneratorView
              crypto={session.crypto}
              prefs={prefs.generator}
              onUpdatePrefs={updateGeneratorPrefs}
              onCopy={copyToClipboard}
            />
          ) : nav.kind === "settings" ? (
            <ExportView
              email={session.vault.profile.email}
              sdkVersion={session.crypto.sdkVersion}
              ciphers={session.vault.ciphers}
              folders={session.vault.folders}
              prefs={prefs}
              hasPreviewChanges={
                Object.keys(previewOverrides).length > 0 || previewWelcomeImage !== null
              }
              previewWelcomeImage={previewWelcomeImage}
              hasRemembered2fa={
                remember2faTick >= 0 &&
                Boolean(loadRememberedTwoFactorToken(session.vault.profile.email))
              }
              onUpdatePrefs={updatePrefs}
              onSetPreviewWelcomeImage={setPreviewWelcomeImage}
              onForgetRemembered2fa={() => {
                clearRememberedTwoFactorToken(session.vault.profile.email);
                setRemember2faTick((n) => n + 1);
                showToast("Forgot remembered 2FA on this browser");
              }}
              onResetPrefs={resetPrefs}
              hasMasterPassword={session.crypto.hasMasterPassword}
              onVerifyMasterPassword={(pw) => session.crypto.verifyMasterPassword(pw)}
              onListPasskeys={vault.listPasskeys}
              onEnrollPasskey={vault.enrollPasskey}
              onEnablePasskeyPrf={vault.enablePasskeyPrf}
              onDeletePasskey={vault.deletePasskey}
              onCopy={copyToClipboard}
              onLockNow={handleLockNow}
            />
          ) : selectedCipher ? (
            <CipherDetail
              cipher={selectedCipher}
              rawCipher={selectedCipher.id ? session.vault.rawCiphersById.get(selectedCipher.id) : undefined}
              folders={session.vault.folders}
              crypto={session.crypto}
              onCopy={copyToClipboard}
              onEdit={handleEditCipher}
              onToggleFavorite={vault.toggleFavorite}
              onTrash={handleTrash}
              onRestore={vault.restoreCipher}
              onPermanentDelete={handlePermanentDelete}
              onUploadAttachments={vault.uploadAttachments}
              onDownloadAttachment={vault.downloadAttachment}
              onDeleteAttachments={vault.deleteAttachments}
            />
          ) : (
            <div className="empty-state">
              <FeatherVaultLogo size={48} />
              <h3>Select an item</h3>
              <p>Choose an entry from your vault, press <span className="mono">⌘K</span> for quick search, or create a new item.</p>
              {session.vault.failedCiphers.length > 0 && (
                <span className="badge badge-warn">{session.vault.failedCiphers.length} item(s) could not be decrypted</span>
              )}
            </div>
          )}
        </main>
      </div>

      {editorState.open && (
        <CipherEditorModal
          initial={editorState.cipher}
          folders={session.vault.folders}
          crypto={session.crypto}
          onSave={handleSaveCipher}
          onClose={handleCloseEditor}
        />
      )}

      {paletteOpen && (
        <CommandPalette
          ciphers={session.vault.ciphers}
          onSelectCipher={handleOpenCipher}
          onCopyPassword={handleCopyPassword}
          onCopyTotp={handleCopyTotp}
          onOpenView={handleOpenTool}
          onLock={handleLockNow}
          onClose={handleClosePalette}
        />
      )}

      {folderModal && (
        <FolderModal
          mode={folderModal.mode}
          initialName={folderModal.mode === "rename" ? folderModal.name : ""}
          onSubmit={handleSubmitFolderModal}
          onClose={() => setFolderModal(null)}
        />
      )}

      {toast && <div className="toast" role="status"><IconCheck size={14} /> {toast}</div>}
    </>
  );
}
