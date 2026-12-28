import { useRef, useState } from "preact/hooks";
import { buildBitwardenJsonExport } from "../lib/export";
import {
  buildInstanceConfigJson,
  isCustomAccent,
  VALID_ACCENTS,
  type AccentPref,
  type DensityPref,
  type LightwardenPrefs,
  type PartialPrefs,
  type PresetAccent,
  type ThemePref,
} from "../lib/prefs";
import type { CipherView, FolderView, WebAuthnCredentialItem } from "../lib/types";
import { IconCheck, IconCopy, IconDownload, IconLock, IconRestore, IconUpload, IconX } from "./Icons";
import { PasskeySettings } from "./PasskeySettings";

interface ExportViewProps {
  email: string;
  sdkVersion: string;
  ciphers: CipherView[];
  folders: FolderView[];
  prefs: LightwardenPrefs;
  hasPreviewChanges: boolean;
  previewWelcomeImage: string | null;
  hasRemembered2fa: boolean;
  onUpdatePrefs: (patch: PartialPrefs) => void;
  onSetPreviewWelcomeImage: (dataUrl: string | null) => void;
  onForgetRemembered2fa: () => void;
  onResetPrefs: () => void;
  hasMasterPassword?: boolean;
  onVerifyMasterPassword: (password: string) => boolean;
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
  onCopy: (text: string, label: string, sensitive?: boolean) => void;
  onLockNow: () => void;
}

const ACCENT_NAMES: Record<PresetAccent, string> = {
  blue: "Glacial Blue",
  indigo: "Indigo",
  emerald: "Emerald",
  amber: "Amber",
  rose: "Rose",
  slate: "Slate",
};

export function ExportView({
  email,
  sdkVersion,
  ciphers,
  folders,
  prefs,
  hasPreviewChanges,
  previewWelcomeImage,
  hasRemembered2fa,
  onUpdatePrefs,
  onSetPreviewWelcomeImage,
  onForgetRemembered2fa,
  onResetPrefs,
  hasMasterPassword = true,
  onVerifyMasterPassword,
  onListPasskeys,
  onEnrollPasskey,
  onEnablePasskeyPrf,
  onDeletePasskey,
  onCopy,
  onLockNow,
}: ExportViewProps) {
  const [confirmExport, setConfirmExport] = useState(false);
  const [exportPassword, setExportPassword] = useState("");
  const [exportError, setExportError] = useState<string | null>(null);
  const [imageError, setImageError] = useState<string | null>(null);
  const welcomeInputRef = useRef<HTMLInputElement>(null);
  const exportableCount = ciphers.filter(
    (c) => !c.deletedDate && !c.organizationId && c.viewPassword !== false,
  ).length;
  const activeCount = ciphers.filter((c) => !c.deletedDate).length;

  const handleSelectWelcomeImage = (e: Event) => {
    const input = e.target as HTMLInputElement;
    const file = input.files?.[0];
    input.value = "";
    if (!file) return;
    if (!file.type.startsWith("image/")) {
      setImageError("Choose an image file (WebP, PNG, or JPEG).");
      return;
    }
    if (file.size > 10 * 1024 * 1024) {
      setImageError("Image must be 10 MB or smaller.");
      return;
    }
    setImageError(null);
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string" && reader.result.startsWith("data:image/")) {
        onSetPreviewWelcomeImage(reader.result);
        if (!prefs.welcomeImage) {
          onUpdatePrefs({ welcomeImage: "./welcome.webp" });
        }
      }
    };
    reader.readAsDataURL(file);
  };

  const handleDownloadWelcomeWebp = () => {
    if (!previewWelcomeImage) return;
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = img.naturalWidth || 1200;
      canvas.height = img.naturalHeight || 1200;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      ctx.drawImage(img, 0, 0);
      canvas.toBlob(
        (blob) => {
          if (!blob) return;
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = "lightwarden-welcome.webp";
          a.click();
          window.setTimeout(() => URL.revokeObjectURL(url), 1000);
        },
        "image/webp",
        0.9,
      );
    };
    img.src = previewWelcomeImage;
  };

  const handleDownloadJson = (e: Event) => {
    e.preventDefault();
    if (!onVerifyMasterPassword(exportPassword)) {
      setExportError("Incorrect master password.");
      return;
    }
    const json = buildBitwardenJsonExport(folders, ciphers);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    const stamp = new Date().toISOString().slice(0, 10);
    a.href = url;
    a.download = `lightwarden-export-${stamp}.json`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    setExportPassword("");
    setExportError(null);
    setConfirmExport(false);
  };

  const handleDownloadConfigJson = () => {
    const json = buildInstanceConfigJson(prefs);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "lightwarden.json";
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="detail-inner">
      <div className="detail-header">
        <div>
          <h2 className="detail-title">Settings &amp; Export</h2>
          <p className="muted">
            Manage passkeys, preview instance settings (<span className="mono">lightwarden.json</span>), or export your vault.
          </p>
        </div>
        <button type="button" className="btn" onClick={onLockNow}>
          <IconLock size={15} /> Lock Vault
        </button>
      </div>

      {/* Passkey Login & PRF Vault Unlock (Vaultwarden 1.38+) */}
      <PasskeySettings
        ssoOnly={prefs.ssoOnly}
        hasMasterPassword={hasMasterPassword}
        onListPasskeys={onListPasskeys}
        onEnrollPasskey={onEnrollPasskey}
        onEnablePasskeyPrf={onEnablePasskeyPrf}
        onDeletePasskey={onDeletePasskey}
      />

      {/* Instance Config Generator (Live Preview — never saved to browser storage) */}
      <div className="card">
        <div className="card-header">
          <span>Instance Config Generator</span>
          <div className="detail-actions">
            {hasPreviewChanges && <span className="badge badge-warn">Live preview</span>}
            {hasPreviewChanges && (
              <button type="button" className="btn btn-ghost btn-sm" onClick={onResetPrefs}>
                <IconRestore size={14} /> Reset Preview
              </button>
            )}
          </div>
        </div>
        <div className="card-body">
          <p className="muted">
            Changes below <strong>preview live in this session only</strong> and are not saved per browser.
            Download <span className="mono">lightwarden.json</span> into your Vaultwarden{" "}
            <span className="mono">/data</span> volume (plus an optional{" "}
            <span className="mono">lightwarden-welcome.webp</span>) to apply instance-wide.
          </p>

          <div className="field">
            <label htmlFor="set-instance-name">Instance name</label>
            <input
              id="set-instance-name"
              className="input"
              type="text"
              maxLength={48}
              value={prefs.instanceName}
              onInput={(e) =>
                onUpdatePrefs({
                  instanceName: (e.target as HTMLInputElement).value || "Lightwarden",
                })
              }
              placeholder="Lightwarden"
            />
          </div>

          <div className="field">
            <label>Accent color</label>
            <div className="color-picker-row" role="radiogroup" aria-label="Accent color">
              {VALID_ACCENTS.map((accent) => {
                const active = prefs.accent === accent;
                return (
                  <button
                    key={accent}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    aria-label={ACCENT_NAMES[accent]}
                    title={ACCENT_NAMES[accent]}
                    className={`color-dot-btn ${accent} ${active ? "active" : ""}`}
                    onClick={() => onUpdatePrefs({ accent })}
                  >
                    {active && <IconCheck size={16} />}
                  </button>
                );
              })}

              <label
                className={`color-dot-btn color-dot-custom ${isCustomAccent(prefs.accent) ? "active" : ""}`}
                title={isCustomAccent(prefs.accent) ? `Custom (${prefs.accent})` : "Custom color"}
              >
                <input
                  type="color"
                  className="color-dot-input"
                  aria-label="Custom accent color"
                  value={isCustomAccent(prefs.accent) ? prefs.accent : "#8b5cf6"}
                  onInput={(e) => {
                    const hex = (e.target as HTMLInputElement).value as AccentPref;
                    onUpdatePrefs({ accent: hex });
                  }}
                />
                {isCustomAccent(prefs.accent) && (
                  <span className="color-dot-custom-inner">
                    <IconCheck size={14} />
                  </span>
                )}
              </label>

              {isCustomAccent(prefs.accent) && (
                <span className="color-hex-tag mono">{prefs.accent}</span>
              )}
            </div>
          </div>

          <div className="form-row">
            <div className="field">
              <label>Default color mode</label>
              <div className="seg-control">
                {(["system", "dark", "light"] as ThemePref[]).map((m) => (
                  <button
                    key={m}
                    type="button"
                    className={`seg-btn ${prefs.theme === m ? "active" : ""}`}
                    onClick={() => onUpdatePrefs({ theme: m })}
                  >
                    {m[0].toUpperCase() + m.slice(1)}
                  </button>
                ))}
              </div>
            </div>

            <div className="field">
              <label>List density</label>
              <div className="seg-control">
                {(["comfortable", "compact"] as DensityPref[]).map((d) => (
                  <button
                    key={d}
                    type="button"
                    className={`seg-btn ${prefs.density === d ? "active" : ""}`}
                    onClick={() => onUpdatePrefs({ density: d })}
                  >
                    {d[0].toUpperCase() + d.slice(1)}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="form-row">
            <div className="field">
              <label htmlFor="set-lock">Auto-lock after inactivity</label>
              <select
                id="set-lock"
                className="select"
                value={prefs.autoLockMinutes}
                onChange={(e) =>
                  onUpdatePrefs({ autoLockMinutes: Number((e.target as HTMLSelectElement).value) })
                }
              >
                <option value={5}>5 minutes</option>
                <option value={15}>15 minutes</option>
                <option value={30}>30 minutes</option>
                <option value={60}>1 hour</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="set-clip">Clear clipboard after copy</label>
              <select
                id="set-clip"
                className="select"
                value={prefs.clipboardClearSeconds}
                onChange={(e) =>
                  onUpdatePrefs({
                    clipboardClearSeconds: Number((e.target as HTMLSelectElement).value),
                  })
                }
              >
                <option value={15}>15 seconds</option>
                <option value={30}>30 seconds</option>
                <option value={60}>60 seconds</option>
                <option value={0}>Off</option>
              </select>
            </div>
          </div>

          <div className="form-row">
            <label className="check-row">
              <input
                type="checkbox"
                className="lw-checkbox"
                checked={prefs.showMnemonics}
                onChange={(e) =>
                  onUpdatePrefs({ showMnemonics: (e.target as HTMLInputElement).checked })
                }
              />
              Show shortcut underlines
            </label>
            <label className="check-row">
              <input
                type="checkbox"
                className="lw-checkbox"
                checked={prefs.rememberEmail}
                onChange={(e) =>
                  onUpdatePrefs({ rememberEmail: (e.target as HTMLInputElement).checked })
                }
              />
              Remember email on login
            </label>
          </div>

          <label className="check-row">
            <input
              type="checkbox"
              className="lw-checkbox"
              checked={Boolean(prefs.welcomeImage)}
              onChange={(e) => {
                const checked = (e.target as HTMLInputElement).checked;
                onUpdatePrefs({ welcomeImage: checked ? "./welcome.webp" : "" });
                if (!checked) onSetPreviewWelcomeImage(null);
              }}
            />
            Show split-screen login artwork
          </label>

          {Boolean(prefs.welcomeImage) && (
            <div className="field">
              <label>Preview custom login image (lock vault to test)</label>
              <input
                ref={welcomeInputRef}
                type="file"
                accept="image/*"
                className="sr-only-input"
                onChange={handleSelectWelcomeImage}
              />
              <div className="welcome-preview-row">
                {previewWelcomeImage && (
                  <img
                    src={previewWelcomeImage}
                    alt="Custom login preview"
                    className="welcome-preview-thumb"
                  />
                )}
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => welcomeInputRef.current?.click()}
                >
                  <IconUpload size={14} />
                  {previewWelcomeImage ? "Change Preview Image" : "Upload Preview Image…"}
                </button>
                {previewWelcomeImage && (
                  <>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={handleDownloadWelcomeWebp}
                    >
                      <IconDownload size={14} /> Save lightwarden-welcome.webp
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      onClick={() => onSetPreviewWelcomeImage(null)}
                    >
                      <IconX size={14} /> Clear
                    </button>
                  </>
                )}
              </div>
              {imageError && <span className="muted">{imageError}</span>}
            </div>
          )}

          <div className="detail-actions">
            <button
              type="button"
              className={`btn ${hasPreviewChanges ? "btn-primary" : ""}`}
              onClick={handleDownloadConfigJson}
            >
              <IconDownload size={15} /> Download lightwarden.json
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => onCopy(buildInstanceConfigJson(prefs), "lightwarden.json")}
            >
              <IconCopy size={15} /> Copy JSON
            </button>
            {hasPreviewChanges && (
              <button
                type="button"
                className="btn btn-ghost"
                onClick={onLockNow}
                title="Lock vault while keeping your live preview color & image active"
              >
                <IconLock size={14} /> Lock &amp; Preview Login
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Bitwarden JSON Export */}
      <div className="card">
        <div className="card-header">Bitwarden JSON Export</div>
        <div className="card-body">
          <p className="muted">
            Download an official Bitwarden-compatible JSON backup of your {exportableCount} personal{" "}
            {exportableCount === 1 ? "item" : "items"} and {folders.length}{" "}
            {folders.length === 1 ? "folder" : "folders"} (organization items are excluded).
          </p>
          {!confirmExport ? (
            <div>
              <button type="button" className="btn" onClick={() => setConfirmExport(true)}>
                <IconDownload size={15} /> Prepare Unencrypted JSON Export
              </button>
            </div>
          ) : (
            <form className="alert alert-danger" onSubmit={handleDownloadJson}>
              <div>
                <strong>Warning:</strong> This file contains your decrypted passwords in plaintext. Re-enter your master password to confirm export.
              </div>
              <div className="field mt-10">
                <label htmlFor="export-mpw">Master password</label>
                <input
                  id="export-mpw"
                  className="input"
                  type="password"
                  autoComplete="current-password"
                  autoFocus
                  value={exportPassword}
                  onInput={(e) => {
                    setExportPassword((e.target as HTMLInputElement).value);
                    setExportError(null);
                  }}
                  placeholder="Enter master password to confirm"
                />
                {exportError && <span className="muted">{exportError}</span>}
              </div>
              <div className="detail-actions mt-10">
                <button type="submit" className="btn btn-danger" disabled={!exportPassword}>
                  <IconDownload size={15} /> Verify &amp; Download Plaintext JSON
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => {
                    setConfirmExport(false);
                    setExportPassword("");
                    setExportError(null);
                  }}
                >
                  Cancel
                </button>
              </div>
            </form>
          )}
        </div>
      </div>

      {/* Runtime Info */}
      <div className="card">
        <div className="card-header">Runtime Info</div>
        <div className="kv-row">
          <div className="kv-left">
            <div className="kv-label">Account</div>
            <div className="kv-value">{email}</div>
          </div>
        </div>
        <div className="kv-row">
          <div className="kv-left">
            <div className="kv-label">Vault Contents</div>
            <div className="kv-value">
              {activeCount} active {activeCount === 1 ? "item" : "items"} · {folders.length}{" "}
              {folders.length === 1 ? "folder" : "folders"}
            </div>
          </div>
        </div>
        <div className="kv-row">
          <div className="kv-left">
            <div className="kv-label">Crypto Engine</div>
            <div className="kv-value mono">@bitwarden/sdk-internal ({sdkVersion})</div>
          </div>
        </div>
        {hasRemembered2fa && (
          <div className="kv-row">
            <div className="kv-left">
              <div className="kv-label">Remembered 2FA Device</div>
              <div className="kv-value">Active on this browser (30-day token)</div>
            </div>
            <div className="kv-actions">
              <button type="button" className="btn btn-sm" onClick={onForgetRemembered2fa}>
                Forget Device
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
