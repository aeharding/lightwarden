import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { getCipherAvatar, tokenizePassword } from "../lib/avatar";
import { buildSafeMetadataView } from "../lib/export";
import type { VaultCryptoSession } from "../lib/sdk";
import type { CipherView, FolderView } from "../lib/types";
import {
  IconCard,
  IconCheck,
  IconCode,
  IconCopy,
  IconEdit,
  IconExternal,
  IconEye,
  IconEyeOff,
  IconFolder,
  IconKey,
  IconNote,
  IconRestore,
  IconShield,
  IconStar,
  IconTerminal,
  IconTrash,
  IconUser,
} from "./Icons";
import { AttachmentsCard, type AttachmentItem } from "./AttachmentsCard";
import { TotpDisplay } from "./TotpDisplay";

export interface CipherDetailProps {
  cipher: CipherView;
  rawCipher?: Record<string, unknown>;
  folders: FolderView[];
  crypto: VaultCryptoSession;
  onCopy: (value: string, label: string, sensitive?: boolean) => void;
  onEdit: (cipher: CipherView) => void;
  onToggleFavorite: (cipher: CipherView) => void;
  onTrash: (cipher: CipherView) => void;
  onRestore: (cipher: CipherView) => void;
  onPermanentDelete: (cipher: CipherView) => void;
  onUploadAttachments?: (cipher: CipherView, files: File[]) => Promise<unknown>;
  onDownloadAttachment?: (cipher: CipherView, attachment: AttachmentItem) => Promise<void>;
  onDeleteAttachments?: (cipher: CipherView, attachments: AttachmentItem[]) => Promise<unknown>;
}

export function cipherTypeLabel(type: number): string {
  switch (type) {
    case 1: return "Login";
    case 2: return "Secure Note";
    case 3: return "Card";
    case 4: return "Identity";
    case 5: return "SSH Key";
    default: return "Item";
  }
}

export function CipherTypeIcon({ type, size = 16 }: { type: number; size?: number }) {
  switch (type) {
    case 1: return <IconKey size={size} />;
    case 2: return <IconNote size={size} />;
    case 3: return <IconCard size={size} />;
    case 4: return <IconUser size={size} />;
    case 5: return <IconTerminal size={size} />;
    default: return <IconKey size={size} />;
  }
}

function TokenizedPassword({ value }: { value: string }) {
  const tokens = useMemo(() => tokenizePassword(value), [value]);
  return (
    <span className="pw-rendered">
      {tokens.map((tok, idx) =>
        tok.kind === "alpha" ? (
          <span key={idx}>{tok.text}</span>
        ) : (
          <span key={idx} className={tok.kind === "num" ? "pw-num" : "pw-sym"}>
            {tok.text}
          </span>
        ),
      )}
    </span>
  );
}

function CopyableRow({
  label,
  value,
  secret = false,
  mono = false,
  colorizePassword = false,
  link,
  onCopy,
}: {
  label: string;
  value?: string | null;
  secret?: boolean;
  mono?: boolean;
  colorizePassword?: boolean;
  link?: string;
  onCopy: (val: string, label: string, sensitive?: boolean) => void;
}) {
  const [revealed, setRevealed] = useState(false);
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current) window.clearTimeout(timerRef.current);
    };
  }, []);

  if (!value) return null;

  const masked = "•".repeat(Math.min(18, Math.max(8, value.length)));

  const handleCopy = () => {
    onCopy(value, label, secret);
    setCopied(true);
    if (timerRef.current) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setCopied(false), 1400);
  };

  const handleRowClick = (e: MouseEvent) => {
    if (window.getSelection()?.toString()) return;
    if ((e.target as HTMLElement | null)?.closest("a, button")) return;
    handleCopy();
  };

  return (
    <div
      className={`kv-row kv-row-copyable ${copied ? "kv-row-copied" : ""}`}
      title={`Click to copy ${label}`}
      onClick={handleRowClick}
    >
      <div className="kv-left">
        <div className="kv-label">{label}</div>
        <div className={`kv-value ${mono || secret ? "mono" : ""}`}>
          {link && !secret ? (
            <a
              href={link}
              target="_blank"
              rel="noopener noreferrer"
              onClick={(e) => e.stopPropagation()}
            >
              {value}
            </a>
          ) : secret && !revealed ? (
            masked
          ) : secret && revealed && colorizePassword ? (
            <TokenizedPassword value={value} />
          ) : (
            value
          )}
        </div>
      </div>
      <div className="kv-actions" onClick={(e) => e.stopPropagation()}>
        {link && !secret && (
          <a
            href={link}
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-icon"
            title="Open URL"
            aria-label={`Open ${label}`}
          >
            <IconExternal size={17} />
          </a>
        )}
        {secret && (
          <button
            type="button"
            className="btn btn-icon"
            title={revealed ? "Hide" : "Reveal"}
            aria-label={revealed ? `Hide ${label}` : `Reveal ${label}`}
            onClick={() => setRevealed((v) => !v)}
          >
            {revealed ? <IconEyeOff size={18} /> : <IconEye size={18} />}
          </button>
        )}
        <button
          type="button"
          className={`btn btn-icon ${copied ? "btn-copied" : ""}`}
          title={`Copy ${label}`}
          aria-label={`Copy ${label}`}
          onClick={handleCopy}
        >
          {copied ? <IconCheck size={18} /> : <IconCopy size={18} />}
        </button>
      </div>
    </div>
  );
}

function safeHref(uri?: string | null): string | undefined {
  if (!uri) return undefined;
  const trimmed = uri.trim();
  if (!/^https?:\/\//i.test(trimmed)) return undefined;
  try {
    const parsed = new URL(trimmed);
    if ((parsed.protocol === "http:" || parsed.protocol === "https:") && parsed.hostname) {
      return trimmed;
    }
  } catch {
    // malformed URL
  }
  return undefined;
}

function firstValidHttpHref(uris?: Array<{ uri?: string | null }> | null): string | undefined {
  if (!uris) return undefined;
  for (const entry of uris) {
    const href = safeHref(entry?.uri);
    if (!href) continue;
    try {
      const parsed = new URL(href);
      if (parsed.hostname) return href;
    } catch {
      // Ignore malformed URI entries
    }
  }
  return undefined;
}

export function CipherDetail({
  cipher,
  rawCipher,
  folders,
  crypto,
  onCopy,
  onEdit,
  onToggleFavorite,
  onTrash,
  onRestore,
  onPermanentDelete,
  onUploadAttachments,
  onDownloadAttachment,
  onDeleteAttachments,
}: CipherDetailProps) {
  const [showMeta, setShowMeta] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [quickCopied, setQuickCopied] = useState<string | null>(null);
  const [repromptUnlockedId, setRepromptUnlockedId] = useState<string | null>(null);
  const [repromptPassword, setRepromptPassword] = useState("");
  const [repromptError, setRepromptError] = useState<string | null>(null);
  const quickTimerRef = useRef<number | null>(null);

  const canViewPassword = cipher.viewPassword !== false;
  const needsReprompt = cipher.reprompt === 1 && repromptUnlockedId !== (cipher.id ?? cipher.name);

  // Reset inspector toggles, reprompt unlock, and quick-copy feedback whenever the selected cipher changes
  useEffect(() => {
    setShowMeta(false);
    setShowHistory(false);
    setQuickCopied(null);
    setRepromptUnlockedId(null);
    setRepromptPassword("");
    setRepromptError(null);
    if (quickTimerRef.current) {
      window.clearTimeout(quickTimerRef.current);
      quickTimerRef.current = null;
    }
  }, [cipher.id]);

  useEffect(() => {
    return () => {
      if (quickTimerRef.current) window.clearTimeout(quickTimerRef.current);
    };
  }, []);

  const triggerQuickCopy = (key: string, value: string, label: string, sensitive = false) => {
    onCopy(value, label, sensitive);
    setQuickCopied(key);
    if (quickTimerRef.current) window.clearTimeout(quickTimerRef.current);
    quickTimerRef.current = window.setTimeout(() => setQuickCopied(null), 1400);
  };

  const handleQuickCopyTotp = () => {
    const secret = cipher.login?.totp;
    if (!secret) return;
    try {
      const { code } = crypto.generateTotp(secret);
      triggerQuickCopy("totp", code, "TOTP code", true);
    } catch {
      // Invalid TOTP secret is surfaced in TotpDisplay below
    }
  };

  const cid = cipher.id ?? "item";
  const folderName = cipher.folderId
    ? folders.find((f) => f.id === cipher.folderId)?.name
    : undefined;
  const isDeleted = Boolean(cipher.deletedDate);

  const avatar = useMemo(() => getCipherAvatar(cipher), [cipher]);
  const primaryHref = useMemo(
    () => (cipher.type === 1 ? firstValidHttpHref(cipher.login?.uris) : undefined),
    [cipher],
  );

  const hasLoginRows = Boolean(
    cipher.type === 1 &&
      cipher.login &&
      (cipher.login.username ||
        cipher.login.password ||
        cipher.login.totp ||
        (cipher.login.uris ?? []).some((u) => Boolean(u.uri))),
  );

  const cardExpiry =
    cipher.card?.expMonth || cipher.card?.expYear
      ? `${cipher.card?.expMonth ?? "??"} / ${cipher.card?.expYear ?? "????"}`
      : undefined;

  const hasCardRows = Boolean(
    cipher.type === 3 &&
      cipher.card &&
      (cipher.card.cardholderName ||
        cipher.card.brand ||
        cipher.card.number ||
        cardExpiry ||
        cipher.card.code),
  );

  const identityFullName = cipher.identity
    ? [cipher.identity.title, cipher.identity.firstName, cipher.identity.middleName, cipher.identity.lastName]
        .filter(Boolean)
        .join(" ")
    : "";

  const identityAddress = cipher.identity
    ? [
        cipher.identity.address1,
        cipher.identity.address2,
        cipher.identity.address3,
        [cipher.identity.city, cipher.identity.state, cipher.identity.postalCode]
          .filter(Boolean)
          .join(", "),
        cipher.identity.country,
      ]
        .filter(Boolean)
        .join("\n")
    : "";

  const hasIdentityRows = Boolean(
    cipher.type === 4 &&
      cipher.identity &&
      (identityFullName ||
        cipher.identity.username ||
        cipher.identity.email ||
        cipher.identity.phone ||
        cipher.identity.company ||
        identityAddress ||
        cipher.identity.ssn ||
        cipher.identity.passportNumber ||
        cipher.identity.licenseNumber),
  );

  const hasSshRows = Boolean(
    cipher.type === 5 &&
      cipher.sshKey &&
      (cipher.sshKey.fingerprint || cipher.sshKey.publicKey || cipher.sshKey.privateKey),
  );

  const hasQuickActions =
    !isDeleted &&
    Boolean(
      (cipher.type === 1 &&
        (cipher.login?.password || cipher.login?.username || cipher.login?.totp)) ||
        (cipher.type === 3 && (cipher.card?.number || cipher.card?.code)) ||
        (cipher.type === 5 && (cipher.sshKey?.publicKey || cipher.sshKey?.privateKey)) ||
        (cipher.type === 2 && cipher.notes),
    );

  return (
    <div className="detail-inner">
      <div className="detail-hero">
        <div className="detail-header">
          <div className="detail-title-group">
            <div
              className={`item-avatar item-avatar-lg tone-${avatar.tone}`}
              aria-hidden="true"
            >
              {avatar.initials}
            </div>
            <div>
              <h2 className="detail-title">{cipher.name}</h2>
              <div className="detail-meta-row">
                {primaryHref && avatar.hostname && (
                  <a
                    href={primaryHref}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="badge badge-ice"
                  >
                    {avatar.hostname}
                    <IconExternal size={11} />
                  </a>
                )}
                <span className="badge">{cipherTypeLabel(cipher.type)}</span>
                {folderName && (
                  <span className="badge">
                    <IconFolder size={11} /> {folderName}
                  </span>
                )}
                {cipher.login?.fido2Credentials && cipher.login.fido2Credentials.length > 0 && (
                  <span className="badge badge-ok">
                    Passkey ({cipher.login.fido2Credentials.length})
                  </span>
                )}
                {cipher.organizationId && <span className="badge badge-ice">Organization</span>}
                {isDeleted && <span className="badge badge-danger">In Trash</span>}
              </div>
            </div>
          </div>

          <div className="detail-actions">
            {!isDeleted ? (
              <>
                <button
                  type="button"
                  className="btn btn-icon btn-ghost"
                  title={cipher.favorite ? "Remove favorite" : "Add favorite"}
                  aria-label={cipher.favorite ? "Remove favorite" : "Add favorite"}
                  onClick={() => onToggleFavorite(cipher)}
                >
                  <IconStar filled={cipher.favorite} />
                </button>
                {cipher.edit && canViewPassword && !needsReprompt && (
                  <button type="button" className="btn" title="Edit item (E)" onClick={() => onEdit(cipher)}>
                    <IconEdit size={16} /> <span><span className="mnemonic">E</span>dit</span>
                  </button>
                )}
                {cipher.edit && (
                  <button
                    type="button"
                    className="btn btn-icon btn-danger"
                    title="Move to Trash"
                    aria-label="Move to Trash"
                    onClick={() => onTrash(cipher)}
                  >
                    <IconTrash />
                  </button>
                )}
              </>
            ) : (
              <>
                <button type="button" className="btn" title="Restore item (R)" onClick={() => onRestore(cipher)}>
                  <IconRestore size={16} /> <span><span className="mnemonic">R</span>estore</span>
                </button>
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={() => onPermanentDelete(cipher)}
                >
                  <IconTrash size={14} /> Delete Forever
                </button>
              </>
            )}
          </div>
        </div>

        {hasQuickActions && !needsReprompt && (
          <div className="detail-quickbar">
            {cipher.type === 1 && cipher.login?.password && canViewPassword && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() =>
                  triggerQuickCopy("password", cipher.login!.password!, "Password", true)
                }
              >
                {quickCopied === "password" ? <IconCheck size={16} /> : <IconKey size={16} />}
                {quickCopied === "password" ? (
                  "Copied Password"
                ) : (
                  <span>Copy <span className="mnemonic">P</span>assword</span>
                )}
              </button>
            )}
            {cipher.type === 1 && cipher.login?.username && (
              <button
                type="button"
                className="btn"
                onClick={() =>
                  triggerQuickCopy("username", cipher.login!.username!, "Username", false)
                }
              >
                {quickCopied === "username" ? <IconCheck size={16} /> : <IconUser size={16} />}
                {quickCopied === "username" ? (
                  "Copied Username"
                ) : (
                  <span>Copy <span className="mnemonic">U</span>sername</span>
                )}
              </button>
            )}
            {cipher.type === 1 && cipher.login?.totp && canViewPassword && (
              <button type="button" className="btn" onClick={handleQuickCopyTotp}>
                {quickCopied === "totp" ? <IconCheck size={16} /> : <IconShield size={16} />}
                {quickCopied === "totp" ? (
                  "Copied TOTP"
                ) : (
                  <span>Copy <span className="mnemonic">T</span>OTP</span>
                )}
              </button>
            )}

            {cipher.type === 3 && cipher.card?.number && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() =>
                  triggerQuickCopy("card-num", cipher.card!.number!, "Card Number", true)
                }
              >
                {quickCopied === "card-num" ? <IconCheck size={14} /> : <IconCard size={14} />}
                {quickCopied === "card-num" ? "Copied Card Number" : "Copy Card Number"}
              </button>
            )}
            {cipher.type === 3 && cipher.card?.code && (
              <button
                type="button"
                className="btn"
                onClick={() =>
                  triggerQuickCopy("card-cvv", cipher.card!.code!, "Security Code (CVV)", true)
                }
              >
                {quickCopied === "card-cvv" ? <IconCheck size={14} /> : <IconCopy size={14} />}
                {quickCopied === "card-cvv" ? "Copied CVV" : "Copy CVV"}
              </button>
            )}

            {cipher.type === 5 && cipher.sshKey?.publicKey && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() =>
                  triggerQuickCopy("ssh-pub", cipher.sshKey!.publicKey!, "Public Key", false)
                }
              >
                {quickCopied === "ssh-pub" ? <IconCheck size={14} /> : <IconTerminal size={14} />}
                {quickCopied === "ssh-pub" ? "Copied Public Key" : "Copy Public Key"}
              </button>
            )}
            {cipher.type === 5 && cipher.sshKey?.privateKey && (
              <button
                type="button"
                className="btn"
                onClick={() =>
                  triggerQuickCopy("ssh-priv", cipher.sshKey!.privateKey!, "Private Key", true)
                }
              >
                {quickCopied === "ssh-priv" ? <IconCheck size={14} /> : <IconKey size={14} />}
                {quickCopied === "ssh-priv" ? "Copied Private Key" : "Copy Private Key"}
              </button>
            )}

            {cipher.type === 2 && cipher.notes && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => triggerQuickCopy("notes", cipher.notes!, "Notes", true)}
              >
                {quickCopied === "notes" ? <IconCheck size={14} /> : <IconCopy size={14} />}
                {quickCopied === "notes" ? "Copied Notes" : "Copy Notes"}
              </button>
            )}
          </div>
        )}
      </div>

      {/* Master Password Re-prompt gate (reprompt === 1) */}
      {needsReprompt ? (
        <div className="card">
          <div className="card-header">Master Password Re-prompt Required</div>
          <form
            className="card-body"
            onSubmit={(e) => {
              e.preventDefault();
              if (crypto.verifyMasterPassword(repromptPassword)) {
                setRepromptUnlockedId(cipher.id ?? cipher.name);
                setRepromptPassword("");
                setRepromptError(null);
              } else {
                setRepromptError("Incorrect master password.");
              }
            }}
          >
            <p className="muted">
              This item is protected by Master Password Re-prompt. Re-enter your master password to view, copy, edit, or download attachments.
            </p>
            <div className="field">
              <label htmlFor="reprompt-mpw">Master password</label>
              <input
                id="reprompt-mpw"
                className="input"
                type="password"
                autoComplete="current-password"
                autoFocus
                value={repromptPassword}
                onInput={(e) => {
                  setRepromptPassword((e.target as HTMLInputElement).value);
                  setRepromptError(null);
                }}
                placeholder="Enter master password"
              />
              {repromptError && <span className="muted">{repromptError}</span>}
            </div>
            <div>
              <button type="submit" className="btn btn-primary" disabled={!repromptPassword}>
                <IconKey size={15} /> Unlock Item
              </button>
            </div>
          </form>
        </div>
      ) : (
        <>
          {/* Login fields */}
          {hasLoginRows && cipher.login && (
            <div className="card">
              <CopyableRow key={`${cid}-user`} label="Username" value={cipher.login.username} onCopy={onCopy} />
              {canViewPassword ? (
                <CopyableRow
                  key={`${cid}-pass`}
                  label="Password"
                  value={cipher.login.password}
                  secret
                  mono
                  colorizePassword
                  onCopy={onCopy}
                />
              ) : (
                cipher.login.password && (
                  <div className="kv-row">
                    <div className="kv-left">
                      <div className="kv-label">Password</div>
                      <div className="kv-value muted">Hidden by organization policy</div>
                    </div>
                  </div>
                )
              )}
              {cipher.login.totp && canViewPassword && (
                <TotpDisplay
                  key={`${cid}-totp`}
                  secret={cipher.login.totp}
                  label={cipher.name}
                  crypto={crypto}
                  onCopy={(v, l) => onCopy(v, l, true)}
                />
              )}
              {(cipher.login.uris ?? []).map((u, idx) => (
                <CopyableRow
                  key={`${cid}-uri-${idx}-${u.uri ?? ""}`}
                  label={idx === 0 ? "Website" : `Website ${idx + 1}`}
                  value={u.uri}
                  link={safeHref(u.uri)}
                  onCopy={onCopy}
                />
              ))}
            </div>
          )}

      {/* Passkeys */}
      {cipher.login?.fido2Credentials && cipher.login.fido2Credentials.length > 0 && (
        <div className="card">
          <div className="card-header">
            <span>Passkeys (FIDO2) — Preserved on edit</span>
          </div>
          {cipher.login.fido2Credentials.map((pk, idx) => (
            <div className="kv-row" key={`${cid}-pk-${idx}-${pk.credentialId}`}>
              <div className="kv-left">
                <div className="kv-label">{pk.rpName || pk.rpId}</div>
                <div className="kv-value">
                  {pk.userName || pk.userDisplayName || pk.rpId}
                </div>
              </div>
              <span className="badge badge-ok">{pk.keyCurve || pk.keyAlgorithm}</span>
            </div>
          ))}
        </div>
      )}

      {/* Card fields */}
      {hasCardRows && cipher.card && (
        <div className="card">
          <CopyableRow key={`${cid}-card-holder`} label="Cardholder" value={cipher.card.cardholderName} onCopy={onCopy} />
          <CopyableRow key={`${cid}-card-brand`} label="Brand" value={cipher.card.brand} onCopy={onCopy} />
          <CopyableRow key={`${cid}-card-num`} label="Number" value={cipher.card.number} secret mono onCopy={onCopy} />
          <CopyableRow
            key={`${cid}-card-exp`}
            label="Expiration"
            value={cardExpiry}
            mono
            onCopy={onCopy}
          />
          <CopyableRow key={`${cid}-card-cvv`} label="Security Code (CVV)" value={cipher.card.code} secret mono onCopy={onCopy} />
        </div>
      )}

      {/* Identity fields */}
      {hasIdentityRows && cipher.identity && (
        <div className="card">
          <CopyableRow key={`${cid}-id-name`} label="Full Name" value={identityFullName} onCopy={onCopy} />
          <CopyableRow key={`${cid}-id-user`} label="Username" value={cipher.identity.username} onCopy={onCopy} />
          <CopyableRow key={`${cid}-id-email`} label="Email" value={cipher.identity.email} onCopy={onCopy} />
          <CopyableRow key={`${cid}-id-phone`} label="Phone" value={cipher.identity.phone} onCopy={onCopy} />
          <CopyableRow key={`${cid}-id-company`} label="Company" value={cipher.identity.company} onCopy={onCopy} />
          <CopyableRow key={`${cid}-id-addr`} label="Address" value={identityAddress} onCopy={onCopy} />
          <CopyableRow key={`${cid}-id-ssn`} label="SSN" value={cipher.identity.ssn} secret mono onCopy={onCopy} />
          <CopyableRow key={`${cid}-id-passport`} label="Passport" value={cipher.identity.passportNumber} secret mono onCopy={onCopy} />
          <CopyableRow key={`${cid}-id-license`} label="License" value={cipher.identity.licenseNumber} secret mono onCopy={onCopy} />
        </div>
      )}

      {/* SSH Key fields */}
      {hasSshRows && cipher.sshKey && (
        <div className="card">
          <CopyableRow key={`${cid}-ssh-fp`} label="Fingerprint" value={cipher.sshKey.fingerprint} mono onCopy={onCopy} />
          <CopyableRow key={`${cid}-ssh-pub`} label="Public Key" value={cipher.sshKey.publicKey} mono onCopy={onCopy} />
          <CopyableRow key={`${cid}-ssh-priv`} label="Private Key" value={cipher.sshKey.privateKey} secret mono onCopy={onCopy} />
        </div>
      )}

      {/* Notes */}
      {cipher.notes && (
        <div className="card">
          <CopyableRow
            key={`${cid}-notes`}
            label="Notes"
            value={cipher.notes}
            onCopy={(v, l) => onCopy(v, l, cipher.type === 2)}
          />
        </div>
      )}

      {/* Custom Fields */}
      {cipher.fields && cipher.fields.length > 0 && (
        <div className="card">
          <div className="card-header">Custom Fields</div>
          {cipher.fields.map((f, idx) => {
            const fieldLabel = f.name || `Field ${idx + 1}`;
            if (f.type === 3) {
              return (
                <div className="kv-row" key={`${cid}-field-${idx}-${f.name ?? ""}`}>
                  <div className="kv-left">
                    <div className="kv-label">{fieldLabel}</div>
                    <div className="kv-value muted">Linked field (preserved on edit)</div>
                  </div>
                  <span className="badge">Linked</span>
                </div>
              );
            }
            if (f.type === 2) {
              const boolText = f.value === "true" ? "True" : "False";
              return (
                <CopyableRow
                  key={`${cid}-field-${idx}-${f.name ?? ""}`}
                  label={fieldLabel}
                  value={boolText}
                  onCopy={onCopy}
                />
              );
            }
            if (f.type === 1 && !canViewPassword) {
              return (
                <div className="kv-row" key={`${cid}-field-${idx}-${f.name ?? ""}`}>
                  <div className="kv-left">
                    <div className="kv-label">{fieldLabel}</div>
                    <div className="kv-value muted">Hidden by organization policy</div>
                  </div>
                </div>
              );
            }
            return (
              <CopyableRow
                key={`${cid}-field-${idx}-${f.name ?? ""}`}
                label={fieldLabel}
                value={f.value}
                secret={f.type === 1}
                mono={f.type === 1}
                onCopy={onCopy}
              />
            );
          })}
        </div>
      )}

      {/* Attachments (drag & drop, bulk select, tap to download) */}
      {onUploadAttachments && onDownloadAttachment && onDeleteAttachments && (
        <AttachmentsCard
          cipher={cipher}
          canEdit={Boolean(cipher.edit && !isDeleted)}
          onUploadFiles={async (c, files) => { await onUploadAttachments(c, files); }}
          onDownload={onDownloadAttachment}
          onDeleteMany={async (c, atts) => { await onDeleteAttachments(c, atts); }}
        />
      )}

      {/* Password History (web power feature) */}
      {canViewPassword && cipher.passwordHistory && cipher.passwordHistory.length > 0 && (
        <div className="card">
          <div className="card-header">
            <span>Password History ({cipher.passwordHistory.length})</span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setShowHistory((v) => !v)}
            >
              {showHistory ? "Hide" : "Inspect"}
            </button>
          </div>
          {showHistory &&
            cipher.passwordHistory.map((h, idx) => (
              <CopyableRow
                key={`${cid}-hist-${idx}-${h.lastUsedDate}`}
                label={`Used ${new Date(h.lastUsedDate).toLocaleDateString()}`}
                value={h.password}
                secret
                mono
                colorizePassword
                onCopy={onCopy}
              />
            ))}
        </div>
      )}
        </>
      )}

      {/* Safe Metadata Inspector (web power feature) */}
      <div className="card">
        <div className="card-header">
          <span>
            Updated {new Date(cipher.revisionDate).toLocaleString()}
          </span>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setShowMeta((v) => !v)}
          >
            <IconCode size={13} />
            {showMeta ? "Hide Metadata" : "Inspect Metadata"}
          </button>
        </div>
        {showMeta && (
          <div className="card-body">
            <pre className="pre-box">
              {JSON.stringify(buildSafeMetadataView(cipher, rawCipher), null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
