import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { getCipherAvatar } from "../lib/avatar";
import type { CipherView } from "../lib/types";
import { IconCopy, IconDownload, IconLock, IconSearch, IconShield, IconSparkles } from "./Icons";

interface CommandPaletteProps {
  ciphers: CipherView[];
  onSelectCipher: (id: string) => void;
  onCopyPassword: (cipher: CipherView) => void;
  onCopyTotp?: (cipher: CipherView) => void;
  onOpenView: (view: "generator" | "health" | "settings") => void;
  onLock: () => void;
  onClose: () => void;
}

function cipherPaletteSubtitle(c: CipherView): string {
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

export function CommandPalette({
  ciphers,
  onSelectCipher,
  onCopyPassword,
  onCopyTotp,
  onOpenView,
  onLock,
  onClose,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    inputRef.current?.focus();
    const raf = requestAnimationFrame(() => inputRef.current?.focus());
    return () => cancelAnimationFrame(raf);
  }, []);

  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    const active = ciphers.filter((c) => !c.deletedDate);
    if (!q) return active.slice(0, 8);
    return active
      .filter((c) => {
        const hay = [
          c.name,
          c.login?.username,
          ...(c.login?.uris ?? []).map((u) => u.uri),
          c.card?.cardholderName,
          c.card?.brand,
          c.identity?.firstName,
          c.identity?.lastName,
          c.identity?.email,
          c.notes,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        return hay.includes(q);
      })
      .slice(0, 10);
  }, [ciphers, query]);

  useEffect(() => {
    setCursor(0);
  }, [query]);

  useEffect(() => {
    const onWindowKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onWindowKeyDown);
    return () => window.removeEventListener("keydown", onWindowKeyDown);
  }, [onClose]);

  const handleKeyDown = (e: KeyboardEvent) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (matches.length === 0) return;
      setCursor((c) => Math.min(matches.length - 1, c + 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (matches.length === 0) return;
      setCursor((c) => Math.max(0, c - 1));
    } else if (e.key === "Enter" && matches[cursor]?.id) {
      e.preventDefault();
      onSelectCipher(matches[cursor].id!);
      onClose();
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
      >
        <div className="modal-header">
          <div className="search-wrap flex-1">
            <span className="search-icon">
              <IconSearch />
            </span>
            <input
              ref={inputRef}
              className="search-input"
              autoFocus
              aria-label="Jump to vault item or copy password"
              placeholder="Jump to vault item or copy password…"
              value={query}
              onInput={(e) => setQuery((e.target as HTMLInputElement).value)}
            />
          </div>
        </div>
        <div className="modal-body">
          {matches.map((c, idx) => {
            const avatar = getCipherAvatar(c);
            const hasTotp = Boolean(c.type === 1 && c.login?.totp);
            const canCopyTotp = Boolean(hasTotp && onCopyTotp);
            const hasPasskey = Boolean(c.type === 1 && c.login?.fido2Credentials && c.login.fido2Credentials.length > 0);
            return (
              <div
                key={c.id}
                className={`cmd-item ${idx === cursor ? "active" : ""}`}
                onMouseEnter={() => setCursor(idx)}
              >
                <button
                  type="button"
                  className="nav-item-left cmd-main-btn"
                  onClick={() => {
                    if (c.id) onSelectCipher(c.id);
                    onClose();
                  }}
                >
                  <div className={`item-avatar tone-${avatar.tone}`} aria-hidden="true">
                    {avatar.initials}
                  </div>
                  <div className="cipher-row-body">
                    <div className="cipher-row-title">
                      <span className="cipher-row-name">{c.name}</span>
                      {hasTotp && <span className="micro-pill">TOTP</span>}
                      {hasPasskey && <span className="micro-pill">Passkey</span>}
                    </div>
                    <div className="cipher-row-sub">{cipherPaletteSubtitle(c)}</div>
                  </div>
                </button>
                {c.viewPassword !== false && c.reprompt !== 1 && (c.login?.password || canCopyTotp) && (
                  <div className="kv-actions">
                    {c.login?.password && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        title="Copy password"
                        aria-label={`Copy ${c.name} password`}
                        onClick={() => {
                          onCopyPassword(c);
                          onClose();
                        }}
                      >
                        <IconCopy size={12} /> Copy PW
                      </button>
                    )}
                    {canCopyTotp && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        title="Copy TOTP code"
                        aria-label={`Copy ${c.name} TOTP code`}
                        onClick={() => {
                          onCopyTotp?.(c);
                          onClose();
                        }}
                      >
                        <IconShield size={12} /> TOTP
                      </button>
                    )}
                  </div>
                )}
              </div>
            );
          })}

          {matches.length === 0 && <div className="muted">No matching items.</div>}

          <div className="nav-heading">Quick Actions</div>
          <button
            type="button"
            className="cmd-item"
            onClick={() => {
              onOpenView("health");
              onClose();
            }}
          >
            <span className="nav-item-left"><IconShield /> Open Vault Health Audit</span>
          </button>
          <button
            type="button"
            className="cmd-item"
            onClick={() => {
              onOpenView("generator");
              onClose();
            }}
          >
            <span className="nav-item-left"><IconSparkles /> Open Password Generator</span>
          </button>
          <button
            type="button"
            className="cmd-item"
            onClick={() => {
              onOpenView("settings");
              onClose();
            }}
          >
            <span className="nav-item-left"><IconDownload /> Open Instance Config &amp; Export</span>
          </button>
          <button
            type="button"
            className="cmd-item"
            onClick={() => {
              onLock();
              onClose();
            }}
          >
            <span className="nav-item-left"><IconLock /> Lock Vault Now</span>
          </button>
        </div>
        <div className="cmd-footer" aria-hidden="true">
          <span><kbd className="kbd-pill">↑↓</kbd> Navigate</span>
          <span><kbd className="kbd-pill">↵</kbd> Open</span>
          <span><kbd className="kbd-pill">Esc</kbd> Close</span>
        </div>
      </div>
    </div>
  );
}
