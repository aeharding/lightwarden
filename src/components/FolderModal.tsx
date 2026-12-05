import { useEffect, useRef, useState } from "preact/hooks";

interface FolderModalProps {
  mode: "create" | "rename";
  initialName?: string;
  onSubmit: (name: string) => Promise<void>;
  onClose: () => void;
}

/**
 * Compact native HTML popover ("popover=auto") anchored beside the Folders section.
 * Zero backdrop blur, native light-dismiss on outside click / Escape, keeps full vault context visible.
 */
export function FolderModal({ mode, initialName = "", onSubmit, onClose }: FolderModalProps) {
  const [name, setName] = useState(initialName);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const popoverRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const el = popoverRef.current as (HTMLDivElement & {
      showPopover?: () => void;
      hidePopover?: () => void;
    }) | null;
    if (!el) return;

    const onToggle = (e: Event) => {
      const toggleEvent = e as Event & { newState?: string };
      if (toggleEvent.newState === "closed") {
        onClose();
      }
    };
    el.addEventListener("toggle", onToggle);

    try {
      el.showPopover?.();
    } catch {
      // Fallback for older browsers without Popover API
    }

    inputRef.current?.focus();
    inputRef.current?.select();
    const raf = requestAnimationFrame(() => {
      inputRef.current?.focus();
      inputRef.current?.select();
    });

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) {
        e.preventDefault();
        try {
          el.hidePopover?.();
        } catch {
          // ignore
        }
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);

    return () => {
      cancelAnimationFrame(raf);
      el.removeEventListener("toggle", onToggle);
      window.removeEventListener("keydown", onKeyDown);
      try {
        if (el.matches?.(":popover-open")) el.hidePopover?.();
      } catch {
        // ignore
      }
    };
  }, [onClose]);

  const handleSubmit = async (e: Event) => {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) {
      setError("Folder name is required.");
      return;
    }
    setError(null);
    setBusy(true);
    try {
      await onSubmit(trimmed);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save folder.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      ref={popoverRef}
      popover="auto"
      className="folder-popover"
      role="dialog"
      aria-label={mode === "create" ? "New folder" : "Rename folder"}
    >
      <form className="folder-popover-form" onSubmit={handleSubmit}>
        <div className="folder-popover-title">
          {mode === "create" ? "New Folder" : "Rename Folder"}
        </div>
        {error && <div className="alert alert-danger">{error}</div>}
        <input
          ref={inputRef}
          className="input"
          placeholder="Folder name…"
          aria-label="Folder name"
          value={name}
          onInput={(e) => setName((e.target as HTMLInputElement).value)}
          disabled={busy}
        />
        <div className="folder-popover-actions">
          <button type="button" className="btn btn-ghost btn-sm" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
            {busy ? "Saving…" : mode === "create" ? "Create" : "Save"}
          </button>
        </div>
      </form>
    </div>
  );
}
