import type { RefObject } from "preact";
import { useEffect, useRef } from "preact/hooks";

export interface KeyEventLike {
  key: string;
  metaKey?: boolean;
  ctrlKey?: boolean;
  shiftKey?: boolean;
  altKey?: boolean;
  target?: unknown;
}

export interface KeyboardNavState {
  modalOpen: boolean;
  listVisible: boolean;
}

export type KeyboardAction =
  | "togglePalette"
  | "lockVault"
  | "focusSearch"
  | "selectNext"
  | "selectPrev"
  | "editItem"
  | "newItem"
  | "copyPassword"
  | "copyUsername"
  | "copyTotp"
  | "toggleFavorite"
  | "restoreItem"
  | null;

/**
 * Checks whether an event target is a form control or editable region.
 * Uses duck-typing so it runs cleanly in both browser and Node unit tests.
 */
export function isEditableTarget(target: unknown): boolean {
  if (!target || typeof target !== "object") return false;
  const el = target as { tagName?: unknown; isContentEditable?: unknown };
  const tag = typeof el.tagName === "string" ? el.tagName.toUpperCase() : "";
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(el.isContentEditable);
}

/**
 * Maps a keyboard event and current UI state to a high-level vault shortcut action.
 */
export function resolveKeyboardAction(
  event: KeyEventLike,
  state: KeyboardNavState,
): KeyboardAction {
  const key = event.key;
  const lower = key.toLowerCase();
  const hasMod = Boolean(event.metaKey || event.ctrlKey);

  if (hasMod && !event.altKey && lower === "k") {
    return "togglePalette";
  }

  if (hasMod && event.shiftKey && !event.altKey && lower === "l") {
    return "lockVault";
  }

  if (hasMod || event.altKey || state.modalOpen || !state.listVisible) {
    return null;
  }

  if (isEditableTarget(event.target)) {
    return null;
  }

  if (key === "/") {
    return "focusSearch";
  }

  if (!event.shiftKey && key === "ArrowDown") {
    return "selectNext";
  }

  if (!event.shiftKey && key === "ArrowUp") {
    return "selectPrev";
  }

  if (!event.shiftKey) {
    switch (lower) {
      case "e": return "editItem";
      case "n": return "newItem";
      case "p": return "copyPassword";
      case "u": return "copyUsername";
      case "t": return "copyTotp";
      case "f": return "toggleFavorite";
      case "r": return "restoreItem";
    }
  }

  return null;
}

/**
 * Steps cipher selection cleanly without wrapping or out-of-bounds jumps.
 */
export function stepCipherSelection(
  ids: readonly string[],
  currentId: string | null,
  direction: "next" | "prev",
): string | null {
  if (ids.length === 0) return null;
  if (!currentId) {
    return direction === "next" ? ids[0] : ids[ids.length - 1];
  }
  const idx = ids.indexOf(currentId);
  if (idx === -1) {
    return direction === "next" ? ids[0] : ids[ids.length - 1];
  }
  if (direction === "next") {
    return ids[Math.min(ids.length - 1, idx + 1)];
  }
  return ids[Math.max(0, idx - 1)];
}

export interface UseKeyboardNavOptions {
  enabled: boolean;
  modalOpen: boolean;
  listVisible: boolean;
  cipherIds: readonly string[];
  selectedId: string | null;
  searchRef: RefObject<HTMLInputElement | null>;
  listRef?: RefObject<HTMLElement | null>;
  onTogglePalette: () => void;
  onLockVault: () => void;
  onSelectCipher: (id: string) => void;
  onEditItem?: () => void;
  onNewItem?: () => void;
  onCopyPassword?: () => void;
  onCopyUsername?: () => void;
  onCopyTotp?: () => void;
  onToggleFavorite?: () => void;
  onRestoreItem?: () => void;
}

/**
 * Global keyboard navigation & shortcut handler for the unlocked vault:
 * - Cmd/Ctrl+K: toggle command palette
 * - Cmd/Ctrl+Shift+L: lock vault
 * - /: focus vault search input (when not typing in a form control)
 * - ArrowDown / ArrowUp: step selection through filtered ciphers without scroll jank
 */
export function useKeyboardNav(options: UseKeyboardNavOptions): void {
  const optsRef = useRef(options);
  optsRef.current = options;

  useEffect(() => {
    if (!options.enabled) return;

    const onKeyDown = (e: KeyboardEvent) => {
      const cur = optsRef.current;
      const action = resolveKeyboardAction(e, {
        modalOpen: cur.modalOpen,
        listVisible: cur.listVisible,
      });

      if (!action) return;

      if (action === "togglePalette") {
        e.preventDefault();
        cur.onTogglePalette();
      } else if (action === "lockVault") {
        e.preventDefault();
        cur.onLockVault();
      } else if (action === "focusSearch") {
        e.preventDefault();
        cur.searchRef.current?.focus();
      } else if (action === "selectNext" || action === "selectPrev") {
        e.preventDefault();
        const nextId = stepCipherSelection(
          cur.cipherIds,
          cur.selectedId,
          action === "selectNext" ? "next" : "prev",
        );
        if (nextId && nextId !== cur.selectedId) {
          cur.onSelectCipher(nextId);
          const container = cur.listRef?.current;
          if (container) {
            const rows = container.querySelectorAll<HTMLElement>("[data-cipher-id]");
            for (const row of rows) {
              if (row.dataset.cipherId === nextId) {
                row.scrollIntoView({ block: "nearest" });
                break;
              }
            }
          }
        }
      } else if (action === "editItem" && cur.onEditItem) {
        e.preventDefault();
        cur.onEditItem();
      } else if (action === "newItem" && cur.onNewItem) {
        e.preventDefault();
        cur.onNewItem();
      } else if (action === "copyPassword" && cur.onCopyPassword) {
        e.preventDefault();
        cur.onCopyPassword();
      } else if (action === "copyUsername" && cur.onCopyUsername) {
        e.preventDefault();
        cur.onCopyUsername();
      } else if (action === "copyTotp" && cur.onCopyTotp) {
        e.preventDefault();
        cur.onCopyTotp();
      } else if (action === "toggleFavorite" && cur.onToggleFavorite) {
        e.preventDefault();
        cur.onToggleFavorite();
      } else if (action === "restoreItem" && cur.onRestoreItem) {
        e.preventDefault();
        cur.onRestoreItem();
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [options.enabled]);
}

/**
 * Applies single or Shift+click inclusive range selection against an ordered list of IDs.
 */
export function applyRangeToggle(
  orderedIds: readonly string[],
  current: ReadonlySet<string>,
  anchorId: string | null,
  targetId: string,
  shiftKey: boolean,
): Set<string> {
  const next = new Set(current);
  const shouldSelect = !current.has(targetId);

  if (shiftKey && anchorId) {
    const startIdx = orderedIds.indexOf(anchorId);
    const endIdx = orderedIds.indexOf(targetId);
    if (startIdx !== -1 && endIdx !== -1) {
      const [lo, hi] = startIdx <= endIdx ? [startIdx, endIdx] : [endIdx, startIdx];
      for (let i = lo; i <= hi; i++) {
        if (shouldSelect) next.add(orderedIds[i]);
        else next.delete(orderedIds[i]);
      }
      return next;
    }
  }

  if (shouldSelect) next.add(targetId);
  else next.delete(targetId);
  return next;
}
