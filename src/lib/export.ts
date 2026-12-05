import type { CipherView, FolderView } from "./types";

/**
 * Strips Unicode Bidi overrides, ASCII control characters, path separators,
 * and leading dots from attachment filenames before rendering or downloading.
 */
export function sanitizeFilename(raw?: string | null): string {
  const cleaned = (raw ?? "")
    .replace(/[\u0000-\u001f\u007f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "")
    .replace(/[/\\]+/g, "_")
    .replace(/^\.+/, "")
    .trim();
  return cleaned || "attachment";
}

/**
 * Produces an official Bitwarden-compatible unencrypted JSON export structure.
 * Excludes trashed items, organization items, and items with viewPassword === false.
 */
export function buildBitwardenJsonExport(
  folders: FolderView[],
  ciphers: CipherView[],
): string {
  const exportObj = {
    encrypted: false,
    folders: folders
      .filter((f) => Boolean(f.id))
      .map((f) => ({
        id: f.id,
        name: f.name,
      })),
    items: ciphers
      .filter((c) => !c.deletedDate && !c.organizationId && c.viewPassword !== false)
      .map((c) => ({
        id: c.id,
        organizationId: c.organizationId ?? null,
        folderId: c.folderId ?? null,
        type: c.type,
        reprompt: c.reprompt ?? 0,
        name: c.name,
        notes: c.notes ?? null,
        favorite: Boolean(c.favorite),
        fields: c.fields ?? [],
        login: c.login
          ? {
              uris: c.login.uris ?? [],
              username: c.login.username ?? null,
              password: c.login.password ?? null,
              totp: c.login.totp ?? null,
              fido2Credentials: c.login.fido2Credentials ?? [],
            }
          : undefined,
        secureNote: c.secureNote,
        card: c.card,
        identity: c.identity,
        sshKey: c.sshKey,
        collectionIds: c.collectionIds ?? [],
      })),
  };
  return JSON.stringify(exportObj, null, 2);
}

/**
 * Returns a safe metadata view of a cipher with secret values redacted.
 */
export function buildSafeMetadataView(
  cipher: CipherView,
  raw?: Record<string, unknown>,
): Record<string, unknown> {
  return {
    id: cipher.id ?? null,
    type: cipher.type,
    folderId: cipher.folderId ?? null,
    organizationId: cipher.organizationId ?? null,
    collectionIds: cipher.collectionIds ?? [],
    favorite: cipher.favorite,
    reprompt: cipher.reprompt,
    editAllowed: cipher.edit,
    viewPasswordAllowed: cipher.viewPassword,
    creationDate: cipher.creationDate,
    revisionDate: cipher.revisionDate,
    deletedDate: cipher.deletedDate ?? null,
    hasPerCipherKey: Boolean(raw?.key || cipher.key),
    hasPassword: Boolean(cipher.login?.password),
    hasTotp: Boolean(cipher.login?.totp),
    uriCount: cipher.login?.uris?.length ?? 0,
    passkeys: (cipher.login?.fido2Credentials ?? []).map((p) => ({
      rpId: p.rpId,
      rpName: p.rpName,
      userName: p.userName,
      creationDate: p.creationDate,
    })),
    customFieldCount: cipher.fields?.length ?? 0,
    attachmentCount: cipher.attachments?.length ?? 0,
    passwordHistoryCount: cipher.passwordHistory?.length ?? 0,
  };
}
