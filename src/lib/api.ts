import type {
  Cipher,
  Folder,
  PreloginResponse,
  RawSyncResponse,
  TokenResponse,
  TwoFactorChallenge,
  WebAuthnCredentialItem,
  WebAuthnOptionsResponse,
} from "./types";

export class ApiError extends Error {
  status: number;
  body?: unknown;

  constructor(message: string, status: number, body?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.body = body;
  }
}

function generateUuidV4(): string {
  if (typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

let cachedDeviceId: string | null = null;

export function getDeviceIdentifier(preferredId?: string | null): string {
  // Use persisted device UUID when 2FA Remember-Me is active, otherwise stable per-tab in-memory UUID
  if (preferredId) {
    cachedDeviceId = preferredId;
    return preferredId;
  }
  if (!cachedDeviceId) {
    cachedDeviceId = generateUuidV4();
  }
  return cachedDeviceId;
}

async function parseJsonSafe(res: Response): Promise<unknown> {
  const text = await res.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function extractErrorMessage(body: unknown, fallback: string): string {
  if (body && typeof body === "object") {
    const obj = body as Record<string, unknown>;
    if (typeof obj.error_description === "string" && obj.error_description) {
      return obj.error_description;
    }
    if (typeof obj.message === "string" && obj.message) {
      return obj.message;
    }
    if (obj.ErrorModel && typeof obj.ErrorModel === "object") {
      const em = obj.ErrorModel as Record<string, unknown>;
      if (typeof em.Message === "string" && em.Message) return em.Message;
    }
  }
  return fallback;
}

export async function prelogin(email: string, baseUrl = ""): Promise<PreloginResponse> {
  const res = await fetch(`${baseUrl}/identity/accounts/prelogin`, {
    method: "POST",
    headers: { ...CLIENT_HEADERS, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ email: email.trim().toLowerCase() }),
  });
  const body = (await parseJsonSafe(res)) as Record<string, unknown> | null;
  if (!res.ok || !body) {
    throw new ApiError(extractErrorMessage(body, `Prelogin failed (${res.status})`), res.status, body);
  }
  return {
    kdf: Number(body.kdf ?? body.Kdf ?? 0),
    kdfIterations: Number(body.kdfIterations ?? body.KdfIterations ?? 600000),
    kdfMemory: (body.kdfMemory ?? body.KdfMemory ?? null) as number | null,
    kdfParallelism: (body.kdfParallelism ?? body.KdfParallelism ?? null) as number | null,
  };
}

export type LoginResult =
  | { kind: "ok"; token: TokenResponse }
  | { kind: "twoFactor"; challenge: TwoFactorChallenge };

function encodeAuthEmailHeader(email: string): string {
  const bytes = new TextEncoder().encode(email.trim().toLowerCase());
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function sendTwoFactorEmail(params: {
  email: string;
  masterPasswordHash: string;
  baseUrl?: string;
}): Promise<void> {
  const res = await fetch(`${params.baseUrl ?? ""}/api/two-factor/send-email-login`, {
    method: "POST",
    headers: { ...CLIENT_HEADERS, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      email: params.email.trim().toLowerCase(),
      masterPasswordHash: params.masterPasswordHash,
    }),
  });
  if (!res.ok) {
    const body = await parseJsonSafe(res);
    throw new ApiError(extractErrorMessage(body, `Failed to send email code (${res.status})`), res.status, body);
  }
}

export async function loginWithPassword(params: {
  email: string;
  passwordHash: string;
  twoFactorToken?: string;
  twoFactorProvider?: number;
  twoFactorRemember?: boolean;
  deviceIdentifier?: string;
  baseUrl?: string;
}): Promise<LoginResult> {
  const normalizedEmail = params.email.trim().toLowerCase();
  const form = new URLSearchParams();
  form.set("scope", "api offline_access");
  form.set("client_id", "web");
  form.set("deviceType", "9"); // Chrome/Web
  form.set("deviceIdentifier", getDeviceIdentifier(params.deviceIdentifier));
  form.set("deviceName", "Lightwarden Web");
  form.set("grant_type", "password");
  form.set("username", normalizedEmail);
  form.set("password", params.passwordHash);

  if (params.twoFactorToken !== undefined && params.twoFactorProvider !== undefined) {
    // WebAuthn (provider 7) & Remember (provider 5) send raw strings; numeric OTPs strip spaces
    const tokenVal =
      params.twoFactorProvider === 7 || params.twoFactorProvider === 5
        ? params.twoFactorToken
        : params.twoFactorToken.replace(/\s+/g, "");
    form.set("twoFactorToken", tokenVal);
    form.set("twoFactorProvider", String(params.twoFactorProvider));
    form.set("twoFactorRemember", params.twoFactorRemember ? "1" : "0");
  }

  const res = await fetch(`${params.baseUrl ?? ""}/identity/connect/token`, {
    method: "POST",
    headers: {
      ...CLIENT_HEADERS,
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
      "Auth-Email": encodeAuthEmailHeader(normalizedEmail),
    },
    body: form.toString(),
  });

  const body = (await parseJsonSafe(res)) as Record<string, unknown> | null;

  if (res.status === 400 && body && body.TwoFactorProviders2) {
    const providersObj = body.TwoFactorProviders2 as Record<string, Record<string, unknown> | null>;
    const providers = Object.keys(providersObj)
      .map((k) => Number(k))
      .filter((n) => !Number.isNaN(n));
    return {
      kind: "twoFactor",
      challenge: {
        required: true,
        providers,
        providersData: providersObj,
        errorDescription: typeof body.error_description === "string" ? body.error_description : undefined,
      },
    };
  }

  if (!res.ok || !body || typeof body.access_token !== "string") {
    throw new ApiError(
      extractErrorMessage(body, `Sign in failed (${res.status})`),
      res.status,
      body,
    );
  }

  return { kind: "ok", token: body as unknown as TokenResponse };
}

export async function loginWithSsoCode(params: {
  email: string;
  code: string;
  codeVerifier: string;
  redirectUri: string;
  twoFactorToken?: string;
  twoFactorProvider?: number;
  twoFactorRemember?: boolean;
  deviceIdentifier?: string;
}): Promise<LoginResult> {
  const normalizedEmail = params.email.trim().toLowerCase();
  const form = new URLSearchParams();
  form.set("scope", "api offline_access");
  form.set("client_id", "web");
  form.set("deviceType", "9");
  form.set("deviceIdentifier", getDeviceIdentifier(params.deviceIdentifier));
  form.set("deviceName", "Lightwarden Web");
  form.set("grant_type", "authorization_code");
  form.set("code", params.code);
  form.set("code_verifier", params.codeVerifier);
  form.set("redirect_uri", params.redirectUri);
  if (params.twoFactorToken !== undefined && params.twoFactorProvider !== undefined) {
    form.set("twoFactorToken", params.twoFactorToken);
    form.set("twoFactorProvider", String(params.twoFactorProvider));
    form.set("twoFactorRemember", params.twoFactorRemember ? "1" : "0");
  }
  const res = await fetch("/identity/connect/token", {
    method: "POST",
    headers: {
      ...CLIENT_HEADERS,
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
      "Auth-Email": encodeAuthEmailHeader(normalizedEmail),
    },
    body: form.toString(),
  });
  const body = (await parseJsonSafe(res)) as Record<string, unknown> | null;
  if (res.status === 400 && body && body.TwoFactorProviders2) {
    const providersObj = body.TwoFactorProviders2 as Record<string, Record<string, unknown> | null>;
    return { kind: "twoFactor", challenge: {
      required: true,
      providers: Object.keys(providersObj).map(Number).filter((n) => !Number.isNaN(n)),
      providersData: providersObj,
      errorDescription: typeof body.error_description === "string" ? body.error_description : undefined,
    } };
  }
  if (!res.ok || !body || typeof body.access_token !== "string") {
    throw new ApiError(extractErrorMessage(body, `SSO sign in failed (${res.status})`), res.status, body);
  }
  return { kind: "ok", token: body as unknown as TokenResponse };
}

export async function getWebAuthnLoginAssertionOptions(
  baseUrl = "",
): Promise<WebAuthnOptionsResponse> {
  const res = await fetch(`${baseUrl}/identity/accounts/webauthn/assertion-options`, {
    method: "GET",
    headers: { ...CLIENT_HEADERS, Accept: "application/json" },
    cache: "no-store",
  });
  const body = (await parseJsonSafe(res)) as Record<string, unknown> | null;
  if (!res.ok || !body || typeof body.token !== "string" || !body.options || typeof body.options !== "object") {
    throw new ApiError(
      extractErrorMessage(body, `Passkey sign-in is not available (${res.status})`),
      res.status,
      body,
    );
  }
  return {
    options: body.options as Record<string, unknown>,
    token: body.token,
  };
}

export async function loginWithPasskey(params: {
  token: string;
  deviceResponse: Record<string, unknown>;
  deviceIdentifier?: string;
  baseUrl?: string;
}): Promise<TokenResponse> {
  const ext = params.deviceResponse.extensions;
  if (ext && typeof ext === "object" && "prf" in (ext as Record<string, unknown>)) {
    throw new Error("Refusing to send WebAuthn PRF output to the server.");
  }
  const form = new URLSearchParams();
  form.set("scope", "api offline_access");
  form.set("client_id", "web");
  form.set("deviceType", "9");
  form.set("deviceIdentifier", getDeviceIdentifier(params.deviceIdentifier));
  form.set("deviceName", "Lightwarden Web");
  form.set("grant_type", "webauthn");
  form.set("token", params.token);
  form.set("deviceResponse", JSON.stringify(params.deviceResponse));

  const res = await fetch(`${params.baseUrl ?? ""}/identity/connect/token`, {
    method: "POST",
    headers: {
      ...CLIENT_HEADERS,
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: form.toString(),
  });
  const body = (await parseJsonSafe(res)) as Record<string, unknown> | null;
  if (!res.ok || !body || typeof body.access_token !== "string") {
    throw new ApiError(
      extractErrorMessage(body, `Passkey sign-in failed (${res.status})`),
      res.status,
      body,
    );
  }
  return body as unknown as TokenResponse;
}

export async function refreshAccessToken(
  refreshToken: string,
  baseUrl = "",
): Promise<TokenResponse> {
  const form = new URLSearchParams();
  form.set("grant_type", "refresh_token");
  form.set("client_id", "web");
  form.set("refresh_token", refreshToken);

  const res = await fetch(`${baseUrl}/identity/connect/token`, {
    method: "POST",
    headers: {
      ...CLIENT_HEADERS,
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: form.toString(),
  });
  const body = (await parseJsonSafe(res)) as Record<string, unknown> | null;
  if (!res.ok || !body || typeof body.access_token !== "string") {
    throw new ApiError(extractErrorMessage(body, `Token refresh failed (${res.status})`), res.status, body);
  }
  return body as unknown as TokenResponse;
}

const CLIENT_HEADERS: Record<string, string> = {
  "Bitwarden-Client-Name": "web",
  "Bitwarden-Client-Version": "2026.12.0",
};

async function apiRequest<T>(
  path: string,
  accessToken: string,
  options: { method?: string; body?: unknown; baseUrl?: string } = {},
): Promise<T> {
  const headers: Record<string, string> = {
    ...CLIENT_HEADERS,
    Authorization: `Bearer ${accessToken}`,
    Accept: "application/json",
  };
  let bodyStr: string | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    bodyStr = JSON.stringify(options.body);
  }
  const res = await fetch(`${options.baseUrl ?? ""}${path}`, {
    method: options.method ?? "GET",
    headers,
    body: bodyStr,
  });
  const parsed = await parseJsonSafe(res);
  if (!res.ok) {
    throw new ApiError(extractErrorMessage(parsed, `API error (${res.status})`), res.status, parsed);
  }
  return parsed as T;
}

export function syncVault(accessToken: string, baseUrl = ""): Promise<RawSyncResponse> {
  return apiRequest<RawSyncResponse>("/api/sync", accessToken, { baseUrl });
}

/**
 * Normalizes a raw Vaultwarden /api/sync cipher object for @bitwarden/sdk-internal.
 */
export function normalizeRawCipherForSdk(raw: Record<string, unknown>): Cipher {
  const now = new Date().toISOString();
  return {
    ...(raw as unknown as Cipher),
    collectionIds: Array.isArray(raw.collectionIds) ? (raw.collectionIds as string[]) : [],
    favorite: Boolean(raw.favorite),
    reprompt: typeof raw.reprompt === "number" ? raw.reprompt : 0,
    organizationUseTotp: Boolean(raw.organizationUseTotp),
    edit: raw.edit !== false,
    viewPassword: raw.viewPassword !== false,
    creationDate: typeof raw.creationDate === "string" && raw.creationDate ? raw.creationDate : now,
    revisionDate: typeof raw.revisionDate === "string" && raw.revisionDate ? raw.revisionDate : now,
  };
}

export function normalizeRawFolderForSdk(raw: Record<string, unknown>): Folder {
  return {
    id: typeof raw.id === "string" ? raw.id : undefined,
    name: String(raw.name ?? ""),
    revisionDate:
      typeof raw.revisionDate === "string" && raw.revisionDate
        ? raw.revisionDate
        : new Date().toISOString(),
  };
}

/**
 * Serializes an SDK-encrypted Cipher for Vaultwarden POST/PUT /api/ciphers.
 * Preserves unknown server-side metadata fields from originalRaw without overwriting
 * attachments (which are managed via dedicated attachment endpoints).
 */
export function serializeCipherForVaultwarden(
  encrypted: Cipher,
  encryptedFor: string,
  originalRaw?: Record<string, unknown>,
  encryptedByKeyId?: string,
): Record<string, unknown> {
  const isV2Blob = typeof encrypted.data === "string" && encrypted.data.length > 0;
  const payload: Record<string, unknown> = {
    type: encrypted.type,
    folderId: encrypted.folderId ?? null,
    organizationId: encrypted.organizationId ?? null,
    favorite: Boolean(encrypted.favorite),
    reprompt: encrypted.reprompt ?? 0,
    key: encrypted.key ?? null,
    encryptedFor,
    ...(encryptedByKeyId ? { encryptedByKeyId } : {}),
    ...(isV2Blob
      ? { data: encrypted.data }
      : {
          name: encrypted.name ?? null,
          notes: encrypted.notes ?? null,
          login: encrypted.login ?? null,
          card: encrypted.card ?? null,
          identity: encrypted.identity ?? null,
          secureNote: encrypted.secureNote ?? null,
          sshKey: encrypted.sshKey ?? null,
          fields: encrypted.fields ?? null,
          passwordHistory: encrypted.passwordHistory ?? null,
        }),
  };

  // CRITICAL: When upgrading a legacy cipher (no original key) that already has attachments
  // to a new per-cipher key, Vaultwarden MUST receive re-encrypted attachment metadata
  // (`attachments2`) or all existing attachments become permanently undecryptable.
  const hadKey = typeof originalRaw?.key === "string" && originalRaw.key.length > 0;
  const hasNewKey = typeof encrypted.key === "string" && encrypted.key.length > 0;
  const rawAtts = Array.isArray(originalRaw?.attachments)
    ? (originalRaw.attachments as Array<Record<string, unknown>>)
    : [];
  if (!hadKey && hasNewKey && rawAtts.length > 0) {
    const hasLegacyV1Attachment = rawAtts.some((a) => !a || typeof a.key !== "string" || !a.key);
    if (hasLegacyV1Attachment) {
      throw new Error(
        "This legacy item has v1 attachments that cannot be safely re-keyed in place. Download and re-upload attachments before editing.",
      );
    }
    const encAtts = Array.isArray(encrypted.attachments) ? encrypted.attachments : [];
    const attachments2: Record<string, { fileName: string; key: string }> = {};
    for (const att of encAtts) {
      if (att.id && att.fileName && att.key) {
        attachments2[att.id] = { fileName: att.fileName, key: att.key };
      }
    }
    if (Object.keys(attachments2).length !== rawAtts.length) {
      throw new Error("Refusing to re-key item: attachment metadata mismatch.");
    }
    payload.attachments2 = attachments2;
  }

  if (originalRaw?.revisionDate && typeof originalRaw.revisionDate === "string") {
    payload.lastKnownRevisionDate = originalRaw.revisionDate;
  }

  return payload;
}

/**
 * Updates folder and favorite metadata via PUT /api/ciphers/{id}/partial without
 * re-encrypting or re-keying the cipher (safe for legacy and read-only org ciphers).
 */
export function updateCipherPartial(
  accessToken: string,
  id: string,
  partial: { folderId: string | null; favorite: boolean },
  baseUrl = "",
): Promise<void> {
  return apiRequest(`/api/ciphers/${encodeURIComponent(id)}/partial`, accessToken, {
    method: "PUT",
    body: partial,
    baseUrl,
  });
}

export function createCipher(
  accessToken: string,
  encrypted: Cipher,
  encryptedFor: string,
  baseUrl = "",
  encryptedByKeyId?: string,
): Promise<Record<string, unknown>> {
  const payload = serializeCipherForVaultwarden(encrypted, encryptedFor, undefined, encryptedByKeyId);
  if (encrypted.organizationId) {
    return apiRequest("/api/ciphers/create", accessToken, {
      method: "POST",
      body: { cipher: payload, collectionIds: encrypted.collectionIds ?? [] },
      baseUrl,
    });
  }
  return apiRequest("/api/ciphers", accessToken, {
    method: "POST",
    body: payload,
    baseUrl,
  });
}

export function updateCipher(
  accessToken: string,
  id: string,
  encrypted: Cipher,
  encryptedFor: string,
  originalRaw?: Record<string, unknown>,
  baseUrl = "",
  encryptedByKeyId?: string,
): Promise<Record<string, unknown>> {
  const payload = serializeCipherForVaultwarden(encrypted, encryptedFor, originalRaw, encryptedByKeyId);
  return apiRequest(`/api/ciphers/${encodeURIComponent(id)}`, accessToken, {
    method: "PUT",
    body: payload,
    baseUrl,
  });
}

export function softDeleteCipher(accessToken: string, id: string, baseUrl = ""): Promise<void> {
  return apiRequest(`/api/ciphers/${encodeURIComponent(id)}/delete`, accessToken, {
    method: "PUT",
    baseUrl,
  });
}

export function restoreCipher(accessToken: string, id: string, baseUrl = ""): Promise<Record<string, unknown>> {
  return apiRequest(`/api/ciphers/${encodeURIComponent(id)}/restore`, accessToken, {
    method: "PUT",
    baseUrl,
  });
}

export function permanentDeleteCipher(accessToken: string, id: string, baseUrl = ""): Promise<void> {
  return apiRequest(`/api/ciphers/${encodeURIComponent(id)}`, accessToken, {
    method: "DELETE",
    baseUrl,
  });
}

export function bulkMoveCiphers(
  accessToken: string,
  ids: string[],
  folderId: string | null,
  baseUrl = "",
): Promise<void> {
  return apiRequest("/api/ciphers/move", accessToken, {
    method: "PUT",
    body: { ids, folderId },
    baseUrl,
  });
}

export function bulkSoftDeleteCiphers(
  accessToken: string,
  ids: string[],
  baseUrl = "",
): Promise<void> {
  return apiRequest("/api/ciphers/delete", accessToken, {
    method: "PUT",
    body: { ids },
    baseUrl,
  });
}

export function bulkRestoreCiphers(
  accessToken: string,
  ids: string[],
  baseUrl = "",
): Promise<void> {
  return apiRequest("/api/ciphers/restore", accessToken, {
    method: "PUT",
    body: { ids },
    baseUrl,
  });
}

export function createFolder(
  accessToken: string,
  encryptedName: string,
  baseUrl = "",
): Promise<Record<string, unknown>> {
  return apiRequest("/api/folders", accessToken, {
    method: "POST",
    body: { name: encryptedName },
    baseUrl,
  });
}

export function updateFolder(
  accessToken: string,
  id: string,
  encryptedName: string,
  baseUrl = "",
): Promise<Record<string, unknown>> {
  return apiRequest(`/api/folders/${encodeURIComponent(id)}`, accessToken, {
    method: "PUT",
    body: { name: encryptedName },
    baseUrl,
  });
}

export function deleteFolder(accessToken: string, id: string, baseUrl = ""): Promise<void> {
  return apiRequest(`/api/folders/${encodeURIComponent(id)}`, accessToken, {
    method: "DELETE",
    baseUrl,
  });
}

export interface CreateAttachmentSlotResponse {
  attachmentId: string;
  url?: string;
  fileUploadType?: number;
  cipherResponse?: Record<string, unknown>;
}

/**
 * Uploads an encrypted attachment using Bitwarden/Vaultwarden's v2 two-step protocol:
 * 1) POST /api/ciphers/{id}/attachment/v2 (creates slot with encrypted filename & key)
 * 2) POST /api/ciphers/{id}/attachment/{attachmentId} (multipart encrypted bytes)
 */
/**
 * Resolves a server-supplied attachment URL against the active vault origin and
 * verifies strict origin equality before ever attaching a Bearer token.
 */
export function resolveVaultAttachmentUrl(
  rawUrl: string,
  baseUrl = "",
): { url: string; sameOrigin: boolean } {
  const originBase = baseUrl || (typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1");
  const expectedOrigin = new URL(originBase).origin;
  const trimmed = rawUrl.trim();
  if (!trimmed) throw new Error("Empty attachment URL");
  const parsed = new URL(trimmed, expectedOrigin);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Disallowed attachment URL scheme: ${parsed.protocol}`);
  }
  return {
    url: parsed.href,
    sameOrigin: parsed.origin === expectedOrigin,
  };
}

export async function uploadAttachment(
  accessToken: string,
  cipherId: string,
  payload: { encryptedFileName: string; encryptedKey: string; encryptedData: Uint8Array },
  baseUrl = "",
): Promise<CreateAttachmentSlotResponse> {
  const slot = await apiRequest<CreateAttachmentSlotResponse>(
    `/api/ciphers/${encodeURIComponent(cipherId)}/attachment/v2`,
    accessToken,
    {
      method: "POST",
      body: {
        fileName: payload.encryptedFileName,
        fileSize: payload.encryptedData.byteLength,
        key: payload.encryptedKey,
      },
      baseUrl,
    },
  );

  const form = new FormData();
  const dataCopy = new Uint8Array(payload.encryptedData.byteLength);
  dataCopy.set(payload.encryptedData);
  form.append("data", new Blob([dataCopy.buffer], { type: "application/octet-stream" }), "attachment");

  const rawUploadUrl =
    slot.fileUploadType === 0 || !slot.url
      ? `/api/ciphers/${encodeURIComponent(cipherId)}/attachment/${encodeURIComponent(slot.attachmentId)}`
      : slot.url;
  const target = resolveVaultAttachmentUrl(rawUploadUrl, baseUrl);
  const uploadHeaders: Record<string, string> = {};
  if (target.sameOrigin) {
    Object.assign(uploadHeaders, CLIENT_HEADERS, { Authorization: `Bearer ${accessToken}` });
  }

  const uploadRes = await fetch(target.url, {
    method: "POST",
    headers: uploadHeaders,
    body: form,
  });

  if (!uploadRes.ok) {
    const body = await parseJsonSafe(uploadRes);
    // Clean up orphaned attachment slot on upload failure
    try {
      await deleteAttachment(accessToken, cipherId, slot.attachmentId, baseUrl);
    } catch {
      // ignore cleanup error
    }
    throw new ApiError(
      extractErrorMessage(body, `Attachment upload failed (${uploadRes.status})`),
      uploadRes.status,
      body,
    );
  }

  return slot;
}

export async function downloadAttachmentBytes(
  accessToken: string,
  cipherId: string,
  attachmentId: string,
  fallbackUrl?: string | null,
  baseUrl = "",
): Promise<Uint8Array> {
  let downloadUrl = fallbackUrl || "";
  try {
    const meta = await apiRequest<{ url?: string }>(
      `/api/ciphers/${encodeURIComponent(cipherId)}/attachment/${encodeURIComponent(attachmentId)}`,
      accessToken,
      { baseUrl },
    );
    if (meta?.url) downloadUrl = meta.url;
  } catch (err) {
    if (!downloadUrl) throw err;
  }

  const target = resolveVaultAttachmentUrl(downloadUrl, baseUrl);
  const res = await fetch(target.url, {
    headers: target.sameOrigin
      ? { ...CLIENT_HEADERS, Authorization: `Bearer ${accessToken}` }
      : undefined,
  });
  if (!res.ok) {
    throw new ApiError(`Attachment download failed (${res.status})`, res.status);
  }
  return new Uint8Array(await res.arrayBuffer());
}

export function deleteAttachment(
  accessToken: string,
  cipherId: string,
  attachmentId: string,
  baseUrl = "",
): Promise<void> {
  return apiRequest(
    `/api/ciphers/${encodeURIComponent(cipherId)}/attachment/${encodeURIComponent(attachmentId)}`,
    accessToken,
    { method: "DELETE", baseUrl },
  );
}

// ---------------------------------------------------------------------------
// Vaultwarden 1.38+ Passkey Login Credential Management (/api/webauthn)
// ---------------------------------------------------------------------------

export async function listWebAuthnCredentials(
  accessToken: string,
  baseUrl = "",
): Promise<WebAuthnCredentialItem[]> {
  const res = await apiRequest<{ data?: WebAuthnCredentialItem[] }>("/api/webauthn", accessToken, {
    baseUrl,
  });
  return Array.isArray(res?.data) ? res.data : [];
}

export function getWebAuthnAttestationOptions(
  accessToken: string,
  masterPasswordHash: string,
  baseUrl = "",
): Promise<WebAuthnOptionsResponse> {
  return apiRequest<WebAuthnOptionsResponse>("/api/webauthn/attestation-options", accessToken, {
    method: "POST",
    body: { masterPasswordHash },
    baseUrl,
  });
}

export function getWebAuthnUpdateAssertionOptions(
  accessToken: string,
  masterPasswordHash: string,
  baseUrl = "",
): Promise<WebAuthnOptionsResponse> {
  return apiRequest<WebAuthnOptionsResponse>("/api/webauthn/assertion-options", accessToken, {
    method: "POST",
    body: { masterPasswordHash },
    baseUrl,
  });
}

export async function createWebAuthnCredential(
  accessToken: string,
  payload: {
    name: string;
    token: string;
    deviceResponse: Record<string, unknown>;
    supportsPrf: boolean;
    encryptedUserKey?: string;
    encryptedPublicKey?: string;
    encryptedPrivateKey?: string;
  },
  baseUrl = "",
): Promise<WebAuthnCredentialItem> {
  const ext = payload.deviceResponse.extensions;
  if (ext && typeof ext === "object" && "prf" in (ext as Record<string, unknown>)) {
    throw new Error("Refusing to send WebAuthn PRF output to the server.");
  }
  return apiRequest<WebAuthnCredentialItem>("/api/webauthn", accessToken, {
    method: "POST",
    body: payload,
    baseUrl,
  });
}

export async function enableWebAuthnCredentialEncryption(
  accessToken: string,
  payload: {
    token: string;
    deviceResponse: Record<string, unknown>;
    encryptedUserKey: string;
    encryptedPublicKey: string;
    encryptedPrivateKey: string;
  },
  baseUrl = "",
): Promise<void> {
  const ext = payload.deviceResponse.extensions;
  if (ext && typeof ext === "object" && "prf" in (ext as Record<string, unknown>)) {
    throw new Error("Refusing to send WebAuthn PRF output to the server.");
  }
  return apiRequest<void>("/api/webauthn", accessToken, {
    method: "PUT",
    body: payload,
    baseUrl,
  });
}

export function deleteWebAuthnCredential(
  accessToken: string,
  credentialId: string,
  masterPasswordHash: string,
  baseUrl = "",
): Promise<void> {
  return apiRequest<void>(
    `/api/webauthn/${encodeURIComponent(credentialId)}/delete`,
    accessToken,
    {
      method: "POST",
      body: { masterPasswordHash },
      baseUrl,
    },
  );
}
