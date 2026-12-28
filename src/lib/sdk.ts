import type {
  Kdf,
  PassphraseGeneratorRequest,
  PasswordGeneratorRequest,
  TotpResponse,
} from "@bitwarden/sdk-internal";
import * as bg from "@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.js";
import { wasmIsGzipped, wasmUrl } from "virtual:bitwarden-wasm-gz-url";
import {
  buildAccountCryptographicState,
  derivePrfSymmetricKey,
  getPasskeyPrfSalt,
  normalizeV2UpgradeToken,
} from "./passkeyCrypto";
import type {
  AccountKeysRaw,
  Cipher,
  CipherView,
  Folder,
  FolderView,
  PreloginResponse,
  SdkCipher,
  SdkCipherView,
  SdkFolder,
  SdkFolderView,
  V2UpgradeTokenRaw,
} from "./types";

export {
  buildAccountCryptographicState,
  derivePrfSymmetricKey,
  getPasskeyPrfSalt,
  normalizeV2UpgradeToken,
};

let initPromise: Promise<void> | null = null;

/**
 * Loads and instantiates the single browser Bitwarden Rust WASM module once.
 * Uses WebAssembly.instantiateStreaming when supported for minimal startup time.
 */
export function initBitwardenSdk(): Promise<void> {
  if (!initPromise) {
    initPromise = (async () => {
      const imports = {
        "./bitwarden_wasm_internal_bg.js": bg as unknown as WebAssembly.ModuleImports,
      };
      const response = await fetch(wasmUrl);
      if (!response.ok) {
        throw new Error(`Failed to fetch Bitwarden WASM (${response.status})`);
      }
      let instance: WebAssembly.Instance;
      if (wasmIsGzipped) {
        const rawBuf = await response.arrayBuffer();
        const header = new Uint8Array(rawBuf, 0, 4);
        const isStillGzipped = header[0] === 0x1f && header[1] === 0x8b;
        let wasmBytes = rawBuf;
        if (isStillGzipped) {
          if (typeof DecompressionStream !== "function") {
            throw new Error("Browser does not support DecompressionStream('gzip')");
          }
          const decompressed = new Blob([rawBuf])
            .stream()
            .pipeThrough(new DecompressionStream("gzip"));
          wasmBytes = await new Response(decompressed).arrayBuffer();
        }
        const loaded = await WebAssembly.instantiate(wasmBytes, imports);
        instance = loaded.instance;
      } else if (typeof WebAssembly.instantiateStreaming === "function") {
        try {
          const streamed = await WebAssembly.instantiateStreaming(response.clone(), imports);
          instance = streamed.instance;
        } catch {
          const bytes = await response.arrayBuffer();
          const loaded = await WebAssembly.instantiate(bytes, imports);
          instance = loaded.instance;
        }
      } else {
        const bytes = await response.arrayBuffer();
        const loaded = await WebAssembly.instantiate(bytes, imports);
        instance = loaded.instance;
      }
      bg.__wbg_set_wasm(instance.exports);
    })().catch((err) => {
      initPromise = null;
      throw err;
    });
  }
  return initPromise;
}

function assertIntInRange(name: string, val: unknown, min: number, max: number): number {
  if (typeof val !== "number" || !Number.isInteger(val) || val < min || val > max) {
    throw new Error(`Invalid server KDF parameter (${name})`);
  }
  return val;
}

export function buildKdfConfig(prelogin: PreloginResponse): Kdf {
  if (prelogin.kdf === 1) {
    return {
      argon2id: {
        iterations: assertIntInRange("kdfIterations", prelogin.kdfIterations, 1, 20),
        memory: assertIntInRange("kdfMemory", prelogin.kdfMemory, 15, 1024),
        parallelism: assertIntInRange("kdfParallelism", prelogin.kdfParallelism, 1, 16),
      },
    };
  }
  if (prelogin.kdf === 0) {
    return {
      pBKDF2: {
        iterations: assertIntInRange("kdfIterations", prelogin.kdfIterations, 5_000, 2_000_000),
      },
    };
  }
  throw new Error(`Unsupported KDF algorithm (${String(prelogin.kdf)})`);
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Derives the server authentication Master Password Hash using Bitwarden's official SDK:
 * - In secure contexts (HTTPS / localhost): PureCrypto.derive_kdf_material + WebCrypto 1-iter PBKDF2-SHA256
 * - In non-secure HTTP preview contexts where crypto.subtle is unavailable: falls back to
 *   Bitwarden SDK's pure-WASM KDF authentication hash derivation (zero custom crypto).
 */
export async function deriveMasterPasswordHash(
  password: string,
  email: string,
  kdf: Kdf,
): Promise<string> {
  await initBitwardenSdk();
  const normalizedEmail = email.trim().toLowerCase();

  if (globalThis.crypto?.subtle) {
    const enc = new TextEncoder();
    const passwordBytes = enc.encode(password);
    const emailBytes = enc.encode(normalizedEmail);
    const masterKey = bg.PureCrypto.derive_kdf_material(passwordBytes, emailBytes, kdf);
    const masterKeyCopy = new Uint8Array(masterKey.byteLength);
    masterKeyCopy.set(masterKey);
    try {
      const keyMaterial = await crypto.subtle.importKey(
        "raw",
        masterKeyCopy.buffer,
        "PBKDF2",
        false,
        ["deriveBits"],
      );
      const hashBits = await crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          hash: "SHA-256",
          salt: passwordBytes,
          iterations: 1,
        },
        keyMaterial,
        256,
      );
      const hashBytes = new Uint8Array(hashBits);
      try {
        return bytesToBase64(hashBytes);
      } finally {
        hashBytes.fill(0);
      }
    } finally {
      masterKey.fill(0);
      masterKeyCopy.fill(0);
      passwordBytes.fill(0);
    }
  }

  // Fallback for non-HTTPS LAN previews: derive bit-for-bit identical auth hash inside Bitwarden Rust WASM
  const managed = new bg.ManagedSettingsClient();
  const client = new bg.PasswordManagerClient(null, null, managed);
  try {
    const tmpUserKey = bg.PureCrypto.make_user_key_aes256_cbc_hmac();
    const tmpRsa = bg.PureCrypto.make_public_key_encryption_private_key(
      bg.PublicKeyEncryptionAlgorithm.RsaOaepSha1,
    );
    let tmpEncKey: string;
    let tmpEncPriv: string;
    try {
      tmpEncKey = bg.PureCrypto.encrypt_user_key_with_master_password(
        tmpUserKey,
        password,
        normalizedEmail,
        kdf,
      );
      tmpEncPriv = bg.PureCrypto.wrap_public_key_encryption_private_key(tmpRsa, tmpUserKey);
    } finally {
      tmpUserKey.fill(0);
      tmpRsa.fill(0);
    }

    await client.crypto().initialize_user_crypto({
      userId: bg.PureCrypto.new_guid() as never,
      kdfParams: kdf,
      email: normalizedEmail,
      accountCryptographicState: { V1: { private_key: tmpEncPriv as never } },
      method: {
        masterPasswordUnlock: {
          password,
          master_password_unlock: {
            kdf,
            masterKeyWrappedUserKey: tmpEncKey as never,
            salt: normalizedEmail,
          },
        },
      },
    });
    const res = await client.crypto().make_update_kdf(password, kdf);
    return String(res.masterPasswordAuthenticationData.masterPasswordAuthenticationHash);
  } finally {
    client.free();
    managed.free();
  }
}

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export interface PasskeyPrfKeySet {
  encryptedUserKey: string;
  encryptedPublicKey: string;
  encryptedPrivateKey: string;
}

/**
 * Unwraps the server-stored Passkey PRF keyset to recover the account UserKey (base64)
 * using Bitwarden's official PureCrypto WASM primitives (zero custom crypto).
 */
export async function unwrapUserKeyWithPrf(params: {
  prfOutput: ArrayBuffer | Uint8Array;
  encryptedPrivateKey: string;
  encryptedUserKey: string;
}): Promise<string> {
  await initBitwardenSdk();
  const prfKey = await derivePrfSymmetricKey(params.prfOutput);
  let privKey: Uint8Array | null = null;
  try {
    privKey = bg.PureCrypto.unwrap_public_key_encryption_private_key(
      params.encryptedPrivateKey,
      prfKey,
    );
    return String(
      bg.PureCrypto.decapsulate_key_unsigned(
        params.encryptedUserKey,
        privKey,
        bg.UnsignedSharedKeyNamespace.PasskeyPrf,
      ),
    );
  } finally {
    prfKey.fill(0);
    privKey?.fill(0);
  }
}

export interface EncryptedAttachmentPayload {
  encryptedFileName: string;
  encryptedKey: string;
  encryptedData: Uint8Array;
}

export interface EncryptedCipherPayload {
  cipher: Cipher;
  encryptedFor: string;
  encryptedByKeyId?: string;
}

export interface VaultCryptoSession {
  readonly sdkVersion: string;
  readonly hasMasterPassword: boolean;
  verifyMasterPassword(password: string): boolean;
  deriveMasterPasswordHash(password: string): Promise<string>;
  createPasskeyPrfKeySet(prfOutput: ArrayBuffer | Uint8Array): Promise<PasskeyPrfKeySet>;
  initOrgCrypto(orgKeys: Map<string, string>): Promise<void>;
  decryptCiphers(rawCiphers: Cipher[]): Promise<{ successes: CipherView[]; failures: Cipher[] }>;
  encryptCipher(view: CipherView): Promise<EncryptedCipherPayload>;
  encryptAttachment(
    cipherView: CipherView,
    rawCipher: Cipher | undefined,
    fileName: string,
    plainBytes: Uint8Array,
  ): Promise<EncryptedAttachmentPayload>;
  decryptAttachment(
    rawCipher: Cipher,
    attachment: NonNullable<CipherView["attachments"]>[number],
    encryptedBytes: Uint8Array,
  ): Uint8Array;
  decryptFolders(rawFolders: Folder[]): FolderView[];
  encryptFolder(view: FolderView): Folder;
  generateTotp(secret: string, timeMs?: number): TotpResponse;
  generatePassword(opts: PasswordGeneratorRequest): string;
  generatePassphrase(opts: PassphraseGeneratorRequest): string;
  destroy(): void;
}

export async function createVaultCryptoSession(params: {
  userId: string;
  email: string;
  masterPasswordSalt?: string | null;
  hasMasterPassword?: boolean;
  password?: string;
  decryptedUserKeyB64?: string;
  kdf: Kdf;
  encryptedUserKey?: string | null;
  encryptedPrivateKey?: string | null;
  accountKeys?: AccountKeysRaw | null;
  v2UpgradeToken?: V2UpgradeTokenRaw | null;
  origin?: string;
}): Promise<VaultCryptoSession> {
  await initBitwardenSdk();
  const baseOrigin = params.origin || window.location.origin;
  const managed = new bg.ManagedSettingsClient();
  const client = new bg.PasswordManagerClient(
    null,
    {
      identityUrl: `${baseOrigin}/identity`,
      apiUrl: `${baseOrigin}/api`,
      userAgent: "Lightwarden/0.2",
    },
    managed,
  );

  // Extract only non-secret config so returned closures NEVER retain params.password or params.decryptedUserKeyB64
  const normalizedEmail = params.email.trim().toLowerCase();
  const mpSalt =
    typeof params.masterPasswordSalt === "string" && params.masterPasswordSalt.length > 0
      ? params.masterPasswordSalt
      : normalizedEmail;
  const sessionKdf: Kdf = params.kdf;
  let sessionEncryptedUserKey: string | null = params.encryptedUserKey ?? null;
  const hasMasterPassword = params.hasMasterPassword !== false && Boolean(sessionEncryptedUserKey);
  const upgradeToken = normalizeV2UpgradeToken(params.v2UpgradeToken);

  let accountState = buildAccountCryptographicState({
    accountKeys: params.accountKeys,
    encryptedPrivateKey: params.encryptedPrivateKey,
  });

  // Vaultwarden accounts almost always include a wrapped RSA/ML-KEM private key.
  // If a very old V1 account lacks one, derive a throwaway wrapped key only in memory
  // so SDK crypto initialization succeeds for personal items.
  if (!accountState) {
    let userKey: Uint8Array | null = null;
    let ephemeralRsa: Uint8Array | null = null;
    try {
      if (params.decryptedUserKeyB64) {
        userKey = base64ToBytes(params.decryptedUserKeyB64);
      } else if (params.password && sessionEncryptedUserKey) {
        userKey = bg.PureCrypto.decrypt_user_key_with_master_password(
          sessionEncryptedUserKey,
          params.password,
          mpSalt,
          sessionKdf,
        );
      } else {
        throw new Error("Missing key material to initialize vault cryptography.");
      }
      ephemeralRsa = bg.PureCrypto.make_public_key_encryption_private_key(
        bg.PublicKeyEncryptionAlgorithm.RsaOaepSha1,
      );
      const wrappedPriv = bg.PureCrypto.wrap_public_key_encryption_private_key(
        ephemeralRsa,
        userKey,
      );
      accountState = { V1: { private_key: wrappedPriv as never } };
    } catch (err) {
      client.free();
      managed.free();
      throw err;
    } finally {
      userKey?.fill(0);
      ephemeralRsa?.fill(0);
    }
  }

  try {
    if (params.decryptedUserKeyB64) {
      await client.crypto().initialize_user_crypto({
        userId: params.userId as never,
        kdfParams: sessionKdf,
        email: normalizedEmail,
        accountCryptographicState: accountState,
        ...(upgradeToken ? { upgradeToken } : {}),
        method: {
          decryptedKey: {
            decrypted_user_key: params.decryptedUserKeyB64,
          },
        },
      });
    } else if (params.password && sessionEncryptedUserKey) {
      await client.crypto().initialize_user_crypto({
        userId: params.userId as never,
        kdfParams: sessionKdf,
        email: normalizedEmail,
        accountCryptographicState: accountState,
        ...(upgradeToken ? { upgradeToken } : {}),
        method: {
          masterPasswordUnlock: {
            password: params.password,
            master_password_unlock: {
              kdf: sessionKdf,
              masterKeyWrappedUserKey: sessionEncryptedUserKey as never,
              salt: mpSalt,
            },
          },
        },
      });
    } else {
      throw new Error("Missing credentials to unlock vault.");
    }
  } catch (err) {
    client.free();
    managed.free();
    throw err;
  }

  const sdkVersion = client.version();
  let destroyed = false;

  const assertAlive = () => {
    if (destroyed) throw new Error("Vault session is locked");
  };

  return {
    sdkVersion,
    hasMasterPassword,
    verifyMasterPassword(password: string): boolean {
      assertAlive();
      if (!password || !sessionEncryptedUserKey) return false;
      try {
        const unwrapped = bg.PureCrypto.decrypt_user_key_with_master_password(
          sessionEncryptedUserKey,
          password,
          mpSalt,
          sessionKdf,
        );
        unwrapped.fill(0);
        return true;
      } catch {
        return false;
      }
    },
    async deriveMasterPasswordHash(password: string): Promise<string> {
      assertAlive();
      return deriveMasterPasswordHash(password, mpSalt, sessionKdf);
    },
    async createPasskeyPrfKeySet(prfOutput: ArrayBuffer | Uint8Array): Promise<PasskeyPrfKeySet> {
      assertAlive();
      let prfKey: Uint8Array | null = null;
      let userKeyBytes: Uint8Array | null = null;
      let privKey: Uint8Array | null = null;
      let pubKey: Uint8Array | null = null;
      try {
        prfKey = await derivePrfSymmetricKey(prfOutput);
        const userKeyB64 = String(await client.crypto().get_user_encryption_key());
        userKeyBytes = base64ToBytes(userKeyB64);
        privKey = bg.PureCrypto.make_public_key_encryption_private_key(
          bg.PublicKeyEncryptionAlgorithm.RsaOaepSha1,
        );
        pubKey = bg.PureCrypto.derive_public_key_encryption_public_key(privKey);
        const encryptedPrivateKey = bg.PureCrypto.wrap_public_key_encryption_private_key(
          privKey,
          prfKey,
        );
        const encryptedPublicKey = bg.PureCrypto.wrap_public_key_encryption_public_key(
          pubKey,
          userKeyBytes,
        );
        const encryptedUserKey = String(
          bg.PureCrypto.encapsulate_key_unsigned(
            userKeyB64,
            bytesToBase64(pubKey),
            bg.UnsignedSharedKeyNamespace.PasskeyPrf,
          ),
        );
        return { encryptedUserKey, encryptedPublicKey, encryptedPrivateKey };
      } finally {
        prfKey?.fill(0);
        userKeyBytes?.fill(0);
        privKey?.fill(0);
        pubKey?.fill(0);
      }
    },
    async initOrgCrypto(orgKeys: Map<string, string>) {
      assertAlive();
      if (orgKeys.size === 0) return;
      await client.crypto().initialize_org_crypto({
        organizationKeys: orgKeys as unknown as Map<never, never>,
      });
    },
    async decryptCiphers(rawCiphers: Cipher[]) {
      assertAlive();
      const result = await client
        .vault()
        .ciphers()
        .decrypt_list_full_with_failures(rawCiphers as unknown as SdkCipher[]);
      return {
        successes: (result.successes ?? []) as unknown as CipherView[],
        failures: (result.failures ?? []) as unknown as Cipher[],
      };
    },
    async encryptCipher(view: CipherView) {
      assertAlive();
      const ctx = await client.vault().ciphers().encrypt(view as unknown as SdkCipherView);
      return {
        cipher: ctx.cipher as unknown as Cipher,
        encryptedFor: String(ctx.encryptedFor),
        ...(ctx.encryptedByKeyId ? { encryptedByKeyId: String(ctx.encryptedByKeyId) } : {}),
      };
    },
    async encryptAttachment(cipherView, rawCipher, fileName, plainBytes) {
      assertAlive();
      let wrappingKey: Uint8Array | null = null;
      let attKey: Uint8Array | null = null;
      try {
        if (typeof cipherView.key === "string" && cipherView.key) {
          wrappingKey = base64ToBytes(cipherView.key);
        } else if (cipherView.organizationId) {
          throw new Error(
            "Cannot attach files to a legacy organization item without a per-item key. Re-save the item first to upgrade its key.",
          );
        } else {
          const userKeyB64 = await client.crypto().get_user_encryption_key();
          const userKeyBytes = base64ToBytes(String(userKeyB64));
          try {
            wrappingKey = rawCipher?.key
              ? bg.PureCrypto.unwrap_symmetric_key(rawCipher.key as never, userKeyBytes)
              : userKeyBytes.slice();
          } finally {
            userKeyBytes.fill(0);
          }
        }
        attKey = bg.PureCrypto.make_user_key_aes256_cbc_hmac();
        const encryptedData = bg.PureCrypto.symmetric_encrypt_filedata(plainBytes, attKey);
        const encryptedFileName = bg.PureCrypto.symmetric_encrypt_string(fileName, wrappingKey);
        const encryptedKey = bg.PureCrypto.wrap_symmetric_key(attKey, wrappingKey);
        return { encryptedFileName, encryptedKey, encryptedData };
      } finally {
        attKey?.fill(0);
        wrappingKey?.fill(0);
      }
    },
    decryptAttachment(rawCipher, attachment, encryptedBytes) {
      assertAlive();
      return client
        .vault()
        .attachments()
        .decrypt_buffer(
          rawCipher as unknown as SdkCipher,
          attachment as never,
          encryptedBytes,
        );
    },
    decryptFolders(rawFolders: Folder[]) {
      assertAlive();
      return client
        .vault()
        .folders()
        .decrypt_list(rawFolders as unknown as SdkFolder[]) as unknown as FolderView[];
    },
    encryptFolder(view: FolderView) {
      assertAlive();
      return client
        .vault()
        .folders()
        .encrypt(view as unknown as SdkFolderView) as unknown as Folder;
    },
    generateTotp(secret: string, timeMs?: number) {
      assertAlive();
      return client.vault().totp().generate_totp(secret, timeMs ?? null);
    },
    generatePassword(opts: PasswordGeneratorRequest) {
      assertAlive();
      return client.generator().password(opts);
    },
    generatePassphrase(opts: PassphraseGeneratorRequest) {
      assertAlive();
      return client.generator().passphrase(opts);
    },
    destroy() {
      if (destroyed) return;
      destroyed = true;
      sessionEncryptedUserKey = null;
      try {
        client.free();
      } catch {
        // ignore double-free
      }
      try {
        managed.free();
      } catch {
        // ignore
      }
    },
  };
}

/**
 * Standalone generator usable even before unlocking or for quick testing.
 */
export async function generateStandalonePassword(opts: PasswordGeneratorRequest): Promise<string> {
  await initBitwardenSdk();
  const managed = new bg.ManagedSettingsClient();
  const client = new bg.PasswordManagerClient(null, null, managed);
  try {
    return client.generator().password(opts);
  } finally {
    client.free();
    managed.free();
  }
}

export async function generateStandalonePassphrase(opts: PassphraseGeneratorRequest): Promise<string> {
  await initBitwardenSdk();
  const managed = new bg.ManagedSettingsClient();
  const client = new bg.PasswordManagerClient(null, null, managed);
  try {
    return client.generator().passphrase(opts);
  } finally {
    client.free();
    managed.free();
  }
}
