import type { V2UpgradeToken, WrappedAccountCryptographicState } from "@bitwarden/sdk-internal";
import type { AccountKeysRaw, V2UpgradeTokenRaw } from "./types";

const PASSKEY_PRF_SALT_LABEL = "passwordless-login";

/**
 * Bitwarden's canonical WebAuthn PRF evaluation salt: SHA-256("passwordless-login").
 * Matches WebAuthnLoginPrfKeyService.getLoginWithPrfSalt() in bitwarden/clients.
 */
export async function getPasskeyPrfSalt(): Promise<Uint8Array<ArrayBuffer>> {
  if (!globalThis.crypto?.subtle) {
    throw new Error("WebAuthn PRF requires a secure context (HTTPS or localhost).");
  }
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(PASSKEY_PRF_SALT_LABEL),
  );
  return new Uint8Array(digest);
}

/**
 * Stretches a 32-byte WebAuthn PRF output into a 64-byte AES-256-CBC-HMAC key using
 * RFC 5869 §2.3 HKDF-Expand with info="enc" (32B) || info="mac" (32B), matching
 * Bitwarden's WebAuthnLoginPrfKeyService.createSymmetricKeyFromPrf() bit-for-bit.
 */
export async function derivePrfSymmetricKey(
  prfOutput: ArrayBuffer | Uint8Array,
): Promise<Uint8Array> {
  if (!globalThis.crypto?.subtle) {
    throw new Error("WebAuthn PRF requires a secure context (HTTPS or localhost).");
  }
  const rawPrf = prfOutput instanceof Uint8Array ? prfOutput : new Uint8Array(prfOutput);
  if (rawPrf.byteLength < 32) {
    throw new Error("Authenticator returned an invalid WebAuthn PRF output length.");
  }
  const prkCopy = new Uint8Array(rawPrf.byteLength);
  prkCopy.set(rawPrf);
  try {
    const hmacKey = await crypto.subtle.importKey(
      "raw",
      prkCopy.buffer,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const enc = new TextEncoder();
    const encInfo = enc.encode("enc");
    const macInfo = enc.encode("mac");
    const encInput = new Uint8Array(encInfo.length + 1);
    encInput.set(encInfo);
    encInput[encInfo.length] = 0x01;
    const macInput = new Uint8Array(macInfo.length + 1);
    macInput.set(macInfo);
    macInput[macInfo.length] = 0x01;

    const [encBlock, macBlock] = await Promise.all([
      crypto.subtle.sign("HMAC", hmacKey, encInput),
      crypto.subtle.sign("HMAC", hmacKey, macInput),
    ]);
    const encBytes = new Uint8Array(encBlock);
    const macBytes = new Uint8Array(macBlock);
    try {
      const stretched = new Uint8Array(64);
      stretched.set(encBytes, 0);
      stretched.set(macBytes, 32);
      return stretched;
    } finally {
      encBytes.fill(0);
      macBytes.fill(0);
    }
  } finally {
    prkCopy.fill(0);
  }
}

/**
 * Normalizes a Vaultwarden 1.38+ V2UpgradeToken (camelCase, snake_case, or PascalCase).
 */
export function normalizeV2UpgradeToken(
  raw: V2UpgradeTokenRaw | null | undefined,
): V2UpgradeToken | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const k1 = raw.wrapped_user_key_1 ?? raw.wrappedUserKey1 ?? raw.WrappedUserKey1;
  const k2 = raw.wrapped_user_key_2 ?? raw.wrappedUserKey2 ?? raw.WrappedUserKey2;
  if (typeof k1 === "string" && k1 && typeof k2 === "string" && k2) {
    return {
      wrapped_user_key_1: k1 as never,
      wrapped_user_key_2: k2 as never,
    };
  }
  return undefined;
}

/**
 * Builds V2 or V1 WrappedAccountCryptographicState from Vaultwarden 1.38+ accountKeys / privateKey,
 * handling both camelCase (/api/sync) and PascalCase (/identity/connect/token) payloads.
 */
export function buildAccountCryptographicState(params: {
  accountKeys?: AccountKeysRaw | null;
  encryptedPrivateKey?: string | null;
}): WrappedAccountCryptographicState | null {
  const ak = params.accountKeys;
  const pke = ak?.publicKeyEncryptionKeyPair ?? ak?.PublicKeyEncryptionKeyPair;
  const sig = ak?.signatureKeyPair ?? ak?.SignatureKeyPair;
  const sec = ak?.securityState ?? ak?.SecurityState;

  const wrappedPrivateKey = pke?.wrappedPrivateKey ?? pke?.WrappedPrivateKey ?? null;
  const signedPublicKey = pke?.signedPublicKey ?? pke?.SignedPublicKey ?? null;
  const wrappedSigningKey = sig?.wrappedSigningKey ?? sig?.WrappedSigningKey ?? null;
  const securityState = sec?.securityState ?? sec?.SecurityState ?? null;

  if (wrappedPrivateKey && signedPublicKey && wrappedSigningKey && securityState) {
    return {
      V2: {
        private_key: wrappedPrivateKey as never,
        signed_public_key: signedPublicKey as never,
        signing_key: wrappedSigningKey as never,
        security_state: securityState,
      },
    };
  }

  const v1Priv = wrappedPrivateKey || params.encryptedPrivateKey || null;
  if (v1Priv) {
    return { V1: { private_key: v1Priv as never } };
  }
  return null;
}
