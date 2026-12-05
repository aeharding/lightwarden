/**
 * WebAuthn / FIDO2 Hardware Security Key 2FA helper compatible with Vaultwarden (provider = 7).
 * Handles base64url decoding of PublicKeyCredentialRequestOptions and serializes the
 * PublicKeyCredential assertion to the exact JSON format expected by webauthn-rs.
 */

export function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(padLen);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64Url(input: ArrayBuffer | Uint8Array): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    window.isSecureContext &&
    typeof PublicKeyCredential !== "undefined" &&
    typeof navigator.credentials?.get === "function"
  );
}

interface RawWebAuthnAllowCredential {
  id: string;
  type: PublicKeyCredentialType;
  transports?: AuthenticatorTransport[];
}

interface RawPublicKeyOptions {
  challenge: string;
  rpId?: string;
  timeout?: number;
  userVerification?: UserVerificationRequirement;
  allowCredentials?: RawWebAuthnAllowCredential[];
  extensions?: AuthenticationExtensionsClientInputs;
}

export function parseWebAuthnRequestOptions(
  providerData: Record<string, unknown> | null | undefined,
): PublicKeyCredentialRequestOptions {
  if (!providerData || typeof providerData !== "object") {
    throw new Error("Server did not return a WebAuthn challenge.");
  }

  // Vaultwarden wraps the options under { publicKey: { ... } }, while some Bitwarden versions
  // place challenge/allowCredentials directly or inside a JSON-encoded `data` string.
  let rawObj: Record<string, unknown> = providerData;
  if (typeof providerData.data === "string") {
    try {
      rawObj = JSON.parse(providerData.data) as Record<string, unknown>;
    } catch {
      throw new Error("Malformed WebAuthn challenge JSON from server.");
    }
  }
  const pk = (
    rawObj.publicKey && typeof rawObj.publicKey === "object" ? rawObj.publicKey : rawObj
  ) as unknown as RawPublicKeyOptions;

  if (!pk || typeof pk.challenge !== "string") {
    throw new Error("Invalid WebAuthn challenge payload from server.");
  }

  const options: PublicKeyCredentialRequestOptions = {
    challenge: base64UrlToBytes(pk.challenge),
    timeout: typeof pk.timeout === "number" ? pk.timeout : 60000,
    userVerification: pk.userVerification ?? "discouraged",
  };

  if (typeof pk.rpId === "string" && pk.rpId) {
    options.rpId = pk.rpId;
  }

  if (Array.isArray(pk.allowCredentials)) {
    options.allowCredentials = pk.allowCredentials.map((cred) => ({
      id: base64UrlToBytes(cred.id),
      type: cred.type || "public-key",
      ...(Array.isArray(cred.transports) && cred.transports.length > 0
        ? { transports: cred.transports }
        : {}),
    }));
  }

  if (pk.extensions && typeof pk.extensions === "object") {
    options.extensions = pk.extensions;
  }

  return options;
}

export function serializeAssertionForVaultwarden(credential: PublicKeyCredential): string {
  const response = credential.response as AuthenticatorAssertionResponse;
  const payload: Record<string, unknown> = {
    id: credential.id,
    rawId: bytesToBase64Url(credential.rawId),
    type: credential.type,
    response: {
      authenticatorData: bytesToBase64Url(response.authenticatorData),
      clientDataJSON: bytesToBase64Url(response.clientDataJSON),
      signature: bytesToBase64Url(response.signature),
      ...(response.userHandle ? { userHandle: bytesToBase64Url(response.userHandle) } : {}),
    },
    extensions:
      typeof credential.getClientExtensionResults === "function"
        ? credential.getClientExtensionResults()
        : {},
  };
  return JSON.stringify(payload);
}

export async function runWebAuthnAssertion(
  providerData: Record<string, unknown> | null | undefined,
): Promise<string> {
  if (!isWebAuthnSupported()) {
    throw new Error(
      "Hardware security keys (WebAuthn) require HTTPS (or localhost) in your browser.",
    );
  }
  const publicKey = parseWebAuthnRequestOptions(providerData);
  const cred = await navigator.credentials.get({ publicKey });
  if (!cred || !(cred instanceof PublicKeyCredential)) {
    throw new Error("Security key verification was cancelled.");
  }
  return serializeAssertionForVaultwarden(cred);
}
