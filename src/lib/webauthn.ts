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

export function isPasskeyCreationSupported(): boolean {
  return isWebAuthnSupported() && typeof navigator.credentials?.create === "function";
}

interface PrfExtensionOutput {
  enabled?: boolean;
  results?: {
    first?: ArrayBuffer | ArrayBufferView;
    second?: ArrayBuffer | ArrayBufferView;
  };
}

function getPrfExtensionOutput(credential: PublicKeyCredential): PrfExtensionOutput | undefined {
  if (typeof credential.getClientExtensionResults !== "function") return undefined;
  const results = credential.getClientExtensionResults() as Record<string, unknown> | undefined;
  const prf = results?.prf;
  return prf && typeof prf === "object" ? (prf as PrfExtensionOutput) : undefined;
}

function copyBufferSource(source: ArrayBuffer | ArrayBufferView | undefined): Uint8Array | undefined {
  if (!source) return undefined;
  if (source instanceof ArrayBuffer) {
    const copy = new Uint8Array(source.byteLength);
    copy.set(new Uint8Array(source));
    return copy;
  }
  if (ArrayBuffer.isView(source)) {
    const copy = new Uint8Array(source.byteLength);
    copy.set(new Uint8Array(source.buffer, source.byteOffset, source.byteLength));
    return copy;
  }
  return undefined;
}

function stripSensitiveExtensions(
  raw: Record<string, unknown> | undefined,
): Record<string, unknown> {
  if (!raw || typeof raw !== "object") return {};
  // Strict allowlist of non-secret extensions so prf, largeBlob, hmacGetSecret, etc. can NEVER leak
  const safe: Record<string, unknown> = {};
  if (typeof raw.appid === "boolean") {
    safe.appid = raw.appid;
  }
  if (raw.credProps && typeof raw.credProps === "object" && !Array.isArray(raw.credProps)) {
    const rk = (raw.credProps as Record<string, unknown>).rk;
    if (typeof rk === "boolean") safe.credProps = { rk };
  }
  if ("prf" in safe) {
    throw new Error("Refusing to serialize WebAuthn PRF output for transmission.");
  }
  return safe;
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
    options.allowCredentials = pk.allowCredentials.map((cred) => {
      if (!cred || typeof cred !== "object" || typeof cred.id !== "string" || !cred.id) {
        throw new Error("Invalid WebAuthn credential descriptor from server.");
      }
      return {
        id: base64UrlToBytes(cred.id),
        type: cred.type || "public-key",
        ...(Array.isArray(cred.transports) && cred.transports.length > 0
          ? { transports: cred.transports }
          : {}),
      };
    });
  }

  if (pk.extensions && typeof pk.extensions === "object") {
    options.extensions = pk.extensions;
  }

  return options;
}

export function serializeAssertionObjectForVaultwarden(
  credential: PublicKeyCredential,
): Record<string, unknown> {
  const response = credential.response as AuthenticatorAssertionResponse;
  const rawExtensions =
    typeof credential.getClientExtensionResults === "function"
      ? (credential.getClientExtensionResults() as Record<string, unknown>)
      : {};
  const extensions = stripSensitiveExtensions(rawExtensions);
  return {
    id: credential.id,
    rawId: bytesToBase64Url(credential.rawId),
    type: credential.type,
    response: {
      authenticatorData: bytesToBase64Url(response.authenticatorData),
      clientDataJSON: bytesToBase64Url(response.clientDataJSON),
      signature: bytesToBase64Url(response.signature),
      ...(response.userHandle && response.userHandle.byteLength > 0
        ? { userHandle: bytesToBase64Url(response.userHandle) }
        : {}),
    },
    extensions,
  };
}

export function serializeAssertionForVaultwarden(credential: PublicKeyCredential): string {
  return JSON.stringify(serializeAssertionObjectForVaultwarden(credential));
}

export function serializeAttestationObjectForVaultwarden(
  credential: PublicKeyCredential,
): Record<string, unknown> {
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: bytesToBase64Url(credential.rawId),
    type: credential.type,
    response: {
      attestationObject: bytesToBase64Url(response.attestationObject),
      clientDataJSON: bytesToBase64Url(response.clientDataJSON),
    },
  };
}

interface RawCreationCredentialDescriptor {
  id: string;
  type: PublicKeyCredentialType;
  transports?: AuthenticatorTransport[];
}

export function parseWebAuthnCreationOptions(
  rawOptions: Record<string, unknown> | null | undefined,
): PublicKeyCredentialCreationOptions {
  if (!rawOptions || typeof rawOptions !== "object") {
    throw new Error("Server did not return WebAuthn registration options.");
  }
  const pk = (
    rawOptions.publicKey && typeof rawOptions.publicKey === "object"
      ? rawOptions.publicKey
      : rawOptions
  ) as Record<string, unknown>;

  if (typeof pk.challenge !== "string" || !pk.challenge) {
    throw new Error("Invalid WebAuthn registration challenge from server.");
  }
  const rp = pk.rp as Record<string, unknown> | undefined;
  const user = pk.user as Record<string, unknown> | undefined;
  if (!rp || typeof rp.name !== "string" || !user || typeof user.id !== "string") {
    throw new Error("Incomplete WebAuthn registration parameters from server.");
  }

  const options: PublicKeyCredentialCreationOptions = {
    challenge: base64UrlToBytes(pk.challenge),
    rp: {
      name: rp.name,
      ...(typeof rp.id === "string" && rp.id ? { id: rp.id } : {}),
    },
    user: {
      id: base64UrlToBytes(user.id),
      name: typeof user.name === "string" ? user.name : "",
      displayName: typeof user.displayName === "string" ? user.displayName : "",
    },
    pubKeyCredParams: Array.isArray(pk.pubKeyCredParams)
      ? (pk.pubKeyCredParams as PublicKeyCredentialParameters[])
      : [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
    timeout: typeof pk.timeout === "number" ? pk.timeout : 60000,
    ...(typeof pk.attestation === "string"
      ? { attestation: pk.attestation as AttestationConveyancePreference }
      : {}),
    ...(pk.authenticatorSelection && typeof pk.authenticatorSelection === "object"
      ? {
          authenticatorSelection:
            pk.authenticatorSelection as AuthenticatorSelectionCriteria,
        }
      : {}),
  };

  if (Array.isArray(pk.excludeCredentials)) {
    options.excludeCredentials = (pk.excludeCredentials as RawCreationCredentialDescriptor[]).map(
      (cred) => {
        if (!cred || typeof cred !== "object" || typeof cred.id !== "string" || !cred.id) {
          throw new Error("Invalid WebAuthn excluded credential descriptor from server.");
        }
        return {
          id: base64UrlToBytes(cred.id),
          type: cred.type || "public-key",
          ...(Array.isArray(cred.transports) && cred.transports.length > 0
            ? { transports: cred.transports }
            : {}),
        };
      },
    );
  }

  if (pk.extensions && typeof pk.extensions === "object") {
    options.extensions = pk.extensions as AuthenticationExtensionsClientInputs;
  }

  return options;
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

export interface PasskeyAssertionResult {
  deviceResponse: Record<string, unknown>;
  prfOutput?: Uint8Array;
}

/**
 * Runs a discoverable Passkey Login WebAuthn assertion with the Bitwarden PRF extension.
 * Guarantees PRF output is returned locally and NEVER included in deviceResponse.
 */
export async function runPasskeyLoginAssertion(
  rawOptions: Record<string, unknown> | null | undefined,
  prfSalt: Uint8Array<ArrayBuffer>,
): Promise<PasskeyAssertionResult> {
  if (!isWebAuthnSupported()) {
    throw new Error("Passkey sign-in requires HTTPS (or localhost) in a WebAuthn-capable browser.");
  }
  const publicKey = parseWebAuthnRequestOptions(rawOptions);
  if (!publicKey.userVerification || publicKey.userVerification === "discouraged") {
    publicKey.userVerification = "required";
  }
  publicKey.extensions = {
    ...(publicKey.extensions ?? {}),
    prf: { eval: { first: prfSalt } },
  } as AuthenticationExtensionsClientInputs;

  const cred = await navigator.credentials.get({ publicKey });
  if (!cred || !(cred instanceof PublicKeyCredential)) {
    throw new Error("Passkey sign-in was cancelled.");
  }
  const prfOutput = copyBufferSource(getPrfExtensionOutput(cred)?.results?.first);
  const deviceResponse = serializeAssertionObjectForVaultwarden(cred);
  return { deviceResponse, prfOutput };
}

export interface PasskeyRegistrationResult {
  deviceResponse: Record<string, unknown>;
  supportsPrf: boolean;
  prfOutput?: Uint8Array;
  prfFollowUpSkipped?: boolean;
}

/**
 * Creates a discoverable passkey credential with PRF probing.
 * When enablePrf is true and the authenticator supports PRF but only evaluates it on .get()
 * (common on YubiKey / CTAP2 keys), attempts a targeted follow-up assertion using a fresh local
 * challenge; if that follow-up fails (e.g. Safari user-activation expiry or cancel), falls back
 * gracefully without orphaning the already-created discoverable hardware key.
 */
export async function runPasskeyRegistration(
  rawOptions: Record<string, unknown> | null | undefined,
  prfSalt: Uint8Array<ArrayBuffer>,
  enablePrf: boolean,
  onStatus?: (message: string) => void,
): Promise<PasskeyRegistrationResult> {
  if (!isPasskeyCreationSupported()) {
    throw new Error("Passkey enrollment requires HTTPS (or localhost) in a WebAuthn-capable browser.");
  }
  const publicKey = parseWebAuthnCreationOptions(rawOptions);
  publicKey.extensions = {
    ...(publicKey.extensions ?? {}),
    prf: enablePrf ? { eval: { first: prfSalt } } : {},
  } as AuthenticationExtensionsClientInputs;

  onStatus?.("Touch or verify your passkey / security key…");
  const cred = await navigator.credentials.create({ publicKey });
  if (!cred || !(cred instanceof PublicKeyCredential)) {
    throw new Error("Passkey creation was cancelled.");
  }

  const prfExt = getPrfExtensionOutput(cred);
  const supportsPrf = Boolean(prfExt?.enabled);
  let prfOutput = enablePrf ? copyBufferSource(prfExt?.results?.first) : undefined;
  let prfFollowUpSkipped = false;

  if (enablePrf && supportsPrf && !prfOutput) {
    onStatus?.("Touch your security key once more to enable vault encryption…");
    const freshChallenge = crypto.getRandomValues(new Uint8Array(32));
    const assertOptions: PublicKeyCredentialRequestOptions = {
      challenge: freshChallenge,
      allowCredentials: [{ id: cred.rawId, type: "public-key" }],
      ...(publicKey.rp?.id ? { rpId: publicKey.rp.id } : {}),
      timeout: publicKey.timeout ?? 60000,
      userVerification: publicKey.authenticatorSelection?.userVerification ?? "required",
      extensions: {
        prf: { eval: { first: prfSalt } },
      } as AuthenticationExtensionsClientInputs,
    };
    try {
      const prfCred = await navigator.credentials.get({ publicKey: assertOptions });
      if (prfCred && prfCred instanceof PublicKeyCredential) {
        prfOutput = copyBufferSource(getPrfExtensionOutput(prfCred)?.results?.first);
      }
      if (!prfOutput) prfFollowUpSkipped = true;
    } catch {
      // Do not fail registration after the resident key was already created on the hardware token;
      // save the passkey as supportsPrf=true so the user can finish via "Enable Unlock".
      prfFollowUpSkipped = true;
    }
  }

  return {
    deviceResponse: serializeAttestationObjectForVaultwarden(cred),
    supportsPrf,
    prfOutput,
    prfFollowUpSkipped,
  };
}
