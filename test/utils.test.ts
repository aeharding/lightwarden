import assert from "node:assert/strict";
import test from "node:test";
import { analyzeVaultHealth } from "../src/lib/health.ts";
import { buildTotpUri, generateQrMatrix } from "../src/lib/qr.ts";
import type { CipherView } from "../src/lib/types.ts";

function makeLogin(overrides: Partial<CipherView>): CipherView {
  const now = new Date().toISOString();
  return {
    id: crypto.randomUUID(),
    collectionIds: [],
    name: "Test",
    type: 1,
    favorite: false,
    reprompt: 0,
    organizationUseTotp: false,
    edit: true,
    viewPassword: true,
    creationDate: now,
    revisionDate: now,
    ...overrides,
  };
}

test("Vault Health detects reused, weak, missing 2FA, and public HTTP while allowing local .home.arpa", () => {
  const ciphers: CipherView[] = [
    makeLogin({
      name: "Strong with TOTP",
      login: {
        username: "u1",
        password: "S9!kT3@wM7#pC5$vN2^qB8&r",
        totp: "JBSWY3DPEHPK3PXP",
        uris: [{ uri: "https://secure.example.com" }],
      },
    }),
    makeLogin({
      name: "Homelab Local HTTP (reused)",
      login: {
        username: "root",
        password: "reused-long-password-here",
        uris: [{ uri: "http://pve.home.arpa:8006" }, { uri: "http://10.0.0.10:8080" }],
      },
    }),
    makeLogin({
      name: "Public HTTP (reused)",
      login: {
        username: "ops",
        password: "reused-long-password-here",
        uris: [{ uri: "http://legacy.example.org/login" }],
      },
    }),
    makeLogin({
      name: "Weak Password",
      login: {
        username: "bob",
        password: "password1",
        uris: [{ uri: "https://old.example.net" }],
      },
    }),
  ];

  const report = analyzeVaultHealth(ciphers);
  assert.equal(report.totalLogins, 4);
  assert.equal(report.reusedGroups.length, 1);
  assert.equal(report.reusedItemCount, 2);
  assert.equal(report.weakPasswords.length, 1);
  assert.equal(report.weakPasswords[0].cipher.name, "Weak Password");
  assert.equal(report.missingTotp.length, 3);
  assert.equal(report.insecureUris.length, 1);
  assert.equal(report.insecureUris[0].uri, "http://legacy.example.org/login");
  assert.ok(report.score < 100 && report.score >= 0);
});

test("Offline QR generator builds valid finder patterns and handles otpauth:// URIs", () => {
  const uri = buildTotpUri("JBSWY3DPEHPK3PXP", "GitHub", "Lightwarden");
  assert.equal(uri, "otpauth://totp/Lightwarden:GitHub?secret=JBSWY3DPEHPK3PXP&issuer=Lightwarden");

  const passthrough = buildTotpUri("otpauth://totp/Custom?secret=ABC", "Ignored");
  assert.equal(passthrough, "otpauth://totp/Custom?secret=ABC");

  const qr = generateQrMatrix(uri);
  assert.ok(qr.size >= 21 && (qr.size - 17) % 4 === 0, `Invalid QR dimension: ${qr.size}`);
  // Verify top-left 7x7 finder pattern outer border is all dark and center 3x3 is dark
  for (let i = 0; i < 7; i++) {
    assert.equal(qr.modules[0][i], true);
    assert.equal(qr.modules[6][i], true);
    assert.equal(qr.modules[i][0], true);
    assert.equal(qr.modules[i][6], true);
  }
  assert.equal(qr.modules[3][3], true);
  assert.equal(qr.modules[1][1], false);
});

import {
  base64UrlToBytes,
  bytesToBase64Url,
  parseWebAuthnRequestOptions,
  serializeAssertionForVaultwarden,
} from "../src/lib/webauthn.ts";

test("WebAuthn hardware key helper parses Vaultwarden provider 7 challenges and serializes assertions", () => {
  const challengeBytes = new Uint8Array([1, 2, 3, 250, 251, 252, 253, 254, 255]);
  const b64u = bytesToBase64Url(challengeBytes);
  assert.ok(!b64u.includes("+") && !b64u.includes("/") && !b64u.includes("="));
  assert.deepEqual(Array.from(base64UrlToBytes(b64u)), Array.from(challengeBytes));

  const credIdB64u = bytesToBase64Url(new Uint8Array([9, 8, 7, 6]));
  const opts = parseWebAuthnRequestOptions({
    publicKey: {
      challenge: b64u,
      rpId: "vault.example.com",
      timeout: 60000,
      userVerification: "discouraged",
      allowCredentials: [{ id: credIdB64u, type: "public-key", transports: ["usb", "nfc"] }],
    },
  });
  assert.equal(opts.rpId, "vault.example.com");
  assert.equal(opts.allowCredentials?.length, 1);
  assert.deepEqual(Array.from(new Uint8Array(opts.challenge as ArrayBuffer)), Array.from(challengeBytes));

  const fakeCred = {
    id: credIdB64u,
    rawId: new Uint8Array([9, 8, 7, 6]).buffer,
    type: "public-key",
    response: {
      authenticatorData: new Uint8Array([10, 20]).buffer,
      clientDataJSON: new Uint8Array([30, 40]).buffer,
      signature: new Uint8Array([50, 60]).buffer,
      userHandle: null,
    },
    getClientExtensionResults: () => ({}),
  } as unknown as PublicKeyCredential;

  const serialized = JSON.parse(serializeAssertionForVaultwarden(fakeCred));
  assert.equal(serialized.id, credIdB64u);
  assert.equal(serialized.rawId, credIdB64u);
  assert.equal(serialized.type, "public-key");
  assert.equal(serialized.response.authenticatorData, bytesToBase64Url(new Uint8Array([10, 20])));
  assert.equal(serialized.response.signature, bytesToBase64Url(new Uint8Array([50, 60])));
  assert.equal("userHandle" in serialized.response, false);
});

import {
  isEditableTarget,
  resolveKeyboardAction,
  stepCipherSelection,
} from "../src/hooks/useKeyboardNav.ts";

test("Keyboard nav resolves shortcuts and ignores editable/modal contexts cleanly", () => {
  assert.equal(isEditableTarget({ tagName: "INPUT" }), true);
  assert.equal(isEditableTarget({ tagName: "textarea" }), true);
  assert.equal(isEditableTarget({ tagName: "SELECT" }), true);
  assert.equal(isEditableTarget({ tagName: "DIV", isContentEditable: true }), true);
  assert.equal(isEditableTarget({ tagName: "BUTTON" }), false);
  assert.equal(isEditableTarget(null), false);

  const listState = { modalOpen: false, listVisible: true };
  assert.equal(resolveKeyboardAction({ key: "k", metaKey: true }, listState), "togglePalette");
  assert.equal(resolveKeyboardAction({ key: "K", ctrlKey: true }, listState), "togglePalette");
  assert.equal(resolveKeyboardAction({ key: "l", metaKey: true, shiftKey: true }, listState), "lockVault");
  assert.equal(resolveKeyboardAction({ key: "L", ctrlKey: true, shiftKey: true }, listState), "lockVault");
  assert.equal(resolveKeyboardAction({ key: "/" }, listState), "focusSearch");
  assert.equal(resolveKeyboardAction({ key: "ArrowDown" }, listState), "selectNext");
  assert.equal(resolveKeyboardAction({ key: "ArrowUp" }, listState), "selectPrev");

  // Suppressed inside inputs, selects, modals, or tool views
  assert.equal(resolveKeyboardAction({ key: "/", target: { tagName: "INPUT" } }, listState), null);
  assert.equal(resolveKeyboardAction({ key: "ArrowDown", target: { tagName: "SELECT" } }, listState), null);
  assert.equal(resolveKeyboardAction({ key: "ArrowDown" }, { modalOpen: true, listVisible: true }), null);
  assert.equal(resolveKeyboardAction({ key: "ArrowUp" }, { modalOpen: false, listVisible: false }), null);
  assert.equal(resolveKeyboardAction({ key: "/" }, { modalOpen: false, listVisible: false }), null);

  // Cmd/Ctrl+K and Cmd/Ctrl+Shift+L still work when modal is open
  assert.equal(resolveKeyboardAction({ key: "k", metaKey: true }, { modalOpen: true, listVisible: true }), "togglePalette");
  assert.equal(resolveKeyboardAction({ key: "l", ctrlKey: true, shiftKey: true }, { modalOpen: true, listVisible: false }), "lockVault");
});

test("stepCipherSelection steps without out-of-bounds jumps or jank", () => {
  const ids = ["a", "b", "c"];
  assert.equal(stepCipherSelection([], null, "next"), null);
  assert.equal(stepCipherSelection(ids, null, "next"), "a");
  assert.equal(stepCipherSelection(ids, null, "prev"), "c");
  assert.equal(stepCipherSelection(ids, "a", "next"), "b");
  assert.equal(stepCipherSelection(ids, "c", "next"), "c");
  assert.equal(stepCipherSelection(ids, "b", "prev"), "a");
  assert.equal(stepCipherSelection(ids, "a", "prev"), "a");
  assert.equal(stepCipherSelection(ids, "missing", "next"), "a");
  assert.equal(stepCipherSelection(ids, "missing", "prev"), "c");
});

import { applyRangeToggle } from "../src/hooks/useKeyboardNav.ts";

test("applyRangeToggle selects and deselects inclusive ranges on Shift+click", () => {
  const ids = ["a", "b", "c", "d", "e"];
  let sel = applyRangeToggle(ids, new Set(), null, "b", false);
  assert.deepEqual([...sel], ["b"]);

  // Shift+click downward b -> d selects b, c, d
  sel = applyRangeToggle(ids, sel, "b", "d", true);
  assert.deepEqual([...sel].sort(), ["b", "c", "d"]);

  // Shift+click upward d -> a selects a, b, c, d
  sel = applyRangeToggle(ids, sel, "d", "a", true);
  assert.deepEqual([...sel].sort(), ["a", "b", "c", "d"]);

  // Shift+click already-checked item deselects the range
  sel = applyRangeToggle(ids, sel, "d", "b", true);
  assert.deepEqual([...sel], ["a"]);
});

test("Mnemonic single-key shortcuts resolve cleanly and stay silent in inputs/modals", () => {
  const open = { modalOpen: false, listVisible: true };
  assert.equal(resolveKeyboardAction({ key: "e" }, open), "editItem");
  assert.equal(resolveKeyboardAction({ key: "n" }, open), "newItem");
  assert.equal(resolveKeyboardAction({ key: "p" }, open), "copyPassword");
  assert.equal(resolveKeyboardAction({ key: "u" }, open), "copyUsername");
  assert.equal(resolveKeyboardAction({ key: "t" }, open), "copyTotp");
  assert.equal(resolveKeyboardAction({ key: "r" }, open), "restoreItem");
  assert.equal(resolveKeyboardAction({ key: "e", target: { tagName: "INPUT" } }, open), null);
  assert.equal(resolveKeyboardAction({ key: "p" }, { modalOpen: true, listVisible: true }), null);
});

import {
  BUILT_IN_PREFS,
  buildInstanceConfigJson,
  mergePrefs,
  sanitizePartialPrefs,
} from "../src/lib/prefs.ts";

test("Instance config merge: built-in <- /data/lightwarden.json <- live preview overrides, with clamping", () => {
  const instance = sanitizePartialPrefs({
    instanceName: "Homelab Vault",
    welcomeImage: "./custom-welcome.webp",
    accent: "emerald",
    autoLockMinutes: 30,
    generator: { length: 32, special: false },
  });
  const preview = sanitizePartialPrefs({
    accent: "rose",
    density: "compact",
    autoLockMinutes: 999, // clamped to 240
    welcomeImage: "https://evil.example/tracker.png", // rejected (only relative paths allowed)
    generator: { length: 4 }, // clamped to 8
  });

  const merged = mergePrefs(instance, preview);
  assert.equal(merged.instanceName, "Homelab Vault");
  assert.equal(merged.welcomeImage, "./custom-welcome.webp");
  assert.equal(merged.accent, "rose");
  assert.equal(merged.density, "compact");
  assert.equal(merged.autoLockMinutes, 240);
  assert.equal(merged.clipboardClearSeconds, BUILT_IN_PREFS.clipboardClearSeconds);
  assert.equal(merged.generator.length, 8);
  assert.equal(merged.generator.special, false);

  const exported = JSON.parse(buildInstanceConfigJson(merged));
  assert.equal(exported.instanceName, "Homelab Vault");
  assert.equal(exported.accent, "rose");

  // Custom hex accent color is normalized & invalid hex / CSS injection is rejected
  assert.equal(sanitizePartialPrefs({ accent: "#8B5CF6" }).accent, "#8b5cf6");
  assert.equal(sanitizePartialPrefs({ accent: "#xyz123" }).accent, undefined);
  assert.equal(sanitizePartialPrefs({ accent: "#123456; color: red" }).accent, undefined);

  // Protocol-relative & path-traversal welcomeImage paths are rejected
  assert.equal(sanitizePartialPrefs({ welcomeImage: "//evil.example/a.webp" }).welcomeImage, undefined);
  assert.equal(sanitizePartialPrefs({ welcomeImage: "/../data/rsa_key.pem" }).welcomeImage, undefined);
  assert.equal(sanitizePartialPrefs({ welcomeImage: "./foo\\bar.webp" }).welcomeImage, undefined);
  assert.equal(sanitizePartialPrefs({ welcomeImage: "" }).welcomeImage, "");
});

import { resolveVaultAttachmentUrl, serializeCipherForVaultwarden } from "../src/lib/api.ts";
import { buildBitwardenJsonExport, sanitizeFilename } from "../src/lib/export.ts";

test("Security invariants: attachment URL origin check, Bidi filename sanitization, export policy, legacy re-key", () => {
  // 1. Strict origin equality prevents origin-prefix & protocol-relative Bearer leakage
  const same = resolveVaultAttachmentUrl("/attachments/c1/a1", "https://vault.example.com");
  assert.equal(same.sameOrigin, true);
  assert.equal(same.url, "https://vault.example.com/attachments/c1/a1");

  const prefixBypass = resolveVaultAttachmentUrl(
    "https://vault.example.com.attacker.com/steal",
    "https://vault.example.com",
  );
  assert.equal(prefixBypass.sameOrigin, false);

  const protoRel = resolveVaultAttachmentUrl("//attacker.example/steal", "https://vault.example.com");
  assert.equal(protoRel.sameOrigin, false);

  assert.throws(() => resolveVaultAttachmentUrl("javascript:alert(1)", "https://vault.example.com"));

  // 2. Bidi RLO override & path separators stripped from filenames
  assert.equal(sanitizeFilename("invoice_\u202efdp.exe"), "invoice_fdp.exe");
  assert.equal(sanitizeFilename("../../.ssh/id_ed25519"), "_.._.ssh_id_ed25519");
  assert.equal(sanitizeFilename("\u0000\u202e"), "attachment");

  // 3. Export excludes org items & viewPassword === false items
  const exp = JSON.parse(
    buildBitwardenJsonExport([], [
      { id: "1", name: "Personal", type: 1, viewPassword: true } as CipherView,
      { id: "2", name: "Org Secret", type: 1, organizationId: "org-1", viewPassword: true } as CipherView,
      { id: "3", name: "Hidden PW", type: 1, viewPassword: false } as CipherView,
    ]),
  );
  assert.deepEqual(exp.items.map((i: { id: string }) => i.id), ["1"]);

  // 4. Legacy cipher re-key includes attachments2 for v2 attachments and fails closed for v1 attachments
  const rekeyed = serializeCipherForVaultwarden(
    {
      type: 1,
      key: "2.newkey",
      attachments: [{ id: "a1", fileName: "2.encname", key: "2.attkey" }],
    } as never,
    "user-1",
    { key: null, attachments: [{ id: "a1", fileName: "2.oldname", key: "2.oldattkey" }] },
  );
  assert.deepEqual(rekeyed.attachments2, { a1: { fileName: "2.encname", key: "2.attkey" } });

  assert.throws(() =>
    serializeCipherForVaultwarden(
      { type: 1, key: "2.newkey", attachments: [{ id: "a1", fileName: "2.encname" }] } as never,
      "user-1",
      { key: null, attachments: [{ id: "a1", fileName: "2.oldname", key: null }] },
    ),
  );
});

import { parseBrowserSsoRequest, parseDesktopSsoRequest } from "../src/lib/sso.ts";

test("SSO request parsing enforces strict redirect URI, clientId, and PKCE S256 validation", () => {
  const validChallenge = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"; // 43 base64url chars
  const origin = "https://vault.home.arpa";

  // Browser extension request (including legacy "brow" alias)
  const brow = parseBrowserSsoRequest(
    `#/sso?clientId=brow&state=abc:clientId=browser&codeChallenge=${validChallenge}&redirectUri=${encodeURIComponent(origin + "/sso-connector.html")}&identifier=org1`,
    origin,
  );
  assert.equal(brow.clientId, "browser");
  assert.equal(brow.redirectUri, "https://vault.home.arpa/sso-connector.html");
  assert.equal(brow.identifier, "org1");

  // Browser rejects cross-origin redirectUri, wrong path, or invalid PKCE challenge
  assert.throws(() =>
    parseBrowserSsoRequest(
      `#/sso?clientId=browser&state=s1&codeChallenge=${validChallenge}&redirectUri=https://evil.example/sso-connector.html`,
      origin,
    ),
  );
  assert.throws(() =>
    parseBrowserSsoRequest(
      `#/sso?clientId=browser&state=s1&codeChallenge=${validChallenge}&redirectUri=${encodeURIComponent(origin + "/other.html")}`,
      origin,
    ),
  );
  assert.throws(() =>
    parseBrowserSsoRequest(
      `#/sso?clientId=browser&state=s1&codeChallenge=too-short&redirectUri=${encodeURIComponent(origin + "/sso-connector.html")}`,
      origin,
    ),
  );

  // Desktop request supports bitwarden://sso-callback, localhost 8065..8070, and double-encoded redirectUri
  const deskCustom = parseDesktopSsoRequest(
    `#/sso?clientId=desktop&state=d1&codeChallenge=${validChallenge}&redirectUri=${encodeURIComponent(encodeURIComponent("bitwarden://sso-callback"))}`,
  );
  assert.equal(deskCustom.clientId, "desktop");
  assert.equal(deskCustom.redirectUri, "bitwarden://sso-callback");

  const deskLocal = parseDesktopSsoRequest(
    `#/sso?clientId=desktop&state=d2&code_challenge=${validChallenge}&redirect_uri=${encodeURIComponent("http://localhost:8067")}`,
  );
  assert.equal(deskLocal.redirectUri, "http://localhost:8067");

  // Desktop rejects out-of-range localhost ports or external origins
  assert.throws(() =>
    parseDesktopSsoRequest(
      `#/sso?clientId=desktop&state=d3&codeChallenge=${validChallenge}&redirectUri=${encodeURIComponent("http://localhost:8071")}`,
    ),
  );
  assert.throws(() =>
    parseDesktopSsoRequest(
      `#/sso?clientId=desktop&state=d4&codeChallenge=${validChallenge}&redirectUri=https://evil.example/cb`,
    ),
  );

  // ssoOnly preference sanitization
  assert.deepEqual(sanitizePartialPrefs({ ssoOnly: true }), { ssoOnly: true });
  assert.deepEqual(sanitizePartialPrefs({ ssoOnly: "yes" }), {});
});

import nodeCrypto from "node:crypto";
import * as bwNode from "@bitwarden/sdk-internal/node/bitwarden_wasm_internal.js";
import {
  createWebAuthnCredential,
  enableWebAuthnCredentialEncryption,
  loginWithPasskey,
} from "../src/lib/api.ts";
import {
  buildAccountCryptographicState,
  derivePrfSymmetricKey,
  getPasskeyPrfSalt,
  normalizeV2UpgradeToken,
} from "../src/lib/passkeyCrypto.ts";
import {
  parseWebAuthnCreationOptions,
  serializeAssertionObjectForVaultwarden,
  serializeAttestationObjectForVaultwarden,
} from "../src/lib/webauthn.ts";

test("Passkey PRF salt, HKDF-Expand stretching, PureCrypto keyset roundtrip, and PRF leak prevention", async () => {
  // 1. Canonical Bitwarden salt: SHA-256("passwordless-login")
  const salt = await getPasskeyPrfSalt();
  const expectedSalt = nodeCrypto.createHash("sha256").update("passwordless-login").digest();
  assert.deepEqual(Buffer.from(salt), expectedSalt);

  // 2. Canonical Bitwarden HKDF-Expand: HMAC-SHA256(prf, "enc"||0x01) || HMAC-SHA256(prf, "mac"||0x01)
  const fakePrf = nodeCrypto.randomBytes(32);
  const stretched = await derivePrfSymmetricKey(fakePrf);
  assert.equal(stretched.byteLength, 64);
  const expectedEnc = nodeCrypto
    .createHmac("sha256", fakePrf)
    .update(Buffer.concat([Buffer.from("enc"), Buffer.from([1])]))
    .digest();
  const expectedMac = nodeCrypto
    .createHmac("sha256", fakePrf)
    .update(Buffer.concat([Buffer.from("mac"), Buffer.from([1])]))
    .digest();
  assert.deepEqual(Buffer.from(stretched), Buffer.concat([expectedEnc, expectedMac]));

  // Rejects short PRF outputs (< 32 bytes)
  await assert.rejects(() => derivePrfSymmetricKey(new Uint8Array(16)));

  // 3. Bitwarden PureCrypto PasskeyPrf keyset wrap -> unwrap roundtrip (matches VW validate_prf_key)
  const userKey = bwNode.PureCrypto.make_user_key_aes256_cbc_hmac();
  const priv = bwNode.PureCrypto.make_public_key_encryption_private_key(
    bwNode.PublicKeyEncryptionAlgorithm.RsaOaepSha1,
  );
  const pub = bwNode.PureCrypto.derive_public_key_encryption_public_key(priv);
  const encryptedPrivateKey = bwNode.PureCrypto.wrap_public_key_encryption_private_key(priv, stretched);
  const encryptedPublicKey = bwNode.PureCrypto.wrap_public_key_encryption_public_key(pub, userKey);
  const encryptedUserKey = String(
    bwNode.PureCrypto.encapsulate_key_unsigned(
      Buffer.from(userKey).toString("base64"),
      Buffer.from(pub).toString("base64"),
      bwNode.UnsignedSharedKeyNamespace.PasskeyPrf,
    ),
  );
  assert.ok(encryptedUserKey.startsWith("4.") && encryptedUserKey.length <= 2000);
  assert.ok(encryptedPublicKey.startsWith("2.") && encryptedPublicKey.length <= 2000);
  assert.ok(encryptedPrivateKey.startsWith("2.") && encryptedPrivateKey.length <= 2000);

  const unwrappedPriv = bwNode.PureCrypto.unwrap_public_key_encryption_private_key(
    encryptedPrivateKey,
    stretched,
  );
  const unwrappedUserKeyB64 = String(
    bwNode.PureCrypto.decapsulate_key_unsigned(
      encryptedUserKey,
      unwrappedPriv,
      bwNode.UnsignedSharedKeyNamespace.PasskeyPrf,
    ),
  );
  assert.equal(unwrappedUserKeyB64, Buffer.from(userKey).toString("base64"));

  // 4. Assertion serializer MUST strip prf extension so PRF secret never leaves the browser
  const credWithPrf = {
    id: "cred-id-1",
    rawId: new Uint8Array([1, 2, 3]).buffer,
    type: "public-key",
    response: {
      authenticatorData: new Uint8Array([4, 5]).buffer,
      clientDataJSON: new Uint8Array([6, 7]).buffer,
      signature: new Uint8Array([8, 9]).buffer,
      userHandle: new Uint8Array([10, 11]).buffer,
    },
    getClientExtensionResults: () => ({
      prf: { enabled: true, results: { first: fakePrf.buffer } },
      largeBlob: { blob: new Uint8Array([1, 2, 3]).buffer },
      hmacGetSecret: { output1: new Uint8Array([4, 5, 6]).buffer },
      credProps: { rk: true },
    }),
  } as unknown as PublicKeyCredential;
  const serializedAssert = serializeAssertionObjectForVaultwarden(credWithPrf);
  assert.equal("prf" in (serializedAssert.extensions as Record<string, unknown>), false);
  assert.equal("largeBlob" in (serializedAssert.extensions as Record<string, unknown>), false);
  assert.equal("hmacGetSecret" in (serializedAssert.extensions as Record<string, unknown>), false);
  assert.deepEqual(serializedAssert.extensions, { credProps: { rk: true } });
  assert.equal(
    (serializedAssert.response as Record<string, unknown>).userHandle,
    bytesToBase64Url(new Uint8Array([10, 11])),
  );

  // 5. API helpers fail closed if a caller ever attempts to transmit prf extensions
  await assert.rejects(() =>
    loginWithPasskey({
      token: "tok",
      deviceResponse: { extensions: { prf: { results: { first: "SECRET" } } } },
    }),
  );
  await assert.rejects(() =>
    createWebAuthnCredential("access", {
      name: "Bad",
      token: "tok",
      deviceResponse: { extensions: { prf: {} } },
      supportsPrf: true,
    }),
  );
  await assert.rejects(() =>
    enableWebAuthnCredentialEncryption("access", {
      token: "tok",
      deviceResponse: { extensions: { prf: {} } },
      encryptedUserKey,
      encryptedPublicKey,
      encryptedPrivateKey,
    }),
  );

  // 6. Creation options & attestation serialization (no extensions sent)
  const createOpts = parseWebAuthnCreationOptions({
    rp: { name: "Vault", id: "vault.example.com" },
    user: {
      id: bytesToBase64Url(new Uint8Array([1, 2, 3, 4])),
      name: "u@example.com",
      displayName: "User",
    },
    challenge: bytesToBase64Url(new Uint8Array([5, 6, 7, 8])),
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    excludeCredentials: [{ id: bytesToBase64Url(new Uint8Array([9, 10])), type: "public-key" }],
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
  });
  assert.equal(createOpts.rp.id, "vault.example.com");
  assert.equal(createOpts.excludeCredentials?.length, 1);

  const fakeAttest = {
    id: "new-cred",
    rawId: new Uint8Array([7, 8]).buffer,
    type: "public-key",
    response: {
      attestationObject: new Uint8Array([1, 2, 3]).buffer,
      clientDataJSON: new Uint8Array([4, 5, 6]).buffer,
    },
    getClientExtensionResults: () => ({ prf: { enabled: true } }),
  } as unknown as PublicKeyCredential;
  const serializedAttest = serializeAttestationObjectForVaultwarden(fakeAttest);
  assert.equal("extensions" in serializedAttest, false);

  // 7. Account cryptographic state builder handles V1, V2 camelCase, V2 PascalCase, upgradeToken, and V2 blob ciphers
  const v1 = buildAccountCryptographicState({ encryptedPrivateKey: "2.priv" });
  assert.deepEqual(v1, { V1: { private_key: "2.priv" } });

  const v2Camel = buildAccountCryptographicState({
    accountKeys: {
      publicKeyEncryptionKeyPair: {
        wrappedPrivateKey: "2.v2priv",
        signedPublicKey: "signed-pub",
      },
      signatureKeyPair: { wrappedSigningKey: "2.sigkey" },
      securityState: { securityState: "sec-state-v2", securityVersion: 2 },
    },
  });
  const v2Pascal = buildAccountCryptographicState({
    accountKeys: {
      PublicKeyEncryptionKeyPair: {
        WrappedPrivateKey: "2.v2priv",
        SignedPublicKey: "signed-pub",
      },
      SignatureKeyPair: { WrappedSigningKey: "2.sigkey" },
      SecurityState: { SecurityState: "sec-state-v2", SecurityVersion: 2 },
    },
  });
  assert.deepEqual(v2Camel, v2Pascal);
  assert.deepEqual(v2Camel, {
    V2: {
      private_key: "2.v2priv",
      signed_public_key: "signed-pub",
      signing_key: "2.sigkey",
      security_state: "sec-state-v2",
    },
  });

  assert.deepEqual(
    normalizeV2UpgradeToken({ WrappedUserKey1: "7.k1", WrappedUserKey2: "2.k2" }),
    { wrapped_user_key_1: "7.k1", wrapped_user_key_2: "2.k2" },
  );

  // V2 blob-encrypted cipher serialization preserves data & encryptedByKeyId without nulling V1 fields
  const v2BlobPayload = serializeCipherForVaultwarden(
    {
      type: 1,
      key: "7.cose-key",
      data: '{"format_version":1,"envelope":"abc"}',
      favorite: true,
      reprompt: 0,
    } as never,
    "user-1",
    undefined,
    "deadbeef",
  );
  assert.equal(v2BlobPayload.data, '{"format_version":1,"envelope":"abc"}');
  assert.equal(v2BlobPayload.encryptedByKeyId, "deadbeef");
  assert.equal("name" in v2BlobPayload, false);
  assert.equal("login" in v2BlobPayload, false);
});
