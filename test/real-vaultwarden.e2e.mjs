/**
 * Real Vaultwarden container E2E test.
 * Usage: E2E_BASE_URL=http://127.0.0.1:8791 node test/real-vaultwarden.e2e.mjs
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import zlib from "node:zlib";
import * as bw from "@bitwarden/sdk-internal/node/bitwarden_wasm_internal.js";
import * as api from "../src/lib/api.ts";

const BASE = process.env.E2E_BASE_URL || "http://127.0.0.1:8791";

const aliveRes = await fetch(`${BASE}/alive`);
assert.equal(aliveRes.status, 200);

const expectConfigName = process.env.E2E_EXPECT_CONFIG_NAME;
const cfgRes = await fetch(`${BASE}/config.json`);
if (expectConfigName) {
  assert.equal(cfgRes.status, 200);
  const cfgJson = await cfgRes.json();
  assert.equal(cfgJson.instanceName, expectConfigName);
} else {
  assert.ok(cfgRes.status === 200 || cfgRes.status === 404);
}

const indexRes = await fetch(`${BASE}/`);
assert.equal(indexRes.status, 200);
for (const connectorPath of [
  "/sso-connector.html",
  "/webauthn-fallback-connector.html",
  "/webauthn-connector.html",
  "/webauthn-mobile-connector.html",
  "/redirect-connector.html",
]) {
  const connRes = await fetch(`${BASE}${connectorPath}`);
  assert.equal(connRes.status, 200, `Expected ${connectorPath} to return 200`);
  const connHtml = await connRes.text();
  assert.match(connHtml, /Content-Security-Policy/, `${connectorPath} missing CSP meta tag`);
}
const indexHtml = await indexRes.text();
const jsMatch = indexHtml.match(/src="\.?\/?(assets\/index-[^"]+\.js)"/);
assert.ok(jsMatch, "index.html missing main JS entry script");
const entryJsRes = await fetch(`${BASE}/${jsMatch[1]}`);
assert.equal(entryJsRes.status, 200);
const entryJs = await entryJsRes.text();
const wasmMatch = entryJs.match(/bitwarden_wasm_internal_bg-[a-f0-9]+\.wasm(?:\.gz)?/);
assert.ok(wasmMatch, "main JS bundle missing Bitwarden WASM asset reference");
const wasmPath = `assets/${wasmMatch[0]}`;

const wasmRes = await fetch(`${BASE}/${wasmPath}`);
assert.equal(wasmRes.status, 200);
const wasmBuf = Buffer.from(await wasmRes.arrayBuffer());
// Verify real Vaultwarden serves the .wasm.gz payload intact and decompresses to valid \0asm
let rawWasm = wasmBuf;
if (wasmBuf[0] === 0x1f && wasmBuf[1] === 0x8b) {
  rawWasm = zlib.gunzipSync(wasmBuf);
}
assert.equal(rawWasm[0], 0x00);
assert.equal(rawWasm[1], 0x61);
assert.equal(rawWasm[2], 0x73);
assert.equal(rawWasm[3], 0x6d);

const email = `e2e-${Date.now()}@lightwarden.test`;
const password = "Correct-Horse-Battery-Staple-99!";
const kdf = { pBKDF2: { iterations: 600000 } };
const enc = new TextEncoder();
const mk = bw.PureCrypto.derive_kdf_material(enc.encode(password), enc.encode(email), kdf);
const authHash = crypto.pbkdf2Sync(Buffer.from(mk), password, 1, 32, "sha256").toString("base64");
const userKey = bw.PureCrypto.make_user_key_aes256_cbc_hmac();
const encUserKey = bw.PureCrypto.encrypt_user_key_with_master_password(userKey, password, email, kdf);
const rsaPriv = bw.PureCrypto.make_public_key_encryption_private_key(
  bw.PublicKeyEncryptionAlgorithm.RsaOaepSha1,
);
const rsaPub = bw.PureCrypto.derive_public_key_encryption_public_key(rsaPriv);
const encPrivKey = bw.PureCrypto.wrap_public_key_encryption_private_key(rsaPriv, userKey);

const regRes = await fetch(`${BASE}/identity/accounts/register/send-verification-email`, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ email, name: "Lightwarden E2E", receiveMarketingEmails: false }),
});
assert.equal(regRes.status, 200);
const rawRegTok = (await regRes.text()).trim().replace(/^"|"$/g, "");

const finishRes = await fetch(`${BASE}/identity/accounts/register/finish`, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    email,
    name: "Lightwarden E2E",
    masterPasswordHash: authHash,
    masterPasswordHint: null,
    userSymmetricKey: encUserKey,
    userAsymmetricKeys: {
      publicKey: Buffer.from(rsaPub).toString("base64"),
      encryptedPrivateKey: encPrivKey,
    },
    kdf: 0,
    kdfIterations: 600000,
    emailVerificationToken: rawRegTok,
  }),
});
assert.equal(finishRes.status, 200);

const pre = await api.prelogin(email, BASE);
assert.equal(pre.kdf, 0);
const loginRes = await api.loginWithPassword({ email, passwordHash: authHash, baseUrl: BASE });
assert.equal(loginRes.kind, "ok");
const accessToken = loginRes.token.access_token;

const sync1 = await api.syncVault(accessToken, BASE);
const managed = new bw.ManagedSettingsClient();
const client = new bw.PasswordManagerClient(null, null, managed);
await client.crypto().initialize_user_crypto({
  userId: sync1.profile.id,
  kdfParams: kdf,
  email: sync1.profile.email,
  accountCryptographicState: { V1: { private_key: sync1.profile.privateKey } },
  method: {
    masterPasswordUnlock: {
      password,
      master_password_unlock: {
        kdf,
        masterKeyWrappedUserKey: sync1.profile.key,
        salt: sync1.profile.email,
      },
    },
  },
});

const encFolder = client
  .vault()
  .folders()
  .encrypt({ id: undefined, name: "Homelab", revisionDate: new Date().toISOString() });
const createdFolder = await api.createFolder(accessToken, encFolder.name, BASE);
assert.ok(createdFolder.id);

const now = new Date().toISOString();
const cipherView = {
  collectionIds: [],
  name: "GitHub Real VW Test",
  notes: "Initial note",
  type: 1,
  login: {
    username: "e2e-user",
    password: "SuperSecretPassword!123",
    uris: [{ uri: "https://github.com", match: 0 }],
    totp: "JBSWY3DPEHPK3PXP",
    fido2Credentials: [
      {
        credentialId: "cred-real-vw-001",
        keyType: "public-key",
        keyAlgorithm: "ECDSA",
        keyCurve: "P-256",
        keyValue: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTestValue",
        rpId: "github.com",
        rpName: "GitHub",
        userHandle: "dXNlci1oYW5kbGU=",
        userName: "e2e-user",
        userDisplayName: "Alexander",
        counter: "7",
        discoverable: "true",
        creationDate: now,
      },
    ],
  },
  fields: [{ name: "PIN", value: "9988", type: 1 }],
  passwordHistory: [{ password: "OlderPassword!2025", lastUsedDate: now }],
  favorite: true,
  reprompt: 0,
  organizationUseTotp: false,
  edit: true,
  viewPassword: true,
  creationDate: now,
  revisionDate: now,
};
const encNew = await client.vault().ciphers().encrypt(cipherView);
const createdCipher = await api.createCipher(accessToken, encNew.cipher, String(encNew.encryptedFor), BASE);
assert.ok(createdCipher.id);

const sync2 = await api.syncVault(accessToken, BASE);
const dec2 = await client
  .vault()
  .ciphers()
  .decrypt_list_full_with_failures(sync2.ciphers.map(api.normalizeRawCipherForSdk));
assert.equal(dec2.failures.length, 0);
const loaded = dec2.successes[0];

const edited = structuredClone(loaded);
edited.notes = "Edited via Lightwarden against real Vaultwarden";
const encEdited = await client.vault().ciphers().encrypt(edited);
await api.updateCipher(
  accessToken,
  loaded.id,
  encEdited.cipher,
  String(encEdited.encryptedFor),
  sync2.ciphers[0],
  BASE,
);

const sync3 = await api.syncVault(accessToken, BASE);
const dec3 = await client
  .vault()
  .ciphers()
  .decrypt_list_full_with_failures(sync3.ciphers.map(api.normalizeRawCipherForSdk));
assert.equal(dec3.failures.length, 0);
const afterEdit = dec3.successes[0];
assert.equal(afterEdit.notes, "Edited via Lightwarden against real Vaultwarden");
assert.equal(afterEdit.login.fido2Credentials.length, 1);
assert.equal(afterEdit.fields.length, 1);
assert.equal(afterEdit.passwordHistory.length, 1);

await api.bulkMoveCiphers(accessToken, [loaded.id], createdFolder.id, BASE);
await api.bulkSoftDeleteCiphers(accessToken, [loaded.id], BASE);
await api.bulkRestoreCiphers(accessToken, [loaded.id], BASE);

// Test full encrypted Attachment v2 upload -> sync -> download -> decrypt -> delete on REAL Vaultwarden!
const attPlainText = "Real Vaultwarden 1.38.0 encrypted attachment round-trip! 🪶";
const attPlainBytes = new TextEncoder().encode(attPlainText);
const userKeyB64 = await client.crypto().get_user_encryption_key();
const userKeyBytes = Buffer.from(String(userKeyB64), "base64");
const syncBeforeAtt = await api.syncVault(accessToken, BASE);
const rawCipherBeforeAtt = api.normalizeRawCipherForSdk(syncBeforeAtt.ciphers[0]);
const cipherKeyBytes = rawCipherBeforeAtt.key
  ? bw.PureCrypto.unwrap_symmetric_key(rawCipherBeforeAtt.key, userKeyBytes)
  : userKeyBytes;
const attKey = bw.PureCrypto.make_user_key_aes256_cbc_hmac();
const encryptedData = bw.PureCrypto.symmetric_encrypt_filedata(attPlainBytes, attKey);
const encryptedFileName = bw.PureCrypto.symmetric_encrypt_string("recovery.txt", cipherKeyBytes);
const encryptedKey = bw.PureCrypto.wrap_symmetric_key(attKey, cipherKeyBytes);

const slot = await api.uploadAttachment(
  accessToken,
  loaded.id,
  { encryptedFileName, encryptedKey, encryptedData },
  BASE,
);
assert.ok(slot.attachmentId);

const syncWithAtt = await api.syncVault(accessToken, BASE);
const rawWithAtt = api.normalizeRawCipherForSdk(syncWithAtt.ciphers[0]);
const decWithAtt = await client.vault().ciphers().decrypt_list_full_with_failures([rawWithAtt]);
assert.equal(decWithAtt.failures.length, 0);
assert.equal(decWithAtt.successes[0].attachments?.length, 1);
const attView = decWithAtt.successes[0].attachments[0];
assert.equal(attView.fileName, "recovery.txt");

const downloadedEnc = await api.downloadAttachmentBytes(
  accessToken,
  loaded.id,
  attView.id,
  attView.url,
  BASE,
);
const decryptedBytes = client.vault().attachments().decrypt_buffer(rawWithAtt, attView, downloadedEnc);
assert.equal(new TextDecoder().decode(decryptedBytes), attPlainText);

await api.deleteAttachment(accessToken, loaded.id, attView.id, BASE);
const syncAfterAttDel = await api.syncVault(accessToken, BASE);
assert.equal((syncAfterAttDel.ciphers[0].attachments || []).length, 0);

// Test Vaultwarden 1.38+ Passkey Login + WebAuthn PRF end-to-end with a real ES256 software authenticator!
const webauthnOrigin = process.env.E2E_WEBAUTHN_ORIGIN || "";
if (webauthnOrigin) {
  const rpId = new URL(webauthnOrigin).hostname;
  const rpIdHash = crypto.createHash("sha256").update(rpId).digest();

  const b64uToBuf = (s) => Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  const bufToB64u = (b) => Buffer.from(b).toString("base64url");

  // Minimal deterministic CBOR encoder for COSE ES256 public key + attestationObject (fmt: "none")
  const cborBytes = (buf) => {
    const b = Buffer.from(buf);
    if (b.length < 24) return Buffer.concat([Buffer.from([0x40 | b.length]), b]);
    if (b.length < 256) return Buffer.concat([Buffer.from([0x58, b.length]), b]);
    const hdr = Buffer.alloc(3);
    hdr[0] = 0x59;
    hdr.writeUInt16BE(b.length, 1);
    return Buffer.concat([hdr, b]);
  };
  const cborText = (str) => {
    const b = Buffer.from(str, "utf8");
    if (b.length < 24) return Buffer.concat([Buffer.from([0x60 | b.length]), b]);
    return Buffer.concat([Buffer.from([0x78, b.length]), b]);
  };
  const cborInt = (n) => {
    if (n >= 0 && n < 24) return Buffer.from([n]);
    if (n < 0 && n >= -24) return Buffer.from([0x20 | (-1 - n)]);
    throw new Error(`Unsupported CBOR int: ${n}`);
  };
  const cborMap = (entries) => {
    const hdr = Buffer.from([0xa0 | entries.length]);
    return Buffer.concat([hdr, ...entries.flat()]);
  };

  // 1. Confirm empty passkey list
  const initialPasskeys = await api.listWebAuthnCredentials(accessToken, BASE);
  assert.equal(initialPasskeys.length, 0);

  // 2. Request attestation options (requires masterPasswordHash)
  const attOpts = await api.getWebAuthnAttestationOptions(accessToken, authHash, BASE);
  assert.ok(attOpts.token && attOpts.options.challenge);

  // Generate ES256 (P-256) keypair + credentialId + simulated hardware PRF secret
  const { publicKey: ecPub, privateKey: ecPriv } = crypto.generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
  const jwk = ecPub.export({ format: "jwk" });
  const xBytes = b64uToBuf(jwk.x);
  const yBytes = b64uToBuf(jwk.y);
  const credId = crypto.randomBytes(32);
  const userHandle = b64uToBuf(attOpts.options.user.id);

  // COSE_Key map: { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y }
  const coseKey = cborMap([
    [cborInt(1), cborInt(2)],
    [cborInt(3), cborInt(-7)],
    [cborInt(-1), cborInt(1)],
    [cborInt(-2), cborBytes(xBytes)],
    [cborInt(-3), cborBytes(yBytes)],
  ]);
  const aaguid = Buffer.alloc(16, 0);
  const credIdLen = Buffer.alloc(2);
  credIdLen.writeUInt16BE(credId.length, 0);
  // flags: UP (0x01) | UV (0x04) | AT (0x40) = 0x45
  const attAuthData = Buffer.concat([
    rpIdHash,
    Buffer.from([0x45]),
    Buffer.from([0, 0, 0, 1]),
    aaguid,
    credIdLen,
    credId,
    coseKey,
  ]);
  const attestationObject = cborMap([
    [cborText("fmt"), cborText("none")],
    [cborText("attStmt"), cborMap([])],
    [cborText("authData"), cborBytes(attAuthData)],
  ]);
  const createClientData = Buffer.from(
    JSON.stringify({
      type: "webauthn.create",
      challenge: attOpts.options.challenge,
      origin: webauthnOrigin,
      crossOrigin: false,
    }),
  );

  // Derive Bitwarden-canonical PRF keyset using the authenticator's simulated 32B PRF output
  const fakeHwPrf = crypto.randomBytes(32);
  const prfEnc = crypto
    .createHmac("sha256", fakeHwPrf)
    .update(Buffer.concat([Buffer.from("enc"), Buffer.from([1])]))
    .digest();
  const prfMac = crypto
    .createHmac("sha256", fakeHwPrf)
    .update(Buffer.concat([Buffer.from("mac"), Buffer.from([1])]))
    .digest();
  const prfSymKey = Buffer.concat([prfEnc, prfMac]);

  const prfPriv = bw.PureCrypto.make_public_key_encryption_private_key(
    bw.PublicKeyEncryptionAlgorithm.RsaOaepSha1,
  );
  const prfPub = bw.PureCrypto.derive_public_key_encryption_public_key(prfPriv);
  const encryptedPrivateKey = bw.PureCrypto.wrap_public_key_encryption_private_key(prfPriv, prfSymKey);
  const encryptedPublicKey = bw.PureCrypto.wrap_public_key_encryption_public_key(prfPub, userKeyBytes);
  const encryptedUserKey = String(
    bw.PureCrypto.encapsulate_key_unsigned(
      String(userKeyB64),
      Buffer.from(prfPub).toString("base64"),
      bw.UnsignedSharedKeyNamespace.PasskeyPrf,
    ),
  );

  // 3. Register passkey + PRF keyset on REAL Vaultwarden 1.38.0
  const savedPasskey = await api.createWebAuthnCredential(
    accessToken,
    {
      name: "E2E YubiKey C NFC",
      token: attOpts.token,
      deviceResponse: {
        id: bufToB64u(credId),
        rawId: bufToB64u(credId),
        type: "public-key",
        response: {
          attestationObject: bufToB64u(attestationObject),
          clientDataJSON: bufToB64u(createClientData),
        },
      },
      supportsPrf: true,
      encryptedUserKey,
      encryptedPublicKey,
      encryptedPrivateKey,
    },
    BASE,
  );
  assert.equal(savedPasskey.name, "E2E YubiKey C NFC");
  assert.equal(savedPasskey.prfStatus, 0); // Enabled

  const listed = await api.listWebAuthnCredentials(accessToken, BASE);
  assert.equal(listed.length, 1);
  assert.equal(listed[0].id, savedPasskey.id);

  // 4. Passwordless Passkey Login (zero email, zero master password) -> PRF vault decrypt!
  const assertOpts = await api.getWebAuthnLoginAssertionOptions(BASE);
  assert.ok(assertOpts.token && assertOpts.options.challenge);
  const getClientData = Buffer.from(
    JSON.stringify({
      type: "webauthn.get",
      challenge: assertOpts.options.challenge,
      origin: webauthnOrigin,
      crossOrigin: false,
    }),
  );
  // flags: UP (0x01) | UV (0x04) = 0x05, counter = 2 (> 1)
  const getAuthData = Buffer.concat([rpIdHash, Buffer.from([0x05]), Buffer.from([0, 0, 0, 2])]);
  const clientDataHash = crypto.createHash("sha256").update(getClientData).digest();
  const signature = crypto.sign("sha256", Buffer.concat([getAuthData, clientDataHash]), ecPriv);

  const passkeyDeviceResponse = {
    id: bufToB64u(credId),
    rawId: bufToB64u(credId),
    type: "public-key",
    response: {
      authenticatorData: bufToB64u(getAuthData),
      clientDataJSON: bufToB64u(getClientData),
      signature: bufToB64u(signature),
      userHandle: bufToB64u(userHandle),
    },
    extensions: {},
  };
  const pkToken = await api.loginWithPasskey({
    token: assertOpts.token,
    deviceResponse: passkeyDeviceResponse,
    baseUrl: BASE,
  });
  assert.ok(pkToken.access_token);
  const prfOpt = pkToken.UserDecryptionOptions?.WebAuthnPrfOption;
  assert.ok(prfOpt?.EncryptedPrivateKey && prfOpt?.EncryptedUserKey);

  // Unwrap UserKey using PRF key (no master password!) and decrypt vault item via Bitwarden SDK!
  const unwrappedPrfPriv = bw.PureCrypto.unwrap_public_key_encryption_private_key(
    prfOpt.EncryptedPrivateKey,
    prfSymKey,
  );
  const recoveredUserKeyB64 = String(
    bw.PureCrypto.decapsulate_key_unsigned(
      prfOpt.EncryptedUserKey,
      unwrappedPrfPriv,
      bw.UnsignedSharedKeyNamespace.PasskeyPrf,
    ),
  );
  assert.equal(recoveredUserKeyB64, String(userKeyB64));

  const pkSync = await api.syncVault(pkToken.access_token, BASE);
  const pkManaged = new bw.ManagedSettingsClient();
  const pkClient = new bw.PasswordManagerClient(null, null, pkManaged);
  await pkClient.crypto().initialize_user_crypto({
    userId: pkSync.profile.id,
    kdfParams: kdf,
    email: pkSync.profile.email,
    accountCryptographicState: { V1: { private_key: pkSync.profile.privateKey } },
    method: { decryptedKey: { decrypted_user_key: recoveredUserKeyB64 } },
  });
  const pkDec = await pkClient
    .vault()
    .ciphers()
    .decrypt_list_full_with_failures(pkSync.ciphers.map(api.normalizeRawCipherForSdk));
  assert.equal(pkDec.failures.length, 0);
  assert.equal(pkDec.successes[0].notes, "Edited via Lightwarden against real Vaultwarden");
  pkClient.free();
  pkManaged.free();

  // 5. Replay protection: re-submitting the same assertion token MUST fail
  await assert.rejects(() =>
    api.loginWithPasskey({
      token: assertOpts.token,
      deviceResponse: passkeyDeviceResponse,
      baseUrl: BASE,
    }),
  );

  // 6. Test non-PRF passkey (prfStatus === 1) -> login without PRF -> Master Password fallback -> upgrade via PUT /api/webauthn!
  const attOpts2 = await api.getWebAuthnAttestationOptions(accessToken, authHash, BASE);
  const { publicKey: ecPub2, privateKey: ecPriv2 } = crypto.generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
  const jwk2 = ecPub2.export({ format: "jwk" });
  const credId2 = crypto.randomBytes(32);
  const coseKey2 = cborMap([
    [cborInt(1), cborInt(2)],
    [cborInt(3), cborInt(-7)],
    [cborInt(-1), cborInt(1)],
    [cborInt(-2), cborBytes(b64uToBuf(jwk2.x))],
    [cborInt(-3), cborBytes(b64uToBuf(jwk2.y))],
  ]);
  const attAuthData2 = Buffer.concat([
    rpIdHash,
    Buffer.from([0x45]),
    Buffer.from([0, 0, 0, 1]),
    aaguid,
    credIdLen,
    credId2,
    coseKey2,
  ]);
  const attestationObject2 = cborMap([
    [cborText("fmt"), cborText("none")],
    [cborText("attStmt"), cborMap([])],
    [cborText("authData"), cborBytes(attAuthData2)],
  ]);
  const createClientData2 = Buffer.from(
    JSON.stringify({
      type: "webauthn.create",
      challenge: attOpts2.options.challenge,
      origin: webauthnOrigin,
      crossOrigin: false,
    }),
  );
  const savedLoginOnly = await api.createWebAuthnCredential(
    accessToken,
    {
      name: "E2E Touch ID (Upgradeable)",
      token: attOpts2.token,
      deviceResponse: {
        id: bufToB64u(credId2),
        rawId: bufToB64u(credId2),
        type: "public-key",
        response: {
          attestationObject: bufToB64u(attestationObject2),
          clientDataJSON: bufToB64u(createClientData2),
        },
      },
      supportsPrf: true,
    },
    BASE,
  );
  assert.equal(savedLoginOnly.prfStatus, 1); // Supported, not yet enabled

  // Login with login-only passkey -> no WebAuthnPrfOption -> Master Password fallback still works
  const assertOpts2 = await api.getWebAuthnLoginAssertionOptions(BASE);
  const getClientData2 = Buffer.from(
    JSON.stringify({
      type: "webauthn.get",
      challenge: assertOpts2.options.challenge,
      origin: webauthnOrigin,
      crossOrigin: false,
    }),
  );
  const getAuthData2 = Buffer.concat([rpIdHash, Buffer.from([0x05]), Buffer.from([0, 0, 0, 2])]);
  const sig2 = crypto.sign(
    "sha256",
    Buffer.concat([getAuthData2, crypto.createHash("sha256").update(getClientData2).digest()]),
    ecPriv2,
  );
  const loginOnlyTok = await api.loginWithPasskey({
    token: assertOpts2.token,
    deviceResponse: {
      id: bufToB64u(credId2),
      rawId: bufToB64u(credId2),
      type: "public-key",
      response: {
        authenticatorData: bufToB64u(getAuthData2),
        clientDataJSON: bufToB64u(getClientData2),
        signature: bufToB64u(sig2),
        userHandle: bufToB64u(userHandle),
      },
      extensions: {},
    },
    baseUrl: BASE,
  });
  assert.ok(loginOnlyTok.access_token);
  assert.equal(loginOnlyTok.UserDecryptionOptions?.WebAuthnPrfOption, undefined);
  assert.ok(loginOnlyTok.Key);

  // Upgrade passkey to PRF vault unlock via POST /api/webauthn/assertion-options + PUT /api/webauthn
  const updOpts = await api.getWebAuthnUpdateAssertionOptions(accessToken, authHash, BASE);
  const updClientData = Buffer.from(
    JSON.stringify({
      type: "webauthn.get",
      challenge: updOpts.options.challenge,
      origin: webauthnOrigin,
      crossOrigin: false,
    }),
  );
  const updAuthData = Buffer.concat([rpIdHash, Buffer.from([0x05]), Buffer.from([0, 0, 0, 3])]);
  const updSig = crypto.sign(
    "sha256",
    Buffer.concat([updAuthData, crypto.createHash("sha256").update(updClientData).digest()]),
    ecPriv2,
  );
  await api.enableWebAuthnCredentialEncryption(
    accessToken,
    {
      token: updOpts.token,
      deviceResponse: {
        id: bufToB64u(credId2),
        rawId: bufToB64u(credId2),
        type: "public-key",
        response: {
          authenticatorData: bufToB64u(updAuthData),
          clientDataJSON: bufToB64u(updClientData),
          signature: bufToB64u(updSig),
          userHandle: bufToB64u(userHandle),
        },
        extensions: {},
      },
      encryptedUserKey,
      encryptedPublicKey,
      encryptedPrivateKey,
    },
    BASE,
  );
  const afterUpgrade = await api.listWebAuthnCredentials(accessToken, BASE);
  const upgraded = afterUpgrade.find((c) => c.id === savedLoginOnly.id);
  assert.equal(upgraded?.prfStatus, 0); // Enabled!

  // 7. Delete both passkeys & confirm removal
  await api.deleteWebAuthnCredential(accessToken, savedPasskey.id, authHash, BASE);
  await api.deleteWebAuthnCredential(accessToken, savedLoginOnly.id, authHash, BASE);
  const afterDel = await api.listWebAuthnCredentials(accessToken, BASE);
  assert.equal(afterDel.length, 0);
  console.log("Real Vaultwarden 1.38.0 Passkey Login + PRF + PUT Upgrade E2E PASSED 100%!");
}

await api.permanentDeleteCipher(accessToken, loaded.id, BASE);
await api.deleteFolder(accessToken, createdFolder.id, BASE);

const sync5 = await api.syncVault(accessToken, BASE);
assert.equal(sync5.ciphers.length, 0);
assert.equal(sync5.folders.length, 0);

client.free();
managed.free();
console.log("Real Vaultwarden E2E PASSED 100%!");
