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
const rsaPriv = bw.PureCrypto.rsa_generate_keypair();
const rsaPub = bw.PureCrypto.rsa_extract_public_key(rsaPriv);
const encPrivKey = bw.PureCrypto.wrap_decapsulation_key(rsaPriv, userKey);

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
const attPlainText = "Real Vaultwarden 1.37.5 encrypted attachment round-trip! 🪶";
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

await api.permanentDeleteCipher(accessToken, loaded.id, BASE);
await api.deleteFolder(accessToken, createdFolder.id, BASE);

const sync5 = await api.syncVault(accessToken, BASE);
assert.equal(sync5.ciphers.length, 0);
assert.equal(sync5.folders.length, 0);

client.free();
managed.free();
console.log("Real Vaultwarden E2E PASSED 100%!");
