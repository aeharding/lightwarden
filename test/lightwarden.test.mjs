import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import * as bw from "@bitwarden/sdk-internal/node/bitwarden_wasm_internal.js";
import { createMockVaultwardenServer } from "./mock-vaultwarden.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(__dirname, "../dist");

async function startServer(opts = {}) {
  const ctx = await createMockVaultwardenServer({ serveStatic: true, ...opts });
  await new Promise((resolve) => ctx.server.listen(0, "127.0.0.1", resolve));
  const addr = ctx.server.address();
  return { ...ctx, baseUrl: `http://127.0.0.1:${addr.port}` };
}

function deriveHash(password, email, kdf) {
  const enc = new TextEncoder();
  const mk = bw.PureCrypto.derive_kdf_material(enc.encode(password), enc.encode(email.trim().toLowerCase()), kdf);
  return crypto.pbkdf2Sync(Buffer.from(mk), password, 1, 32, "sha256").toString("base64");
}

async function initClient(profile, password, kdf) {
  const managed = new bw.ManagedSettingsClient();
  const client = new bw.PasswordManagerClient(null, null, managed);
  await client.crypto().initialize_user_crypto({
    userId: profile.id,
    kdfParams: kdf,
    email: profile.email,
    accountCryptographicState: { V1: { private_key: profile.privateKey } },
    method: {
      masterPasswordUnlock: {
        password,
        master_password_unlock: {
          kdf,
          masterKeyWrappedUserKey: profile.key,
          salt: profile.email,
        },
      },
    },
  });
  return { client, managed };
}

test("E2E: PBKDF2 login, full sync decrypt, round-trip safe edit preserves passkeys & fields", async () => {
  const { server, baseUrl, email, password, folderIds } = await startServer({ kdfType: 0 });
  try {
    // 1. Prelogin
    const preRes = await fetch(`${baseUrl}/identity/accounts/prelogin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    });
    assert.equal(preRes.status, 200);
    const pre = await preRes.json();
    assert.equal(pre.kdf, 0);

    const kdf = { pBKDF2: { iterations: pre.kdfIterations } };
    const hash = deriveHash(password, email, kdf);

    // 2. Token login
    const form = new URLSearchParams({
      grant_type: "password",
      username: email,
      password: hash,
      scope: "api offline_access",
      client_id: "web",
    });
    const tokRes = await fetch(`${baseUrl}/identity/connect/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    });
    assert.equal(tokRes.status, 200);
    const tok = await tokRes.json();
    assert.ok(tok.access_token);

    // 3. Sync & decrypt via official Bitwarden Rust WASM SDK
    const syncRes = await fetch(`${baseUrl}/api/sync`, {
      headers: { Authorization: `Bearer ${tok.access_token}` },
    });
    const sync = await syncRes.json();
    const { client, managed } = await initClient(sync.profile, password, kdf);

    const { successes, failures } = await client.vault().ciphers().decrypt_list_full_with_failures(sync.ciphers);
    assert.equal(failures.length, 0);
    assert.equal(successes.length, 8);

    const folders = client.vault().folders().decrypt_list(sync.folders);
    assert.equal(folders.length, 3);

    // 4. Round-trip safe edit on GitHub (has passkey + custom fields + passwordHistory + TOTP)
    const github = successes.find((c) => c.name === "GitHub");
    assert.ok(github);
    assert.equal(github.login.fido2Credentials.length, 1);
    assert.equal(github.fields.length, 2);
    assert.equal(github.passwordHistory.length, 1);

    const edited = structuredClone(github);
    edited.notes = "Updated note from Lightwarden test";
    const encCtx = await client.vault().ciphers().encrypt(edited);

    const putRes = await fetch(`${baseUrl}/api/ciphers/${github.id}`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${tok.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(encCtx.cipher),
    });
    assert.equal(putRes.status, 200);

    // Re-sync and verify passkey, fields, passwordHistory, and TOTP all survived intact!
    const sync2 = await (
      await fetch(`${baseUrl}/api/sync`, {
        headers: { Authorization: `Bearer ${tok.access_token}` },
      })
    ).json();
    const dec2 = await client.vault().ciphers().decrypt_list_full_with_failures(sync2.ciphers);
    const githubAfter = dec2.successes.find((c) => c.id === github.id);
    assert.equal(githubAfter.notes, "Updated note from Lightwarden test");
    assert.equal(githubAfter.login.fido2Credentials.length, 1);
    assert.equal(githubAfter.login.fido2Credentials[0].rpId, "github.com");
    assert.equal(githubAfter.fields.length, 2);
    assert.equal(githubAfter.passwordHistory.length, 1);

    // TOTP generation matches 6-digit code
    const totp = client.vault().totp().generate_totp(githubAfter.login.totp);
    assert.match(totp.code, /^\d{6}$/);

    // 5. Bulk move + bulk trash + bulk restore
    const pve = dec2.successes.find((c) => c.name === "Proxmox VE");
    await fetch(`${baseUrl}/api/ciphers/move`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${tok.access_token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ ids: [pve.id], folderId: folderIds.work }),
    });
    await fetch(`${baseUrl}/api/ciphers/delete`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${tok.access_token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ ids: [pve.id] }),
    });
    let sync3 = await (
      await fetch(`${baseUrl}/api/sync`, { headers: { Authorization: `Bearer ${tok.access_token}` } })
    ).json();
    let pveRaw = sync3.ciphers.find((c) => c.id === pve.id);
    assert.equal(pveRaw.folderId, folderIds.work);
    assert.ok(pveRaw.deletedDate);

    await fetch(`${baseUrl}/api/ciphers/restore`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${tok.access_token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ ids: [pve.id] }),
    });
    sync3 = await (
      await fetch(`${baseUrl}/api/sync`, { headers: { Authorization: `Bearer ${tok.access_token}` } })
    ).json();
    pveRaw = sync3.ciphers.find((c) => c.id === pve.id);
    assert.equal(pveRaw.deletedDate, null);

    client.free();
    managed.free();
  } finally {
    server.close();
  }
});

test("E2E: Argon2id KDF + 2FA TOTP challenge flow", async () => {
  const { server, baseUrl, email, password } = await startServer({
    kdfType: 1,
    require2faCode: "654321",
  });
  try {
    const pre = await (
      await fetch(`${baseUrl}/identity/accounts/prelogin`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email }),
      })
    ).json();
    assert.equal(pre.kdf, 1);

    const kdf = {
      argon2id: {
        iterations: pre.kdfIterations,
        memory: pre.kdfMemory,
        parallelism: pre.kdfParallelism,
      },
    };
    const hash = deriveHash(password, email, kdf);

    // Without 2FA token -> 400 with TwoFactorProviders2
    const step1 = await fetch(`${baseUrl}/identity/connect/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "password", username: email, password: hash }).toString(),
    });
    assert.equal(step1.status, 400);
    const challenge = await step1.json();
    assert.ok(challenge.TwoFactorProviders2);

    // With 2FA token + twoFactorRemember=1 -> 200, issues TwoFactorToken & decrypts cleanly
    const deviceId = "device-remember-test-0001";
    const step2 = await fetch(`${baseUrl}/identity/connect/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: email,
        password: hash,
        deviceIdentifier: deviceId,
        twoFactorProvider: "0",
        twoFactorToken: "654321",
        twoFactorRemember: "1",
      }).toString(),
    });
    assert.equal(step2.status, 200);
    const tok = await step2.json();
    assert.ok(tok.TwoFactorToken, "Expected TwoFactorToken when twoFactorRemember=1");

    // Subsequent login with twoFactorProvider=5 + remembered token + same deviceIdentifier bypasses 2FA
    const step3 = await fetch(`${baseUrl}/identity/connect/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: email,
        password: hash,
        deviceIdentifier: deviceId,
        twoFactorProvider: "5",
        twoFactorToken: tok.TwoFactorToken,
        twoFactorRemember: "0",
      }).toString(),
    });
    assert.equal(step3.status, 200);

    // Wrong deviceIdentifier rejects remembered token and falls back to 2FA challenge
    const step4 = await fetch(`${baseUrl}/identity/connect/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        username: email,
        password: hash,
        deviceIdentifier: "other-device-9999",
        twoFactorProvider: "5",
        twoFactorToken: tok.TwoFactorToken,
        twoFactorRemember: "0",
      }).toString(),
    });
    assert.equal(step4.status, 400);
    const fallbackChallenge = await step4.json();
    assert.ok(fallbackChallenge.TwoFactorProviders2);
    const sync = await (
      await fetch(`${baseUrl}/api/sync`, { headers: { Authorization: `Bearer ${tok.access_token}` } })
    ).json();
    const { client, managed } = await initClient(sync.profile, password, kdf);
    const dec = await client.vault().ciphers().decrypt_list_full_with_failures(sync.ciphers);
    assert.equal(dec.failures.length, 0);
    assert.equal(dec.successes.length, 8);
    client.free();
    managed.free();
  } finally {
    server.close();
  }
});

test("Production dist/ bundle meets ultralight <4 MB gzipped web-vault budget and strict CSP", async () => {
  assert.ok(fs.existsSync(path.join(DIST_DIR, "index.html")), "dist/index.html missing — run npm run build");
  const indexHtml = fs.readFileSync(path.join(DIST_DIR, "index.html"), "utf8");
  assert.match(indexHtml, /Content-Security-Policy/);
  assert.match(indexHtml, /default-src 'self'/);

  let totalRaw = 0;
  let totalGzip = 0;
  let uiGzip = 0;
  let wasmCount = 0;

  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else {
        const raw = fs.readFileSync(full);
        const gz = zlib.gzipSync(raw, { level: 9 }).length;
        totalRaw += raw.length;
        totalGzip += gz;
        if (entry.name.endsWith(".wasm") || entry.name.endsWith(".wasm.gz")) wasmCount++;
        else if (!entry.name.includes("bitwarden-sdk") && !entry.name.endsWith(".webp")) uiGzip += gz;
      }
    }
  };
  walk(DIST_DIR);

  assert.equal(wasmCount, 1, "Must ship exactly one browser WASM binary (no mvp/node/asmjs duplicates)");
  // Soft UI guardrail covers main app + OIDC SSO + WebAuthn/redirect connectors + Passkey PRF UI (~70 KB gz)
  assert.ok(uiGzip < 85 * 1024, `UI code bundle too large: ${uiGzip} bytes gzipped (limit 85 KB)`);
  assert.ok(totalRaw < 4 * 1024 * 1024, `Total dist/ raw on disk too large: ${totalRaw} bytes (limit 4 MB)`);
  assert.ok(totalGzip < 4 * 1024 * 1024, `Total dist/ gzipped too large: ${totalGzip} bytes (limit 4 MB)`);
});
