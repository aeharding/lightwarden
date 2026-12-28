import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as bw from "@bitwarden/sdk-internal/node/bitwarden_wasm_internal.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(__dirname, "../dist");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".wasm": "application/wasm",
  ".gz": "application/octet-stream",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".webp": "image/webp",
  ".jpg": "image/jpeg",
};

const CSP_HEADER =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8");
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(body);
}

/**
 * Creates a realistic in-memory Vaultwarden-compatible server seeded with
 * REAL Bitwarden SDK encrypted ciphers, folders, passkeys, TOTP, SSH keys, etc.
 */
export async function createMockVaultwardenServer({
  email = "demo@lightwarden.local",
  password = "feather-vault-demo",
  kdfType = 0, // 0 = PBKDF2, 1 = Argon2id
  require2faCode = null, // e.g. "123456" to test 2FA challenge
  serveStatic = true,
} = {}) {
  const normalizedEmail = email.trim().toLowerCase();
  const kdf =
    kdfType === 1
      ? { argon2id: { iterations: 3, memory: 64, parallelism: 4 } }
      : { pBKDF2: { iterations: 100000 } };

  const preloginData =
    kdfType === 1
      ? { kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 }
      : { kdf: 0, kdfIterations: 100000, kdfMemory: null, kdfParallelism: null };

  // Derive real expected auth hash via Bitwarden SDK + Node PBKDF2(1)
  const enc = new TextEncoder();
  const mk = bw.PureCrypto.derive_kdf_material(enc.encode(password), enc.encode(normalizedEmail), kdf);
  const expectedAuthHash = crypto.pbkdf2Sync(Buffer.from(mk), password, 1, 32, "sha256").toString("base64");

  // Generate real user key + RSA keypair
  const userId = "11111111-1111-4111-8111-111111111111";
  const userKey = bw.PureCrypto.make_user_key_aes256_cbc_hmac();
  const encUserKey = bw.PureCrypto.encrypt_user_key_with_master_password(userKey, password, normalizedEmail, kdf);
  const rsaPriv = bw.PureCrypto.make_public_key_encryption_private_key(
    bw.PublicKeyEncryptionAlgorithm.RsaOaepSha1,
  );
  const encPrivKey = bw.PureCrypto.wrap_public_key_encryption_private_key(rsaPriv, userKey);

  // Initialize an SDK client just to encrypt realistic seed fixtures
  const managed = new bw.ManagedSettingsClient();
  const seeder = new bw.PasswordManagerClient(null, null, managed);
  await seeder.crypto().initialize_user_crypto({
    userId,
    kdfParams: kdf,
    email: normalizedEmail,
    accountCryptographicState: { V1: { private_key: encPrivKey } },
    method: {
      masterPasswordUnlock: {
        password,
        master_password_unlock: {
          kdf,
          masterKeyWrappedUserKey: encUserKey,
          salt: normalizedEmail,
        },
      },
    },
  });

  const now = new Date().toISOString();
  const folderIds = {
    homelab: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
    work: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
    finance: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3",
  };

  const folders = new Map();
  for (const [label, id] of [
    ["Homelab", folderIds.homelab],
    ["Work", folderIds.work],
    ["Finance", folderIds.finance],
  ]) {
    const ef = seeder.vault().folders().encrypt({ id, name: label, revisionDate: now });
    folders.set(id, { object: "folder", id, name: ef.name, revisionDate: now });
  }

  const seedCipherViews = [
    {
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1",
      folderId: folderIds.work,
      collectionIds: [],
      name: "GitHub",
      notes: "Primary engineering account with passkey + TOTP.",
      type: 1,
      login: {
        username: "demo-user",
        password: "G7#mK9!vQ2@xL4$pR8^nW1&z",
        uris: [{ uri: "https://github.com", match: 0 }],
        totp: "JBSWY3DPEHPK3PXP",
        fido2Credentials: [
          {
            credentialId: "cred-github-yubikey-01",
            keyType: "public-key",
            keyAlgorithm: "ECDSA",
            keyCurve: "P-256",
            keyValue: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFakeKeyForDemoOnly",
            rpId: "github.com",
            rpName: "GitHub",
            userHandle: "dXNlci1oYW5kbGUtZ2g=",
            userName: "demo-user",
            userDisplayName: "Demo User",
            counter: "12",
            discoverable: "true",
            creationDate: now,
          },
        ],
      },
      fields: [
        { name: "Recovery Email", value: "backup@example.com", type: 0 },
        { name: "Hardware Token PIN", value: "849201", type: 1 },
      ],
      passwordHistory: [
        { password: "OldPassword!2024#Vault", lastUsedDate: "2025-06-15T12:00:00.000Z" },
      ],
      favorite: true,
      reprompt: 0,
      organizationUseTotp: false,
      edit: true,
      viewPassword: true,
      creationDate: now,
      revisionDate: now,
    },
    {
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2",
      folderId: folderIds.homelab,
      collectionIds: [],
      name: "Pocket ID (Homelab SSO)",
      notes: "OIDC identity provider for homelab services.",
      type: 1,
      login: {
        username: "admin@home.arpa",
        password: "S9!kT3@wM7#pC5$vN2^qB8&r",
        uris: [{ uri: "https://id.home.arpa", match: 0 }],
        totp: "otpauth://totp/PocketID:admin@home.arpa?secret=MZXW6YTBOI======&issuer=PocketID",
      },
      favorite: true,
      reprompt: 0,
      organizationUseTotp: false,
      edit: true,
      viewPassword: true,
      creationDate: now,
      revisionDate: now,
    },
    {
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb3",
      folderId: folderIds.homelab,
      collectionIds: [],
      name: "Proxmox VE",
      notes: "Local hypervisor (private LAN HTTP should NOT be flagged insecure).",
      type: 1,
      login: {
        username: "root@pam",
        password: "reused-demo-password-1",
        uris: [{ uri: "http://pve.home.arpa:8006", match: 0 }],
      },
      favorite: false,
      reprompt: 0,
      organizationUseTotp: false,
      edit: true,
      viewPassword: true,
      creationDate: now,
      revisionDate: now,
    },
    {
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb4",
      folderId: folderIds.work,
      collectionIds: [],
      name: "Legacy Staging Portal",
      notes: "Intentionally shares password & uses public HTTP to demonstrate Vault Health.",
      type: 1,
      login: {
        username: "ops@example.org",
        password: "reused-demo-password-1",
        uris: [{ uri: "http://staging.example.org/login", match: 0 }],
      },
      favorite: false,
      reprompt: 0,
      organizationUseTotp: false,
      edit: true,
      viewPassword: true,
      creationDate: now,
      revisionDate: now,
    },
    {
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb5",
      collectionIds: [],
      name: "Old Forum Account",
      notes: "Short weak password for Vault Health demo.",
      type: 1,
      login: {
        username: "retro_user",
        password: "short123",
        uris: [{ uri: "https://forum.example.net", match: 0 }],
      },
      favorite: false,
      reprompt: 0,
      organizationUseTotp: false,
      edit: true,
      viewPassword: true,
      creationDate: now,
      revisionDate: now,
    },
    {
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb6",
      folderId: folderIds.finance,
      collectionIds: [],
      name: "Titanium Travel Card",
      type: 3,
      card: {
        cardholderName: "Demo User",
        brand: "Visa",
        number: "4242424242424242",
        expMonth: "09",
        expYear: "2029",
        code: "731",
      },
      favorite: false,
      reprompt: 0,
      organizationUseTotp: false,
      edit: true,
      viewPassword: true,
      creationDate: now,
      revisionDate: now,
    },
    {
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb7",
      folderId: folderIds.homelab,
      collectionIds: [],
      name: "Mini Lab SSH Key",
      type: 5,
      sshKey: {
        privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO-PRIVATE-KEY-MATERIAL\n-----END OPENSSH PRIVATE KEY-----",
        publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoPublicKeyLightwardenLab demo@homelab",
        fingerprint: "SHA256:LightwardenDemoFingerprint987654321",
      },
      favorite: false,
      reprompt: 0,
      organizationUseTotp: false,
      edit: true,
      viewPassword: true,
      creationDate: now,
      revisionDate: now,
    },
    {
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb8",
      folderId: folderIds.homelab,
      collectionIds: [],
      name: "Step-CA Bootstrap Notes",
      notes: "Root fingerprint: SHA256:abcd1234...\nProvisioner: pocket-id-oidc\nCert TTL: 24h",
      type: 2,
      secureNote: { type: 0 },
      favorite: false,
      reprompt: 0,
      organizationUseTotp: false,
      edit: true,
      viewPassword: true,
      creationDate: now,
      revisionDate: now,
    },
  ];

  const ciphers = new Map();
  const attachmentBlobs = new Map(); // `${cipherId}/${attId}` -> Buffer

  const formatBytes = (n) =>
    n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / (1024 * 1024)).toFixed(1)} MB`;

  for (const view of seedCipherViews) {
    const encCtx = await seeder.vault().ciphers().encrypt(view);
    const cipherObj = {
      object: "cipherDetails",
      ...encCtx.cipher,
      attachments: [],
      deletedDate: null,
    };

    // Seed two real encrypted attachments on the GitHub demo item
    if (view.name === "GitHub") {
      const cipherKey = cipherObj.key
        ? bw.PureCrypto.unwrap_symmetric_key(cipherObj.key, userKey)
        : userKey;
      const samples = [
        {
          id: "att-demo-1",
          fileName: "github-recovery-codes.txt",
          content: "Lightwarden Demo GitHub Recovery Codes\n1a2b3-4c5d6\n7e8f9-0a1b2\n3c4d5-6e7f8\n",
        },
        {
          id: "att-demo-2",
          fileName: "yubikey-backup.pem",
          content: "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEDemoKeyMaterialForLightwarden\n-----END PUBLIC KEY-----\n",
        },
      ];
      for (const s of samples) {
        const attKey = bw.PureCrypto.make_user_key_aes256_cbc_hmac();
        const encData = Buffer.from(bw.PureCrypto.symmetric_encrypt_filedata(enc.encode(s.content), attKey));
        const encName = bw.PureCrypto.symmetric_encrypt_string(s.fileName, cipherKey);
        const encKey = bw.PureCrypto.wrap_symmetric_key(attKey, cipherKey);
        attachmentBlobs.set(`${view.id}/${s.id}`, encData);
        cipherObj.attachments.push({
          object: "attachment",
          id: s.id,
          url: `/attachments/${view.id}/${s.id}`,
          fileName: encName,
          key: encKey,
          size: String(encData.length),
          sizeName: formatBytes(encData.length),
        });
      }
    }

    ciphers.set(view.id, cipherObj);
  }
  seeder.free();
  managed.free();

  const validTokens = new Set();
  const remembered2faByDevice = new Map();
  const passkeys = new Map([
    [
      "pk-demo-yubikey",
      {
        id: "pk-demo-yubikey",
        name: "YubiKey C NFC (Demo)",
        prfStatus: 0,
        encryptedUserKey: null,
        encryptedPublicKey: null,
        object: "webauthnCredential",
      },
    ],
    [
      "pk-demo-touchid",
      {
        id: "pk-demo-touchid",
        name: "MacBook Touch ID (Demo)",
        prfStatus: 1,
        encryptedUserKey: null,
        encryptedPublicKey: null,
        object: "webauthnCredential",
      },
    ],
  ]);

  const requireAuth = (req, res) => {
    const auth = req.headers.authorization || "";
    const tok = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    if (!validTokens.has(tok)) {
      sendJson(res, 401, { error: "unauthorized", message: "Invalid or expired token" });
      return false;
    }
    return true;
  };

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || "/", "http://localhost");
    const pathname = urlObj.pathname;
    const method = req.method || "GET";

    try {
      // Prelogin
      if (method === "POST" && pathname === "/identity/accounts/prelogin") {
        await readBody(req);
        return sendJson(res, 200, preloginData);
      }

      // Passkey login assertion options (Vaultwarden 1.38+)
      if (method === "GET" && pathname === "/identity/accounts/webauthn/assertion-options") {
        return sendJson(res, 200, {
          object: "webAuthnLoginAssertionOptions",
          token: crypto.randomBytes(16).toString("base64url"),
          options: {
            challenge: crypto.randomBytes(32).toString("base64url"),
            timeout: 60000,
            rpId: "localhost",
            allowCredentials: [],
            userVerification: "required",
            extensions: null,
          },
        });
      }

      // Passkeys list & management (Vaultwarden 1.38+)
      if (method === "GET" && pathname === "/api/webauthn") {
        if (!requireAuth(req, res)) return;
        return sendJson(res, 200, {
          object: "list",
          data: [...passkeys.values()],
          continuationToken: null,
        });
      }

      if (method === "POST" && pathname === "/api/webauthn/attestation-options") {
        if (!requireAuth(req, res)) return;
        const body = JSON.parse(await readBody(req));
        if (body.masterPasswordHash !== expectedAuthHash) {
          return sendJson(res, 400, { message: "Invalid master password." });
        }
        return sendJson(res, 200, {
          object: "webauthnCredentialCreateOptions",
          token: crypto.randomBytes(16).toString("base64url"),
          options: {
            rp: { name: "Lightwarden Demo", id: "localhost" },
            user: {
              id: Buffer.from(userId).toString("base64url"),
              name: normalizedEmail,
              displayName: "Lightwarden Demo",
            },
            challenge: crypto.randomBytes(32).toString("base64url"),
            pubKeyCredParams: [
              { type: "public-key", alg: -7 },
              { type: "public-key", alg: -257 },
            ],
            timeout: 60000,
            excludeCredentials: [],
            authenticatorSelection: {
              residentKey: "required",
              requireResidentKey: true,
              userVerification: "required",
            },
            attestation: "none",
            extensions: null,
          },
        });
      }

      if (method === "POST" && pathname === "/api/webauthn/assertion-options") {
        if (!requireAuth(req, res)) return;
        const body = JSON.parse(await readBody(req));
        if (body.masterPasswordHash !== expectedAuthHash) {
          return sendJson(res, 400, { message: "Invalid master password." });
        }
        return sendJson(res, 200, {
          object: "webAuthnLoginAssertionOptions",
          token: crypto.randomBytes(16).toString("base64url"),
          options: {
            challenge: crypto.randomBytes(32).toString("base64url"),
            timeout: 60000,
            rpId: "localhost",
            allowCredentials: [],
            userVerification: "required",
            extensions: null,
          },
        });
      }

      if (method === "POST" && pathname === "/api/webauthn") {
        if (!requireAuth(req, res)) return;
        const body = JSON.parse(await readBody(req));
        const id = crypto.randomUUID();
        const prfStatus = !body.supportsPrf
          ? 2
          : body.encryptedUserKey && body.encryptedPublicKey && body.encryptedPrivateKey
            ? 0
            : 1;
        const cred = {
          id,
          name: String(body.name || "Passkey"),
          prfStatus,
          encryptedUserKey: body.encryptedUserKey || null,
          encryptedPublicKey: body.encryptedPublicKey || null,
          object: "webauthnCredential",
        };
        passkeys.set(id, cred);
        return sendJson(res, 200, cred);
      }

      const pkDeleteMatch = /^\/api\/webauthn\/([^/]+)\/delete$/.exec(pathname);
      if (method === "POST" && pkDeleteMatch) {
        if (!requireAuth(req, res)) return;
        const body = JSON.parse(await readBody(req));
        if (body.masterPasswordHash !== expectedAuthHash) {
          return sendJson(res, 400, { message: "Invalid master password." });
        }
        const id = decodeURIComponent(pkDeleteMatch[1]);
        if (!passkeys.delete(id)) {
          return sendJson(res, 404, { message: "Credential not found." });
        }
        return sendJson(res, 200, {});
      }

      // Token login / refresh
      if (method === "POST" && pathname === "/identity/connect/token") {
        const raw = await readBody(req);
        const form = new URLSearchParams(raw);
        const grantType = form.get("grant_type");

        if (grantType === "refresh_token") {
          const newTok = crypto.randomBytes(24).toString("hex");
          validTokens.add(newTok);
          return sendJson(res, 200, {
            access_token: newTok,
            expires_in: 3600,
            token_type: "Bearer",
            refresh_token: form.get("refresh_token"),
            Key: encUserKey,
            PrivateKey: encPrivKey,
            Kdf: preloginData.kdf,
            KdfIterations: preloginData.kdfIterations,
            KdfMemory: preloginData.kdfMemory,
            KdfParallelism: preloginData.kdfParallelism,
          });
        }

        const username = (form.get("username") || "").trim().toLowerCase();
        const passwordHash = form.get("password") || "";
        if (username !== normalizedEmail || passwordHash !== expectedAuthHash) {
          return sendJson(res, 400, {
            error: "invalid_grant",
            error_description: "Username or password is incorrect. Try again.",
          });
        }

        let issuedTwoFactorToken;
        if (require2faCode) {
          const provided = form.get("twoFactorToken");
          const provider = form.get("twoFactorProvider");
          const deviceId = form.get("deviceIdentifier") || "";
          const remember = form.get("twoFactorRemember") === "1";

          if (!provided) {
            return sendJson(res, 400, {
              error: "invalid_grant",
              error_description: "Two factor required.",
              TwoFactorProviders2: { "0": null },
            });
          }

          if (provider === "5") {
            const expectedRemember = remembered2faByDevice.get(deviceId);
            if (!expectedRemember || provided !== expectedRemember) {
              return sendJson(res, 400, {
                error: "invalid_grant",
                error_description: "Two factor required.",
                TwoFactorProviders2: { "0": null },
              });
            }
          } else {
            if (provided !== require2faCode) {
              return sendJson(res, 400, {
                error: "invalid_grant",
                error_description: "Invalid two-factor verification code.",
              });
            }
            if (remember && deviceId) {
              issuedTwoFactorToken = crypto.randomBytes(24).toString("hex");
              remembered2faByDevice.set(deviceId, issuedTwoFactorToken);
            }
          }
        }

        const token = crypto.randomBytes(24).toString("hex");
        const refresh = crypto.randomBytes(24).toString("hex");
        validTokens.add(token);
        return sendJson(res, 200, {
          access_token: token,
          expires_in: 3600,
          token_type: "Bearer",
          refresh_token: refresh,
          ...(issuedTwoFactorToken ? { TwoFactorToken: issuedTwoFactorToken } : {}),
          Key: encUserKey,
          PrivateKey: encPrivKey,
          Kdf: preloginData.kdf,
          KdfIterations: preloginData.kdfIterations,
          KdfMemory: preloginData.kdfMemory,
          KdfParallelism: preloginData.kdfParallelism,
        });
      }

      // Sync
      if (method === "GET" && pathname === "/api/sync") {
        if (!requireAuth(req, res)) return;
        return sendJson(res, 200, {
          object: "sync",
          profile: {
            object: "profile",
            id: userId,
            name: "Lightwarden Demo",
            email: normalizedEmail,
            emailVerified: true,
            key: encUserKey,
            privateKey: encPrivKey,
            twoFactorEnabled: Boolean(require2faCode),
            organizations: [],
          },
          folders: [...folders.values()],
          ciphers: [...ciphers.values()],
          collections: [],
        });
      }

      // Bulk move ciphers
      if (method === "PUT" && pathname === "/api/ciphers/move") {
        if (!requireAuth(req, res)) return;
        const body = JSON.parse(await readBody(req));
        const ts = new Date().toISOString();
        for (const id of body.ids || []) {
          const existing = ciphers.get(id);
          if (existing) {
            existing.folderId = body.folderId ?? null;
            existing.revisionDate = ts;
          }
        }
        return sendJson(res, 200, {});
      }

      // Bulk soft delete
      if (method === "PUT" && pathname === "/api/ciphers/delete") {
        if (!requireAuth(req, res)) return;
        const body = JSON.parse(await readBody(req));
        const ts = new Date().toISOString();
        for (const id of body.ids || []) {
          const existing = ciphers.get(id);
          if (existing) {
            existing.deletedDate = ts;
            existing.revisionDate = ts;
          }
        }
        return sendJson(res, 200, {});
      }

      // Bulk restore
      if (method === "PUT" && pathname === "/api/ciphers/restore") {
        if (!requireAuth(req, res)) return;
        const body = JSON.parse(await readBody(req));
        const ts = new Date().toISOString();
        for (const id of body.ids || []) {
          const existing = ciphers.get(id);
          if (existing) {
            existing.deletedDate = null;
            existing.revisionDate = ts;
          }
        }
        return sendJson(res, 200, {});
      }

      // Create cipher
      if (method === "POST" && pathname === "/api/ciphers") {
        if (!requireAuth(req, res)) return;
        const body = JSON.parse(await readBody(req));
        const id = crypto.randomUUID();
        const ts = new Date().toISOString();
        const created = {
          object: "cipherDetails",
          ...body,
          id,
          collectionIds: body.collectionIds || [],
          edit: true,
          viewPassword: true,
          organizationUseTotp: false,
          creationDate: ts,
          revisionDate: ts,
          deletedDate: null,
        };
        ciphers.set(id, created);
        return sendJson(res, 200, created);
      }

      // Partial cipher update (favorite / folderId)
      const partialMatch = /^\/api\/ciphers\/([^/]+)\/partial$/.exec(pathname);
      if (method === "PUT" && partialMatch) {
        if (!requireAuth(req, res)) return;
        const id = decodeURIComponent(partialMatch[1]);
        const existing = ciphers.get(id);
        if (!existing) return sendJson(res, 404, { message: "Cipher not found" });
        const body = JSON.parse(await readBody(req));
        const updated = {
          ...existing,
          folderId: body.folderId ?? null,
          favorite: Boolean(body.favorite),
          revisionDate: new Date().toISOString(),
        };
        ciphers.set(id, updated);
        return sendJson(res, 200, updated);
      }

      // Attachment v2 slot creation
      const attV2Match = /^\/api\/ciphers\/([^/]+)\/attachment\/v2$/.exec(pathname);
      if (method === "POST" && attV2Match) {
        if (!requireAuth(req, res)) return;
        const cipherId = decodeURIComponent(attV2Match[1]);
        const existing = ciphers.get(cipherId);
        if (!existing) return sendJson(res, 404, { message: "Cipher not found" });
        const body = JSON.parse(await readBody(req));
        const attId = crypto.randomBytes(10).toString("hex");
        const attObj = {
          object: "attachment",
          id: attId,
          url: `/attachments/${cipherId}/${attId}`,
          fileName: body.fileName,
          key: body.key,
          size: String(body.fileSize || 0),
          sizeName: formatBytes(Number(body.fileSize || 0)),
        };
        existing.attachments = [...(existing.attachments || []), attObj];
        existing.revisionDate = new Date().toISOString();
        return sendJson(res, 200, {
          object: "attachment-fileUpload",
          attachmentId: attId,
          url: `/api/ciphers/${cipherId}/attachment/${attId}`,
          fileUploadType: 0,
          cipherResponse: existing,
        });
      }

      // Attachment upload / metadata / delete
      const attItemMatch = /^\/api\/ciphers\/([^/]+)\/attachment\/([^/]+)$/.exec(pathname);
      if (attItemMatch) {
        if (!requireAuth(req, res)) return;
        const cipherId = decodeURIComponent(attItemMatch[1]);
        const attId = decodeURIComponent(attItemMatch[2]);
        const existing = ciphers.get(cipherId);
        if (!existing) return sendJson(res, 404, { message: "Cipher not found" });

        if (method === "POST") {
          // Parse multipart/form-data cleanly using Web Request.formData()
          const chunks = [];
          for await (const ch of req) chunks.push(ch);
          const rawBuf = Buffer.concat(chunks);
          const webReq = new Request("http://localhost/upload", {
            method: "POST",
            headers: { "content-type": req.headers["content-type"] || "" },
            body: rawBuf,
          });
          const fd = await webReq.formData();
          const dataField = fd.get("data");
          const bytes =
            dataField && typeof dataField.arrayBuffer === "function"
              ? Buffer.from(await dataField.arrayBuffer())
              : rawBuf;
          attachmentBlobs.set(`${cipherId}/${attId}`, bytes);
          const meta = (existing.attachments || []).find((a) => a.id === attId);
          if (meta) {
            meta.size = String(bytes.length);
            meta.sizeName = formatBytes(bytes.length);
          }
          return sendJson(res, 200, existing);
        }

        if (method === "GET") {
          const meta = (existing.attachments || []).find((a) => a.id === attId);
          if (!meta) return sendJson(res, 404, { message: "Attachment not found" });
          return sendJson(res, 200, meta);
        }

        if (method === "DELETE") {
          existing.attachments = (existing.attachments || []).filter((a) => a.id !== attId);
          attachmentBlobs.delete(`${cipherId}/${attId}`);
          existing.revisionDate = new Date().toISOString();
          return sendJson(res, 200, {});
        }
      }

      // Attachment binary download
      const attBlobMatch = /^\/attachments\/([^/]+)\/([^/]+)$/.exec(pathname);
      if (method === "GET" && attBlobMatch) {
        const key = `${decodeURIComponent(attBlobMatch[1])}/${decodeURIComponent(attBlobMatch[2])}`;
        const blob = attachmentBlobs.get(key);
        if (!blob) {
          res.writeHead(404);
          return res.end("Not found");
        }
        res.writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Length": String(blob.length),
          "Cache-Control": "no-store",
        });
        return res.end(blob);
      }

      // Single cipher routes
      const cipherMatch = /^\/api\/ciphers\/([^/]+)(\/delete|\/restore)?$/.exec(pathname);
      if (cipherMatch) {
        if (!requireAuth(req, res)) return;
        const id = decodeURIComponent(cipherMatch[1]);
        const action = cipherMatch[2] || "";
        const existing = ciphers.get(id);
        if (!existing) return sendJson(res, 404, { message: "Cipher not found" });

        if (method === "PUT" && action === "/delete") {
          existing.deletedDate = new Date().toISOString();
          existing.revisionDate = existing.deletedDate;
          return sendJson(res, 200, {});
        }
        if (method === "PUT" && action === "/restore") {
          existing.deletedDate = null;
          existing.revisionDate = new Date().toISOString();
          return sendJson(res, 200, existing);
        }
        if (method === "PUT" && action === "") {
          const body = JSON.parse(await readBody(req));
          const updated = {
            ...existing,
            ...body,
            id,
            revisionDate: new Date().toISOString(),
          };
          ciphers.set(id, updated);
          return sendJson(res, 200, updated);
        }
        if (method === "DELETE" && action === "") {
          ciphers.delete(id);
          return sendJson(res, 200, {});
        }
      }

      // Folders CRUD
      if (method === "POST" && pathname === "/api/folders") {
        if (!requireAuth(req, res)) return;
        const body = JSON.parse(await readBody(req));
        const id = crypto.randomUUID();
        const folder = {
          object: "folder",
          id,
          name: body.name,
          revisionDate: new Date().toISOString(),
        };
        folders.set(id, folder);
        return sendJson(res, 200, folder);
      }

      const folderMatch = /^\/api\/folders\/([^/]+)$/.exec(pathname);
      if (folderMatch) {
        if (!requireAuth(req, res)) return;
        const id = decodeURIComponent(folderMatch[1]);
        if (method === "DELETE") {
          folders.delete(id);
          for (const c of ciphers.values()) {
            if (c.folderId === id) c.folderId = null;
          }
          return sendJson(res, 200, {});
        }
        if (method === "PUT") {
          const body = JSON.parse(await readBody(req));
          const existing = folders.get(id);
          if (!existing) return sendJson(res, 404, { message: "Folder not found" });
          existing.name = body.name;
          existing.revisionDate = new Date().toISOString();
          return sendJson(res, 200, existing);
        }
      }

      // Static web-vault files
      if (serveStatic && (method === "GET" || method === "HEAD")) {
        const cleanRel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
        const resolved = path.resolve(DIST_DIR, cleanRel);
        if (!resolved.startsWith(DIST_DIR) || !fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
          const indexHtml = path.join(DIST_DIR, "index.html");
          if (fs.existsSync(indexHtml)) {
            res.writeHead(200, {
              "Content-Type": "text/html; charset=utf-8",
              "Content-Security-Policy": CSP_HEADER,
            });
            return res.end(method === "HEAD" ? undefined : fs.readFileSync(indexHtml));
          }
          res.writeHead(404);
          return res.end("Not found");
        }
        const ext = path.extname(resolved);
        res.writeHead(200, {
          "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
          "Content-Security-Policy": CSP_HEADER,
          "Cache-Control": ext === ".html" ? "no-cache" : "public, max-age=31536000, immutable",
        });
        return res.end(method === "HEAD" ? undefined : fs.readFileSync(resolved));
      }

      sendJson(res, 404, { message: `Unhandled ${method} ${pathname}` });
    } catch (err) {
      sendJson(res, 500, { message: err instanceof Error ? err.message : String(err) });
    }
  });

  return { server, email: normalizedEmail, password, expectedAuthHash, folderIds };
}

// Run directly as a live demo server if executed from CLI
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 8789);
  const host = process.env.HOST || "0.0.0.0";
  const { server, email, password } = await createMockVaultwardenServer();
  server.listen(port, host, () => {
    console.log(`Lightwarden Vaultwarden-compatible demo server listening on http://${host}:${port}`);
    console.log(`Demo credentials: ${email} / ${password}`);
  });
}
