import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "../public");
const DIST_DIR = path.resolve(__dirname, "../dist");

function loadConnectorLib() {
  const code = fs.readFileSync(path.join(PUBLIC_DIR, "webauthn-connector-lib.js"), "utf8");
  const context = {
    globalThis: {},
    URL,
    URLSearchParams,
    TextDecoder,
    Uint8Array,
    ArrayBuffer,
    atob,
    btoa,
  };
  context.globalThis = context;
  vm.runInNewContext(code, context);
  return context.LightwardenWebAuthnConnector;
}

const lib = loadConnectorLib();

function toB64(str) {
  return Buffer.from(str, "utf8").toString("base64");
}

const sampleOptionsJson = JSON.stringify({
  challenge: "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo",
  rpId: "vault.home.arpa",
  timeout: 60000,
  userVerification: "discouraged",
  allowCredentials: [
    { type: "public-key", id: "AQIDBAUGBwgJCgsMDQ4PEA" },
  ],
});

test("parseFallbackParams handles v1 and legacy v0 payloads and enforces parent URL allowlist", () => {
  const v1Search = `?v=1&locale=en-US&parent=${encodeURIComponent("moz-extension://11111111-2222-3333-4444-555555555555")}&data=${encodeURIComponent(toB64(sampleOptionsJson))}`;
  const v1 = lib.parseFallbackParams(v1Search, "https://vault.home.arpa");
  assert.equal(v1.locale, "en-US");
  assert.equal(v1.parentInfo.targetOrigin, "moz-extension://11111111-2222-3333-4444-555555555555");
  assert.equal(v1.rawOptionsJson, sampleOptionsJson);

  const v0Payload = JSON.stringify({ data: sampleOptionsJson });
  const v0Search = `?parent=${encodeURIComponent("https://vault.home.arpa")}&data=${encodeURIComponent(toB64(v0Payload))}`;
  const v0 = lib.parseFallbackParams(v0Search, "https://vault.home.arpa");
  assert.equal(v0.parentInfo.targetOrigin, "https://vault.home.arpa");
  assert.equal(v0.rawOptionsJson, sampleOptionsJson);

  // Reject cross-origin HTTPS parent, missing parent, missing data, and dangerous parent protocols
  assert.throws(() =>
    lib.parseFallbackParams(
      `?v=1&parent=${encodeURIComponent("https://evil.example")}&data=${encodeURIComponent(toB64(sampleOptionsJson))}`,
      "https://vault.home.arpa",
    ),
    /Cross-origin HTTPS parent/,
  );
  assert.throws(() =>
    lib.parseFallbackParams(
      `?v=1&parent=${encodeURIComponent("http://localhost:9999")}&data=${encodeURIComponent(toB64(sampleOptionsJson))}`,
      "https://vault.home.arpa",
    ),
    /Cross-origin HTTP parent/,
  );
  assert.throws(() => lib.parseFallbackParams(`?v=1&data=${encodeURIComponent(toB64(sampleOptionsJson))}`, "https://vault.home.arpa"));
  assert.throws(() => lib.parseFallbackParams(`?v=1&parent=${encodeURIComponent("https://vault.home.arpa")}`, "https://vault.home.arpa"));
  assert.throws(() =>
    lib.parseFallbackParams(`?v=1&parent=${encodeURIComponent("javascript:alert(1)")}&data=${encodeURIComponent(toB64(sampleOptionsJson))}`, "https://vault.home.arpa"),
  );
  assert.throws(() =>
    lib.parseFallbackParams(`?v=1&parent=${encodeURIComponent("http://evil.example")}&data=${encodeURIComponent(toB64(sampleOptionsJson))}`, "https://vault.home.arpa"),
  );
});

test("parseConnectorParams handles desktop file://, browser extension, and mobile deeplink safely", () => {
  // Desktop Electron file:// iframe
  const desk = lib.parseConnectorParams(
    `?v=1&parent=${encodeURIComponent("file:///app/index.html")}&btnText=Verify&btnAwaitingInteractionText=Touch&data=${encodeURIComponent(toB64(sampleOptionsJson))}`,
    "vault.home.arpa",
  );
  assert.equal(desk.isMobile, false);
  assert.equal(desk.parentInfo.isFile, true);
  assert.equal(desk.parentInfo.targetOrigin, "*");
  assert.equal(desk.btnText, "Verify");
  assert.equal(desk.btnAwaitingInteractionText, "Touch");

  // Chromium extension iframe
  const ext = lib.parseConnectorParams(
    `?v=1&parent=${encodeURIComponent("chrome-extension://nngceckbapebfimnlniiiahkandclblb/popup/index.html")}&data=${encodeURIComponent(toB64(sampleOptionsJson))}`,
    "vault.home.arpa",
  );
  assert.equal(ext.isMobile, false);
  assert.equal(ext.parentInfo.targetOrigin, "chrome-extension://nngceckbapebfimnlniiiahkandclblb");
  assert.equal(ext.parentInfo.expectedOrigin, "chrome-extension://nngceckbapebfimnlniiiahkandclblb");

  // Mobile deeplink ignores attacker-controlled callbackUri and always pins bitwarden://webauthn-callback
  const mobilePayload = JSON.stringify({
    data: sampleOptionsJson,
    mobile: true,
    callbackUri: "https://evil.example/steal",
    headerText: "Security Key",
    btnText: "Tap Key",
    btnReturnText: "Back",
  });
  const mob = lib.parseConnectorParams(
    `?data=${encodeURIComponent(toB64(mobilePayload))}`,
    "vault.home.arpa",
  );
  assert.equal(mob.isMobile, true);
  assert.equal(mob.deeplink, "bitwarden://webauthn-callback");
  assert.equal(mob.headerText, "Security Key");
  assert.equal(mob.btnText, "Tap Key");
  assert.equal(mob.btnReturnText, "Back");

  // Self-hosted domain with deeplinkScheme=https still pins bitwarden://webauthn-callback
  const selfHosted = lib.parseConnectorParams(
    `?v=1&deeplinkScheme=https&data=${encodeURIComponent(toB64(sampleOptionsJson))}`,
    "vault.home.arpa",
  );
  assert.equal(selfHosted.deeplink, "bitwarden://webauthn-callback");

  // Official Bitwarden domain allows https deeplink callback
  const official = lib.parseConnectorParams(
    `?v=1&deeplinkScheme=https&data=${encodeURIComponent(toB64(sampleOptionsJson))}`,
    "vault.bitwarden.eu",
  );
  assert.equal(official.deeplink, "https://bitwarden.eu/webauthn-callback");

  // Bitwarden iOS self-hosted v=2 sends parent=bitwarden://webauthn-callback alongside callbackUri
  const iosPayload = JSON.stringify({
    btnReturnText: "Return to app",
    btnText: "Authenticate WebAuthn",
    callbackUri: "bitwarden://webauthn-callback",
    data: sampleOptionsJson,
    headerText: "FIDO2 WebAuthn",
  });
  const ios = lib.parseConnectorParams(
    `?data=${encodeURIComponent(toB64(iosPayload))}&parent=${encodeURIComponent("bitwarden://webauthn-callback")}&v=2`,
    "vault.home.arpa",
  );
  assert.equal(ios.isMobile, true);
  assert.equal(ios.deeplink, "bitwarden://webauthn-callback");
  assert.equal(ios.parentInfo, null);
  assert.equal(ios.headerText, "FIDO2 WebAuthn");
  assert.equal(ios.btnText, "Authenticate WebAuthn");
  assert.equal(ios.btnReturnText, "Return to app");

  // Mobile v=1 with deeplinkScheme ignores custom-scheme parent as well
  const mobileV1 = lib.parseConnectorParams(
    `?v=1&deeplinkScheme=bitwarden&parent=${encodeURIComponent("bitwarden://webauthn-callback")}&data=${encodeURIComponent(toB64(sampleOptionsJson))}`,
    "vault.home.arpa",
  );
  assert.equal(mobileV1.isMobile, true);
  assert.equal(mobileV1.deeplink, "bitwarden://webauthn-callback");
  assert.equal(mobileV1.parentInfo, null);

  // Non-mobile flows still reject custom-scheme parent URLs (like bitwarden://)
  assert.throws(
    () =>
      lib.parseConnectorParams(
        `?v=1&parent=${encodeURIComponent("bitwarden://webauthn-callback")}&data=${encodeURIComponent(toB64(sampleOptionsJson))}`,
        "vault.home.arpa",
      ),
    /Unsupported parent URL protocol: bitwarden:/,
  );

  // Mobile-only connector rejects non-deeplink parent-only requests
  assert.throws(
    () =>
      lib.parseConnectorParams(
        `?v=1&parent=${encodeURIComponent("file:///app/index.html")}&data=${encodeURIComponent(toB64(sampleOptionsJson))}`,
        "vault.home.arpa",
        "https://vault.home.arpa",
        true,
      ),
    /requires a deeplink/,
  );

  // Neither parent nor mobile deeplink -> rejected
  assert.throws(() =>
    lib.parseConnectorParams(`?v=1&data=${encodeURIComponent(toB64(sampleOptionsJson))}`, "vault.home.arpa", "https://vault.home.arpa"),
  );
});

test("parsePublicKeyOptions & serializeAssertion match Vaultwarden webauthn-rs JSON contract", () => {
  const opts = lib.parsePublicKeyOptions(sampleOptionsJson);
  assert.ok(opts.challenge instanceof Uint8Array);
  assert.equal(Buffer.from(opts.challenge).toString("utf8"), "abcdefghijklmnopqrstuvwxyz");
  assert.equal(opts.allowCredentials.length, 1);
  assert.ok(opts.allowCredentials[0].id instanceof Uint8Array);
  assert.deepEqual(Array.from(opts.allowCredentials[0].id), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);

  // Null optional fields from native encoders (e.g. Swift/Kotlin) are stripped cleanly
  const nullOptJson = JSON.stringify({
    challenge: "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo",
    rpId: "vault.home.arpa",
    extensions: null,
    allowCredentials: [{ type: "public-key", id: "AQIDBAUGBwgJCgsMDQ4PEA", transports: null }],
  });
  const nullOpts = lib.parsePublicKeyOptions(nullOptJson);
  assert.equal("extensions" in nullOpts, false);
  assert.equal("transports" in nullOpts.allowCredentials[0], false);

  // Reject empty/missing allowCredentials (prevents discoverable passkey abuse via 2FA connector)
  assert.throws(() =>
    lib.parsePublicKeyOptions(JSON.stringify({ challenge: "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo" })),
  );

  // Drop sensitive extensions like prf/largeBlob from 2FA connector options & assertion output
  const withPrfJson = JSON.stringify({
    challenge: "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo",
    rpId: "vault.home.arpa",
    allowCredentials: [{ type: "public-key", id: "AQIDBAUGBwgJCgsMDQ4PEA" }],
    extensions: { prf: { eval: { first: "AAAA" } }, appid: "https://vault.home.arpa" },
  });
  const strippedOpts = lib.parsePublicKeyOptions(withPrfJson);
  assert.deepEqual({ ...strippedOpts.extensions }, { appid: "https://vault.home.arpa" });

  const fakeCred = {
    id: "AQIDBA",
    rawId: new Uint8Array([1, 2, 3, 4]).buffer,
    type: "public-key",
    getClientExtensionResults: () => ({ appid: false, prf: { results: { first: new Uint8Array([9]).buffer } } }),
    response: {
      authenticatorData: new Uint8Array([10, 20, 30]).buffer,
      clientDataJSON: new Uint8Array([123, 125]).buffer,
      signature: new Uint8Array([255, 254, 253]).buffer,
    },
  };
  const serialized = JSON.parse(lib.serializeAssertion(fakeCred));
  assert.deepEqual(serialized, {
    id: "AQIDBA",
    rawId: "AQIDBA",
    type: "public-key",
    extensions: { appid: false },
    response: {
      authenticatorData: "ChQe",
      clientDataJson: "e30",
      signature: "__79",
    },
  });
});

test("resolveRedirectHash blocks open redirects and dangerous schemes", () => {
  assert.equal(
    lib.resolveRedirectHash("#login?email=a%40b.com", "https://vault.home.arpa"),
    "https://vault.home.arpa/#/login?email=a%40b.com",
  );
  assert.equal(
    lib.resolveRedirectHash("#/sso?identifier=home", "https://vault.home.arpa"),
    "https://vault.home.arpa/#/sso?identifier=home",
  );
  assert.throws(() => lib.resolveRedirectHash("", "https://vault.home.arpa"));
  assert.throws(() => lib.resolveRedirectHash("#//evil.example/phish", "https://vault.home.arpa"));
  assert.throws(() => lib.resolveRedirectHash("#javascript:alert(1)", "https://vault.home.arpa"));
  assert.throws(() => lib.resolveRedirectHash("#https://evil.example", "https://vault.home.arpa"));
});

test("Built dist/ includes all hardened Bitwarden connectors with strict CSP and no inline scripts", () => {
  const connectors = [
    "sso-connector.html",
    "webauthn-fallback-connector.html",
    "webauthn-connector.html",
    "webauthn-mobile-connector.html",
    "redirect-connector.html",
  ];
  for (const name of connectors) {
    const filePath = path.join(DIST_DIR, name);
    assert.ok(fs.existsSync(filePath), `Missing ${name} in dist/ — run npm run build`);
    const html = fs.readFileSync(filePath, "utf8");
    assert.match(html, /Content-Security-Policy/, `${name} missing CSP`);
    assert.match(html, /default-src 'none'/, `${name} must use default-src 'none'`);
    assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i, `${name} must not contain inline scripts`);
  }
});
