<p align="center">
  <img src="./public/favicon.svg" width="88" height="88" alt="Lightwarden" />
</p>

<h1 align="center">Lightwarden</h1>

<p align="center">
  A lightweight, modern web vault for <strong>Vaultwarden</strong> powered by Bitwarden's official Rust WASM SDK — shipped as a single <code>FROM scratch</code> container.
</p>

<p align="center">
  <a href="https://github.com/aeharding/lightwarden/actions/workflows/ci.yml"><img src="https://github.com/aeharding/lightwarden/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/aeharding/lightwarden/releases"><img src="https://img.shields.io/github/v/release/aeharding/lightwarden" alt="Release" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/github/license/aeharding/lightwarden" alt="License" /></a>
</p>

---

## Why Lightwarden?

Official `vaultwarden/server:alpine` ships Bitwarden's full Angular web vault (~162 MB of enterprise billing, orgs, and 60+ locale packs).

**Lightwarden** keeps the official **Vaultwarden 1.38.0** backend (so all official Bitwarden mobile, desktop, browser, and CLI clients work unchanged) and replaces `/web-vault` with a fast Preact UI backed by `@bitwarden/sdk-internal` (Bitwarden's official Rust crypto compiled to WebAssembly).

| Container Image | Compressed | Extracted (Disk / Flash) | Vaultwarden Binary |
| --- | ---: | ---: | --- |
| Official `vaultwarden/server:alpine` | ~63.3 MiB | ~226–305 MB | Unmodified |
| **`ghcr.io/aeharding/lightwarden:latest`** (`FROM scratch`) | ~20.0 MiB | ~51.5 MB | **Byte-for-byte unmodified** |
| **`ghcr.io/aeharding/lightwarden:slim`** (`FROM scratch`) | **~14.2 MiB** | **~14.6 MiB** | Pinned UPX 5.0.2 packed* |

\* Use `:latest` if your host enforces strict `seccomp` blocking `memfd_create`, SELinux `execmem`, or W^X policies; use `:slim` for minimal flash/RAM targets (such as a MikroTik router). Multi-arch images are published for `linux/amd64`, `linux/arm64`, and `linux/arm/v7`.

## Quickstart

### Single container (behind a TLS reverse proxy)

```bash
docker run -d \
  --name lightwarden \
  --read-only \
  --tmpfs /tmp \
  --cap-drop=ALL \
  --cap-add=NET_BIND_SERVICE \
  --security-opt=no-new-privileges:true \
  -p 127.0.0.1:8080:80 \
  -e DOMAIN="https://vault.example.com" \
  -v lightwarden-data:/data \
  ghcr.io/aeharding/lightwarden:latest
```

Or use [docker-compose.yml](./docker-compose.yml) (`latest`) / [docker-compose.slim.yml](./docker-compose.slim.yml) (`slim`). Health probes can hit `GET /alive`.

### Drop into an existing Vaultwarden instance

Download `lightwarden-web-vault.tar.gz` (**~3.3 MiB** vs ~162 MB for the official Angular `web-vault`) from [Releases](https://github.com/aeharding/lightwarden/releases), extract it, and point `WEB_VAULT_FOLDER` at the directory.

## Features

- **Official Bitwarden Cryptography:** PBKDF2-SHA256, Argon2id, V1 & V2 account encryption, vault & folder encryption, v2 encrypted attachments, TOTP, and password/passphrase generation all run through `@bitwarden/sdk-internal`.
- **Passkey Login & WebAuthn PRF Unlock:** Zero-typing discoverable FIDO2 passkey login with Bitwarden-compatible WebAuthn PRF vault decryption (`SHA-256("passwordless-login")` + HKDF-Expand + `PasskeyPrf` RSA wrapping, zero secrets in `localStorage`), plus full passkey enrollment/upgrade/deletion in **Settings & Export**.
- **2FA, SSO & Hardware Keys:** WebAuthn / FIDO2 (`provider = 7`), Authenticator TOTP, YubiKey OTP, Email 2FA, Vaultwarden OIDC SSO — plus CSP-hardened Bitwarden client connectors (`/sso-connector.html`, `/webauthn-fallback-connector.html`, `/webauthn-connector.html`, `/webauthn-mobile-connector.html`, and `/redirect-connector.html`) for browser extensions, desktop, and mobile apps.
- **Policy & Round-Trip Safety:** Enforces Master Password Re-prompt (`reprompt === 1`), organization `viewPassword === false`, Master Password re-verification on plaintext export, and preserves passkeys (`fido2Credentials`), linked fields, password history, custom fields, and attachments on edit.
- **Fast Daily Workflow:** `⌘K` command palette, keyboard navigation & mnemonic shortcuts, Shift+click bulk move/trash/restore, drag-and-drop encrypted attachments, offline TOTP QR codes, Vault Health audit, and Bitwarden JSON export.

## Customizing Your Instance

Lightwarden uses a **single `/data` volume** — no extra mounts or sidecars:

1. Open **Settings & Export → Instance Config Generator** in the app to live-preview your instance name, theme, preset or custom hex accent color, density, auto-lock, clipboard clear, and login splash setting.
2. Click **Download `lightwarden.json`** and place it in `/data/lightwarden.json`.
3. *(Optional)* Drop a custom login splash image at `/data/lightwarden-welcome.webp`.

Settings in the Config Generator preview in-session only (nothing is saved to browser storage) so `/data/lightwarden.json` remains the single source of truth. Keep `/data` private (`0700`) and do not share it with untrusted sidecars (Vaultwarden serves `/web-vault/config.json` and `/web-vault/custom-welcome.webp` via symlinks into `/data`).

## Security Model

- **Zero custom cryptography:** All crypto runs inside `@bitwarden/sdk-internal` WASM with strict KDF parameter validation.
- **In-memory keys & tokens:** Session tokens and decrypted vault data live strictly in RAM (never `localStorage`, `sessionStorage`, or cookies), with wall-clock auto-lock (survives sleep), `pagehide`/BFCache lock, and clipboard auto-clear. *(If you explicitly check "Remember this device (30 days)" during 2FA, only Vaultwarden's opaque `TwoFactorToken` + device UUID are saved locally — master password and vault decryption keys are never stored.)*
- **Strict CSP:** `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; form-action 'none'; frame-src 'none'; worker-src 'none'` + `Referrer-Policy: no-referrer`, zero inline scripts/styles, zero external CDNs.
- **Automated Upstream Tracking:** Daily Dependabot checks (Docker digests, Actions SHAs, npm with 3-day cooldown) plus [upstream-sync.yml](./.github/workflows/upstream-sync.yml) tracking new `dani-garcia/vaultwarden` and `@bitwarden/sdk-internal` releases with pre-merge hardened E2E verification.

## Verifying Attestations & Reproducibility

Every release is an **Immutable GitHub Release** anchoring `lightwarden-web-vault.tar.gz`, `SHA256SUMS`, and `IMAGE_DIGESTS.txt` (multi-arch OCI index digests for both `slim` and `standard`), signed with **GitHub SLSA Build Provenance attestations** and **OCI SBOMs**.

### Verify a container image (pin digest from `IMAGE_DIGESTS.txt`)

```bash
gh attestation verify oci://ghcr.io/aeharding/lightwarden@sha256:<digest> \
  --repo aeharding/lightwarden \
  --signer-workflow aeharding/lightwarden/.github/workflows/release.yml \
  --source-ref refs/tags/<tag> \
  --deny-self-hosted-runners
```

### Verify the immutable release & web-vault tarball

```bash
gh release verify <tag> -R aeharding/lightwarden
gh attestation verify lightwarden-web-vault.tar.gz \
  --repo aeharding/lightwarden \
  --signer-workflow aeharding/lightwarden/.github/workflows/release.yml \
  --source-ref refs/tags/<tag> \
  --deny-self-hosted-runners
```

### Reproduce `lightwarden-web-vault.tar.gz` locally (Linux / macOS / Windows)

```bash
SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct)
docker buildx build --target web-vault-tarball \
  --build-arg SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}" \
  --output type=local,dest=. .
sha256sum lightwarden-web-vault.tar.gz
```

## Development

```bash
npm ci --ignore-scripts
npm run build         # Type-check + production build
npm test              # Unit, crypto, WebAuthn, QR, health, security & CSP tests
npm run test:real-vw  # Full E2E test against a live Vaultwarden container
npm run demo          # Local Vaultwarden-compatible demo server on :8789
```

## License

[MIT](./LICENSE)
