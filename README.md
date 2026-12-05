<p align="center">
  <img src="./public/favicon.svg" width="88" height="88" alt="Lightwarden" />
</p>

<h1 align="center">Lightwarden</h1>

<p align="center">
  A lightweight, modern web vault for <strong>Vaultwarden</strong> powered by Bitwarden's official Rust WASM SDK — shipped as a single <strong>~13.3&nbsp;MiB</strong> <code>FROM scratch</code> container.
</p>

<p align="center">
  <a href="https://github.com/aeharding/lightwarden/actions/workflows/ci.yml"><img src="https://github.com/aeharding/lightwarden/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/aeharding/lightwarden/releases"><img src="https://img.shields.io/github/v/release/aeharding/lightwarden" alt="Release" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/github/license/aeharding/lightwarden" alt="License" /></a>
</p>

---

## Why Lightwarden?

Official `vaultwarden/server:alpine` ships Bitwarden's full Angular web vault (~162 MB of enterprise billing, orgs, and 60+ locale packs).

**Lightwarden** keeps the **100% unmodified Vaultwarden binary** on the backend (so all official Bitwarden mobile, desktop, browser, and CLI clients work unchanged) and replaces `/web-vault` with a fast Preact UI backed by `@bitwarden/sdk-internal` (Bitwarden's official Rust crypto compiled to WebAssembly).

| Container Image | Compressed | Extracted (Disk / Flash) |
| --- | ---: | ---: |
| Official `vaultwarden/server:alpine` | ~63.3 MiB | ~226–305 MB |
| `ghcr.io/aeharding/lightwarden:latest` (`FROM scratch`) | ~20.0 MiB | ~51.5 MB |
| **`ghcr.io/aeharding/lightwarden:slim`** (`FROM scratch` + UPX) | **~12.9 MiB** | **~13.3 MiB** |

Multi-arch images are published for `linux/amd64`, `linux/arm64`, and `linux/arm/v7` (small enough to run on constrained flash devices like a MikroTik router).

## Quickstart

### Single container (recommended)

```bash
docker run -d \
  --name lightwarden \
  -p 8080:80 \
  -e DOMAIN="https://vault.example.com" \
  -v lightwarden-data:/data \
  ghcr.io/aeharding/lightwarden:slim
```

Or use [docker-compose.slim.yml](./docker-compose.slim.yml) (`slim`) / [docker-compose.yml](./docker-compose.yml) (`latest`).

### Drop into an existing Vaultwarden instance

Download `lightwarden-web-vault.tar.gz` (**~3.5 MiB** vs ~162 MB for the official Angular `web-vault`) from [Releases](https://github.com/aeharding/lightwarden/releases), extract it, and point `WEB_VAULT_FOLDER` at the directory.

## Features

- **Official Bitwarden Cryptography:** PBKDF2-SHA256, Argon2id, vault & folder encryption, v2 encrypted attachments, TOTP, and password/passphrase generation all run through `@bitwarden/sdk-internal`.
- **2FA & Hardware Keys:** WebAuthn / FIDO2 (`provider = 7`), Authenticator TOTP, YubiKey OTP, and Email 2FA.
- **Round-Trip Safe Editing:** Editing an item preserves passkeys (`fido2Credentials`), linked fields, password history, attachments, and custom fields untouched.
- **Fast Daily Workflow:** `⌘K` command palette, keyboard navigation & mnemonic shortcuts, Shift+click bulk move/trash/restore, drag-and-drop encrypted attachments, offline TOTP QR codes, Vault Health audit, and Bitwarden JSON export.

## Customizing Your Instance

Lightwarden runs unmodified Vaultwarden with a **single `/data` volume** — no extra mounts or sidecars:

1. Open **Config & Export → Instance Config Generator** in the app to live-preview your instance name, theme, preset or custom hex accent color, density, auto-lock, clipboard clear, and login splash setting.
2. Click **Download `lightwarden.json`** and place it in `/data/lightwarden.json`.
3. *(Optional)* Drop a custom login splash image at `/data/lightwarden-welcome.webp`.

Settings in the Config Generator preview in-session only (nothing is saved to browser storage) so `/data/lightwarden.json` remains the single source of truth.

## Security Model

- **Zero custom cryptography:** All crypto runs inside `@bitwarden/sdk-internal` WASM.
- **In-memory keys & tokens:** Session tokens and decrypted vault data live strictly in RAM (never `localStorage`, `sessionStorage`, or cookies), with configurable auto-lock and clipboard auto-clear.
- **Strict CSP:** `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:` — zero inline scripts, zero inline styles, zero third-party CDNs or fonts.
- **Unmodified backend:** `ENTRYPOINT ["/vaultwarden"]` from the pinned official `vaultwarden/server:1.37.5-alpine` image digest.

## Verifying Attestations & Reproducibility

Every release publishes pinned-digest builds with **GitHub SLSA Build Provenance attestations** and **OCI SBOMs**.

### Verify a container image

```bash
gh attestation verify oci://ghcr.io/aeharding/lightwarden:slim \
  --owner aeharding
```

### Verify the web-vault tarball & immutable release

```bash
gh release verify v0.1.0 -R aeharding/lightwarden
gh attestation verify lightwarden-web-vault.tar.gz \
  --owner aeharding
```

### Reproduce `lightwarden-web-vault.tar.gz` locally

```bash
SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct)
mkdir -p out-dist
docker run --rm -v "$PWD:/src:ro" -v "$PWD/out-dist:/out" \
  node:22-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694 \
  sh -ec 'cp -r /src/package.json /src/package-lock.json /src/index.html /src/tsconfig.json /src/vite.config.ts /src/public /src/src /tmp/ && cd /tmp && npm ci --no-audit --no-fund && npm run build && chmod -R u=rwX,go=rX /tmp/dist && cp -a /tmp/dist/. /out/'
tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner \
  --mode='u+rwX,go+rX,go-w' \
  -cf - -C out-dist . | gzip -n -9 > lightwarden-web-vault.tar.gz
sha256sum lightwarden-web-vault.tar.gz
```

## Development

```bash
npm ci
npm run build         # Type-check + production build
npm test              # Unit, crypto, WebAuthn, QR, health & CSP budget tests
npm run test:real-vw  # Full E2E test against a live Vaultwarden container
npm run demo          # Local Vaultwarden-compatible demo server on :8789
```

## License

[MIT](./LICENSE)
