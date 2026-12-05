# Security Policy

## Architecture & Scope

Lightwarden is a static web vault frontend backed by unmodified [Vaultwarden](https://github.com/dani-garcia/vaultwarden) and Bitwarden's official Rust WebAssembly SDK (`@bitwarden/sdk-internal`).

- All cryptographic operations run inside `@bitwarden/sdk-internal` (no custom cryptography).
- Session tokens and decrypted vault data remain strictly in memory.
- Strict Content Security Policy (`default-src 'self'`, zero inline scripts/styles, zero external CDNs).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** ("Report a vulnerability" in the **Security** tab of this repository).

- For vulnerabilities in the **Vaultwarden server**, please report directly to the [Vaultwarden security policy](https://github.com/dani-garcia/vaultwarden/security/policy).
- For vulnerabilities in **Bitwarden's Rust SDK (`@bitwarden/sdk-internal`)**, please report via [Bitwarden's vulnerability disclosure program](https://bitwarden.com/help/vulnerability-disclosure/).
