# Multi-target reproducible Dockerfile for Lightwarden
# Targets:
#   - web-vault-tarball : deterministic lightwarden-web-vault.tar.gz only
#   - slim              : FROM scratch + pinned UPX-packed Vaultwarden (~13.5 MiB extracted)
#   - standard (default): FROM scratch + byte-for-byte unmodified official Vaultwarden

# 1. Build the ultralight Lightwarden frontend on the native builder architecture
FROM --platform=$BUILDPLATFORM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS frontend
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY index.html tsconfig.json vite.config.ts ./
COPY public ./public
COPY src ./src
COPY scripts/pack-web-vault.mjs ./scripts/pack-web-vault.mjs
RUN npm run build \
    && cp -a /build/dist /web-vault-standalone \
    && cp -a /build/dist /web-vault \
    && ln -sf /data/lightwarden.json /web-vault/config.json \
    && ln -sf /data/lightwarden-welcome.webp /web-vault/custom-welcome.webp

# 2. Deterministic web-vault release tarball (exported via --target web-vault-tarball)
FROM --platform=$BUILDPLATFORM frontend AS web-vault-tarball-build
ARG SOURCE_DATE_EPOCH=0
RUN SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}" node /build/scripts/pack-web-vault.mjs \
    /web-vault-standalone /out/lightwarden-web-vault.tar.gz

FROM scratch AS web-vault-tarball
COPY --from=web-vault-tarball-build /out/lightwarden-web-vault.tar.gz /lightwarden-web-vault.tar.gz

# 3. Extract the official audited static Vaultwarden 1.38.0 binary + CA bundle
FROM vaultwarden/server:1.38.0-alpine@sha256:2a74f1a9c84a5c51a516e506628b0ceadc4b86d59612857a724f4a0f91aa9707 AS vaultwarden
RUN test -x /vaultwarden \
    && ! ldd /vaultwarden 2>&1 | grep -q '=>' \
    && mkdir -p /empty-data /empty-tmp \
    && chmod 0700 /empty-data \
    && chmod 1777 /empty-tmp

# 4. Pinned official UPX 5.0.2 binary (verified by SHA-256; zero unpinned apk add)
FROM --platform=$BUILDPLATFORM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS upx-tool
ARG BUILDARCH
ARG UPX_VERSION=5.0.2
ARG UPX_SHA256_AMD64=ddc2654063fe4dc80d95b420788494e4db078ebb01a650692d623b5a9906e61e
ARG UPX_SHA256_ARM64=100310f74eb6f67694d1d0377f1c729b6a49238ce8c4de21ea2e7d3406186f8b
RUN set -eux; \
    case "${BUILDARCH}" in \
      amd64) UPX_ARCH="amd64_linux"; UPX_SHA="${UPX_SHA256_AMD64}" ;; \
      arm64) UPX_ARCH="arm64_linux"; UPX_SHA="${UPX_SHA256_ARM64}" ;; \
      *) echo "Unsupported BUILDARCH: ${BUILDARCH}" >&2; exit 1 ;; \
    esac; \
    wget -qO /tmp/upx.tar.xz "https://github.com/upx/upx/releases/download/v${UPX_VERSION}/upx-${UPX_VERSION}-${UPX_ARCH}.tar.xz"; \
    echo "${UPX_SHA}  /tmp/upx.tar.xz" | sha256sum -c -; \
    tar -xJf /tmp/upx.tar.xz -C /tmp; \
    mv "/tmp/upx-${UPX_VERSION}-${UPX_ARCH}/upx" /usr/local/bin/upx; \
    chmod 0755 /usr/local/bin/upx; \
    rm -rf /tmp/upx*

# 5. Cross-pack /vaultwarden natively on $BUILDPLATFORM with pinned UPX 5.0.2
FROM --platform=$BUILDPLATFORM upx-tool AS vaultwarden-packer
COPY --from=vaultwarden /vaultwarden /tmp/vaultwarden
RUN upx --lzma /tmp/vaultwarden -o /vaultwarden-slim \
    && chmod 0755 /vaultwarden-slim

# 6. Smoke-verify both static binaries execute cleanly inside FROM scratch on target arch
FROM scratch AS vaultwarden-slim-verify
COPY --from=vaultwarden-packer /vaultwarden-slim /vaultwarden-slim
COPY --from=vaultwarden /empty-tmp /tmp
RUN ["/vaultwarden-slim", "--version"]

FROM scratch AS vaultwarden-std-verify
COPY --from=vaultwarden /vaultwarden /vaultwarden
COPY --from=vaultwarden /empty-tmp /tmp
RUN ["/vaultwarden", "--version"]

# 7. Slim scratch runtime (~13.5–14.5 MiB extracted; UPX-packed static binary)
FROM scratch AS slim
LABEL org.opencontainers.image.title="Lightwarden (Slim)" \
      org.opencontainers.image.description="Lightweight web vault for Vaultwarden powered by Bitwarden's official Rust WASM SDK (UPX-packed slim variant)" \
      org.opencontainers.image.source="https://github.com/aeharding/lightwarden" \
      org.opencontainers.image.licenses="MIT AND GPL-3.0-only AND AGPL-3.0-only"

COPY --from=vaultwarden /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=vaultwarden-slim-verify /vaultwarden-slim /vaultwarden
COPY --from=vaultwarden /empty-data /data
COPY --from=vaultwarden /empty-tmp /tmp
COPY --from=frontend /web-vault /web-vault

ENV ROCKET_PROFILE=release \
    ROCKET_ADDRESS=0.0.0.0 \
    ROCKET_PORT=80 \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    DATA_FOLDER=/data \
    WEB_VAULT_FOLDER=/web-vault \
    WEB_VAULT_ENABLED=true

VOLUME /data
EXPOSE 80
WORKDIR /
ENTRYPOINT ["/vaultwarden"]

# 8. Standard scratch runtime (default target; byte-for-byte unmodified official Vaultwarden binary)
FROM scratch AS standard
LABEL org.opencontainers.image.title="Lightwarden" \
      org.opencontainers.image.description="Lightweight web vault for Vaultwarden powered by Bitwarden's official Rust WASM SDK" \
      org.opencontainers.image.source="https://github.com/aeharding/lightwarden" \
      org.opencontainers.image.licenses="MIT AND GPL-3.0-only AND AGPL-3.0-only"

COPY --from=vaultwarden /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=vaultwarden-std-verify /vaultwarden /vaultwarden
COPY --from=vaultwarden /empty-data /data
COPY --from=vaultwarden /empty-tmp /tmp
COPY --from=frontend /web-vault /web-vault

ENV ROCKET_PROFILE=release \
    ROCKET_ADDRESS=0.0.0.0 \
    ROCKET_PORT=80 \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    DATA_FOLDER=/data \
    WEB_VAULT_FOLDER=/web-vault \
    WEB_VAULT_ENABLED=true

VOLUME /data
EXPOSE 80
WORKDIR /
ENTRYPOINT ["/vaultwarden"]
