# syntax=docker/dockerfile:1

# 1. Build the ultralight Lightwarden frontend on the native builder arch
#    (static JS/HTML/CSS/WASM is architecture-independent and bit-for-bit identical across arches)
FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694 AS frontend
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY index.html tsconfig.json vite.config.ts ./
COPY public ./public
COPY src ./src
RUN npm run build \
    && ln -sf /data/lightwarden.json /build/dist/config.json \
    && ln -sf /data/lightwarden-welcome.webp /build/dist/custom-welcome.webp

# 2. Extract the official audited static Vaultwarden 1.37.5 binary + CA bundle
FROM vaultwarden/server:1.37.5-alpine@sha256:bbe684a02d6b0db54256ff88eac9754f4519284a7b26314afc241fd7d0918191 AS vaultwarden
RUN mkdir -p /empty-data

# 3. Minimal scratch runtime (zero OS/shell overhead, static /vaultwarden + Lightwarden /web-vault)
FROM scratch
LABEL org.opencontainers.image.title="Lightwarden" \
      org.opencontainers.image.description="Featherweight web vault for Vaultwarden powered by Bitwarden's official Rust WASM SDK" \
      org.opencontainers.image.source="https://github.com/aeharding/lightwarden" \
      org.opencontainers.image.licenses="MIT"

COPY --from=vaultwarden /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=vaultwarden /vaultwarden /vaultwarden
COPY --from=vaultwarden /empty-data /data
COPY --from=frontend /build/dist /web-vault

ENV ROCKET_ADDRESS=0.0.0.0 \
    ROCKET_PORT=80 \
    DATA_FOLDER=/data \
    WEB_VAULT_FOLDER=/web-vault \
    WEB_VAULT_ENABLED=true

VOLUME /data
EXPOSE 80

WORKDIR /
ENTRYPOINT ["/vaultwarden"]
