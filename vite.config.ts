import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { defineConfig, type Plugin } from "vite";

/**
 * Serves the official Bitwarden Rust WASM gzip-compressed (.wasm.gz) in production builds
 * so extracted disk/NAND footprint (e.g. MikroTik RouterOS) drops from 8.71 MB to 3.36 MB,
 * decompressed client-side via native browser DecompressionStream("gzip").
 */
function gzipBitwardenWasmPlugin(): Plugin {
  const virtualId = "virtual:bitwarden-wasm-gz-url";
  const resolvedVirtualId = `\0${virtualId}`;
  const rawWasmPath = path.resolve(
    process.cwd(),
    "node_modules/@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.wasm",
  );
  let emittedRefId: string | null = null;

  return {
    name: "gzip-bitwarden-wasm",
    resolveId(id) {
      if (id === virtualId) return resolvedVirtualId;
    },
    load(id) {
      if (id !== resolvedVirtualId) return;
      if (this.meta.watchMode) {
        return `import url from "@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.wasm?url"; export const wasmUrl = url; export const wasmIsGzipped = false;`;
      }
      const raw = fs.readFileSync(rawWasmPath);
      const gz = zlib.gzipSync(raw, { level: 9 });
      // Normalize gzip header (mtime=0, OS=Unix) for deterministic builds across hosts
      gz.writeUInt32LE(0, 4);
      gz[9] = 0x03;
      const hash = crypto.createHash("sha256").update(raw).digest("hex").slice(0, 8);
      emittedRefId = this.emitFile({
        type: "asset",
        fileName: `assets/bitwarden_wasm_internal_bg-${hash}.wasm.gz`,
        source: gz,
      });
      return `export const wasmUrl = import.meta.ROLLUP_FILE_URL_${emittedRefId}; export const wasmIsGzipped = true;`;
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [gzipBitwardenWasmPlugin()],
  oxc: {
    jsx: {
      runtime: "automatic",
      importSource: "preact",
    },
  },
  build: {
    target: "es2022",
    outDir: "dist",
    sourcemap: false,
    minify: true,
    assetsInlineLimit: 4096,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: "bitwarden-sdk",
              test: /@bitwarden\/sdk-internal/,
            },
          ],
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8080",
      "/identity": "http://127.0.0.1:8080",
      "/icons": "http://127.0.0.1:8080",
    },
  },
});
