/// <reference types="vite/client" />

declare module "@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.js" {
  export * from "@bitwarden/sdk-internal";
  export function __wbg_set_wasm(val: unknown): void;
}

declare module "virtual:bitwarden-wasm-gz-url" {
  export const wasmUrl: string;
  export const wasmIsGzipped: boolean;
}

