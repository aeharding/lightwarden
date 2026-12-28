export type ThemePref = "system" | "dark" | "light";
export type PresetAccent = "blue" | "indigo" | "emerald" | "amber" | "rose" | "slate";
export type AccentPref = PresetAccent | `#${string}`;
export type DensityPref = "comfortable" | "compact";

export interface GeneratorPrefs {
  mode: "password" | "passphrase";
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  special: boolean;
  avoidAmbiguous: boolean;
  numWords: number;
  wordSeparator: string;
  capitalize: boolean;
  includeNumber: boolean;
}

export interface LightwardenPrefs {
  instanceName: string;
  welcomeImage: string;
  theme: ThemePref;
  accent: AccentPref;
  density: DensityPref;
  showMnemonics: boolean;
  rememberEmail: boolean;
  ssoOnly: boolean;
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  generator: GeneratorPrefs;
}

export type PartialPrefs = Partial<Omit<LightwardenPrefs, "generator">> & {
  generator?: Partial<GeneratorPrefs>;
};

export const VALID_THEMES: readonly ThemePref[] = ["system", "dark", "light"];
export const VALID_ACCENTS: readonly PresetAccent[] = [
  "blue",
  "indigo",
  "emerald",
  "amber",
  "rose",
  "slate",
];
export const VALID_DENSITIES: readonly DensityPref[] = ["comfortable", "compact"];
export const HEX_COLOR_RE = /^#[0-9a-f]{6}$/i;

export function isCustomAccent(accent: string): accent is `#${string}` {
  return HEX_COLOR_RE.test(accent);
}

export const BUILT_IN_PREFS: LightwardenPrefs = {
  instanceName: "Lightwarden",
  welcomeImage: "./welcome.webp",
  theme: "system",
  accent: "blue",
  density: "comfortable",
  showMnemonics: true,
  rememberEmail: false,
  ssoOnly: false,
  autoLockMinutes: 15,
  clipboardClearSeconds: 30,
  generator: {
    mode: "password",
    length: 24,
    uppercase: true,
    lowercase: true,
    numbers: true,
    special: true,
    avoidAmbiguous: true,
    numWords: 5,
    wordSeparator: "-",
    capitalize: true,
    includeNumber: true,
  },
};

const EMAIL_STORAGE_KEY = "lightwarden.email.v1";
const DEVICE_ID_STORAGE_KEY = "lightwarden.device.v1";
const REMEMBER_2FA_STORAGE_KEY = "lightwarden.2fa.v1";

function clampInt(val: unknown, min: number, max: number): number | undefined {
  if (typeof val !== "number" || !Number.isFinite(val)) return undefined;
  return Math.min(max, Math.max(min, Math.round(val)));
}

export function sanitizePartialPrefs(raw: unknown): PartialPrefs {
  if (!raw || typeof raw !== "object") return {};
  const obj = raw as Record<string, unknown>;
  const out: PartialPrefs = {};

  if (typeof obj.instanceName === "string" && obj.instanceName.trim()) {
    out.instanceName = obj.instanceName.trim().slice(0, 48);
  }
  if (typeof obj.welcomeImage === "string") {
    const trimmed = obj.welcomeImage.trim();
    // Allow empty string (to hide) or strict relative/same-origin paths without //, \, or .. traversal
    if (trimmed === "") {
      out.welcomeImage = "";
    } else if (
      (trimmed.startsWith("./") || (trimmed.startsWith("/") && !trimmed.startsWith("//"))) &&
      !trimmed.includes("\\") &&
      !/(^|\/)\.\.(\/|$)/.test(trimmed)
    ) {
      try {
        const parsed = new URL(trimmed, "https://local.invalid");
        if (parsed.origin === "https://local.invalid") {
          out.welcomeImage = trimmed;
        }
      } catch {
        // reject malformed URL
      }
    }
  }
  if (typeof obj.theme === "string" && (VALID_THEMES as readonly string[]).includes(obj.theme)) {
    out.theme = obj.theme as ThemePref;
  }
  if (typeof obj.accent === "string") {
    const trimmed = obj.accent.trim();
    if ((VALID_ACCENTS as readonly string[]).includes(trimmed)) {
      out.accent = trimmed as PresetAccent;
    } else if (HEX_COLOR_RE.test(trimmed)) {
      out.accent = trimmed.toLowerCase() as `#${string}`;
    }
  }
  if (
    typeof obj.density === "string" &&
    (VALID_DENSITIES as readonly string[]).includes(obj.density)
  ) {
    out.density = obj.density as DensityPref;
  }
  if (typeof obj.showMnemonics === "boolean") out.showMnemonics = obj.showMnemonics;
  if (typeof obj.rememberEmail === "boolean") out.rememberEmail = obj.rememberEmail;
  if (typeof obj.ssoOnly === "boolean") out.ssoOnly = obj.ssoOnly;

  const lockMin = clampInt(obj.autoLockMinutes, 0, 240);
  if (lockMin !== undefined) out.autoLockMinutes = lockMin;

  const clipSec = clampInt(obj.clipboardClearSeconds, 0, 300);
  if (clipSec !== undefined) out.clipboardClearSeconds = clipSec;

  if (obj.generator && typeof obj.generator === "object") {
    const g = obj.generator as Record<string, unknown>;
    const gen: Partial<GeneratorPrefs> = {};
    if (g.mode === "password" || g.mode === "passphrase") gen.mode = g.mode;
    const len = clampInt(g.length, 8, 64);
    if (len !== undefined) gen.length = len;
    if (typeof g.uppercase === "boolean") gen.uppercase = g.uppercase;
    if (typeof g.lowercase === "boolean") gen.lowercase = g.lowercase;
    if (typeof g.numbers === "boolean") gen.numbers = g.numbers;
    if (typeof g.special === "boolean") gen.special = g.special;
    if (typeof g.avoidAmbiguous === "boolean") gen.avoidAmbiguous = g.avoidAmbiguous;
    const words = clampInt(g.numWords, 3, 12);
    if (words !== undefined) gen.numWords = words;
    if (typeof g.wordSeparator === "string") gen.wordSeparator = g.wordSeparator.slice(0, 3);
    if (typeof g.capitalize === "boolean") gen.capitalize = g.capitalize;
    if (typeof g.includeNumber === "boolean") gen.includeNumber = g.includeNumber;
    if (Object.keys(gen).length > 0) out.generator = gen;
  }

  return out;
}

/**
 * Merges Built-in Defaults <- Instance /data/lightwarden.json <- Live in-session preview overrides.
 * Preview overrides live strictly in memory (never persisted to localStorage).
 */
export function mergePrefs(
  instanceDefaults: PartialPrefs,
  previewOverrides: PartialPrefs = {},
): LightwardenPrefs {
  const inst = sanitizePartialPrefs(instanceDefaults);
  const preview = sanitizePartialPrefs(previewOverrides);
  return {
    ...BUILT_IN_PREFS,
    ...inst,
    ...preview,
    generator: {
      ...BUILT_IN_PREFS.generator,
      ...(inst.generator ?? {}),
      ...(preview.generator ?? {}),
    },
  };
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs = 1500,
): Promise<Response> {
  if (typeof AbortController === "undefined") {
    return fetch(url, init);
  }
  const ctrl = new AbortController();
  const timer = globalThis.setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: ctrl.signal });
  } finally {
    globalThis.clearTimeout(timer);
  }
}

export async function loadInstanceConfig(
  url = "./config.json",
  customWelcomeUrl = "./custom-welcome.webp",
): Promise<PartialPrefs> {
  const bust = `t=${Date.now()}`;
  const withBust = (u: string) => `${u}${u.includes("?") ? "&" : "?"}${bust}`;

  let cfg: PartialPrefs = {};
  try {
    const res = await fetchWithTimeout(withBust(url), { cache: "no-store" });
    if (res.ok) {
      const json = (await res.json()) as unknown;
      cfg = sanitizePartialPrefs(json);
    }
  } catch {
    // Missing or unreadable config.json falls back cleanly to built-in defaults
  }

  // If the admin dropped /data/lightwarden-welcome.webp without overriding welcomeImage
  // in lightwarden.json, detect it automatically via the /web-vault/custom-welcome.webp symlink.
  if (cfg.welcomeImage === undefined) {
    try {
      const imgRes = await fetchWithTimeout(withBust(customWelcomeUrl), {
        method: "HEAD",
        cache: "no-store",
      });
      if (imgRes.ok) {
        cfg.welcomeImage = withBust(customWelcomeUrl);
      }
    } catch {
      // Fall back to bundled ./welcome.webp
    }
  }

  return cfg;
}

/**
 * Probes Vaultwarden's zero-cost /identity/sso/prevalidate endpoint to detect
 * whether SSO_ENABLED=true on the backend (so we don't clutter the login screen
 * with an SSO button when SSO is disabled).
 */
export async function detectServerSsoEnabled(url = "/identity/sso/prevalidate"): Promise<boolean> {
  try {
    const res = await fetchWithTimeout(url, { method: "GET", cache: "no-store" }, 1200);
    return res.ok;
  } catch {
    return false;
  }
}

export function applyDocumentPrefs(prefs: LightwardenPrefs, effectiveTheme: "dark" | "light"): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.setAttribute("data-theme", effectiveTheme);
  root.setAttribute("data-accent", isCustomAccent(prefs.accent) ? "custom" : prefs.accent);
  applyCustomAccentTheme(prefs.accent);
  root.setAttribute("data-density", prefs.density);
  root.setAttribute("data-mnemonics", prefs.showMnemonics ? "on" : "off");
  document.title = prefs.instanceName;
}

export function loadRememberedEmail(): string {
  try {
    return window.localStorage.getItem(EMAIL_STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

export function saveRememberedEmail(email: string | null): void {
  try {
    if (!email) window.localStorage.removeItem(EMAIL_STORAGE_KEY);
    else window.localStorage.setItem(EMAIL_STORAGE_KEY, email.trim().toLowerCase());
  } catch {
    // ignore
  }
}

export function loadPersistentDeviceId(): string | null {
  try {
    const id = window.localStorage.getItem(DEVICE_ID_STORAGE_KEY);
    return id && /^[0-9a-f-]{16,64}$/i.test(id) ? id : null;
  } catch {
    return null;
  }
}

export function savePersistentDeviceId(deviceId: string | null): void {
  try {
    if (!deviceId) window.localStorage.removeItem(DEVICE_ID_STORAGE_KEY);
    else window.localStorage.setItem(DEVICE_ID_STORAGE_KEY, deviceId);
  } catch {
    // ignore
  }
}

function readTwoFactorMap(): Record<string, string> {
  try {
    const raw = window.localStorage.getItem(REMEMBER_2FA_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof v === "string" && v.length > 0 && v.length < 4096) {
        out[k] = v;
      }
    }
    return out;
  } catch {
    return {};
  }
}

function writeTwoFactorMap(map: Record<string, string>): void {
  try {
    if (Object.keys(map).length === 0) {
      window.localStorage.removeItem(REMEMBER_2FA_STORAGE_KEY);
      window.localStorage.removeItem(DEVICE_ID_STORAGE_KEY);
    } else {
      window.localStorage.setItem(REMEMBER_2FA_STORAGE_KEY, JSON.stringify(map));
    }
  } catch {
    // ignore
  }
}

/**
 * Loads the opaque Vaultwarden 30-day TwoFactorToken for a specific account email
 * (only present if the user explicitly checked "Remember this device" during 2FA).
 */
export function loadRememberedTwoFactorToken(email: string): string | null {
  const key = email.trim().toLowerCase();
  if (!key) return null;
  return readTwoFactorMap()[key] ?? null;
}

export function saveRememberedTwoFactorToken(email: string, token: string): void {
  const key = email.trim().toLowerCase();
  if (!key || !token) return;
  const map = readTwoFactorMap();
  map[key] = token;
  writeTwoFactorMap(map);
}

export function clearRememberedTwoFactorToken(email?: string): void {
  if (!email) {
    writeTwoFactorMap({});
    return;
  }
  const key = email.trim().toLowerCase();
  const map = readTwoFactorMap();
  if (key in map) {
    delete map[key];
    writeTwoFactorMap(map);
  }
}

export function resolveEffectiveTheme(pref: ThemePref): "dark" | "light" {
  if (pref === "dark" || pref === "light") return pref;
  if (typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: light)").matches) {
    return "light";
  }
  return "dark";
}

export function buildInstanceConfigJson(prefs: LightwardenPrefs): string {
  return JSON.stringify(prefs, null, 2) + "\n";
}

function parseHexRgb(hex: string): [number, number, number] {
  const n = Number.parseInt(hex.slice(1), 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function mixRgb(
  [r, g, b]: [number, number, number],
  [tr, tg, tb]: [number, number, number],
  amount: number,
): string {
  const ch = (a: number, c: number) =>
    Math.round(a + (c - a) * amount)
      .toString(16)
      .padStart(2, "0");
  return `#${ch(r, tr)}${ch(g, tg)}${ch(b, tb)}`;
}

function contrastTextColor([r, g, b]: [number, number, number]): string {
  // WCAG relative luminance
  const lin = (c: number) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  const lum = 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
  return lum > 0.42 ? "#0f172a" : "#ffffff";
}

let customAccentSheet: CSSStyleSheet | null = null;

/**
 * Applies a validated custom #rrggbb accent via a Constructable Stylesheet
 * (strict CSP safe — zero inline style attributes). Clears cleanly for preset accents.
 */
export function applyCustomAccentTheme(accent: AccentPref): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  const customProps = [
    "--brand",
    "--brand-hover",
    "--brand-fg",
    "--ice",
    "--ice-soft",
    "--ring",
    "--custom-swatch",
  ];

  if (!isCustomAccent(accent)) {
    if (customAccentSheet) {
      customAccentSheet.replaceSync("");
    }
    for (const prop of customProps) root.style.removeProperty(prop);
    return;
  }

  const rgb = parseHexRgb(accent);
  const [r, g, b] = rgb;
  const hover = mixRgb(rgb, [0, 0, 0], 0.16);
  const fg = contrastTextColor(rgb);
  const iceDark = mixRgb(rgb, [255, 255, 255], 0.22);
  const iceLight = mixRgb(rgb, [0, 0, 0], 0.12);
  const softDark = `rgba(${r}, ${g}, ${b}, 0.16)`;
  const softLight = `rgba(${r}, ${g}, ${b}, 0.11)`;
  const ring = `rgba(${r}, ${g}, ${b}, 0.34)`;

  const css = `
:root[data-accent="custom"] {
  --brand: ${accent};
  --brand-hover: ${hover};
  --brand-fg: ${fg};
  --ice: ${iceDark};
  --ice-soft: ${softDark};
  --ring: ${ring};
  --custom-swatch: ${accent};
}
:root[data-theme="light"][data-accent="custom"] {
  --brand: ${accent};
  --brand-hover: ${hover};
  --brand-fg: ${fg};
  --ice: ${iceLight};
  --ice-soft: ${softLight};
  --ring: ${ring};
  --custom-swatch: ${accent};
}`;

  try {
    if (typeof CSSStyleSheet === "function" && "adoptedStyleSheets" in document) {
      if (!customAccentSheet) {
        customAccentSheet = new CSSStyleSheet();
        document.adoptedStyleSheets = [...document.adoptedStyleSheets, customAccentSheet];
      }
      customAccentSheet.replaceSync(css);
      return;
    }
  } catch {
    // Fall back to CSSOM properties below
  }

  root.style.setProperty("--brand", accent);
  root.style.setProperty("--brand-hover", hover);
  root.style.setProperty("--brand-fg", fg);
  root.style.setProperty("--ice", iceDark);
  root.style.setProperty("--ice-soft", softDark);
  root.style.setProperty("--ring", ring);
  root.style.setProperty("--custom-swatch", accent);
}
