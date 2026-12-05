export type AvatarTone =
  | "indigo"
  | "sky"
  | "emerald"
  | "amber"
  | "violet"
  | "rose"
  | "slate";

export interface CipherAvatar {
  initials: string;
  tone: AvatarTone;
  hostname?: string;
}

export interface PasswordToken {
  kind: "alpha" | "num" | "sym";
  text: string;
}

const LOGIN_TONES: readonly AvatarTone[] = [
  "indigo",
  "sky",
  "emerald",
  "amber",
  "violet",
  "rose",
];

function hashString(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function extractHostname(
  uris?: Array<{ uri?: string | null }> | null,
): string | undefined {
  if (!uris) return undefined;
  for (const entry of uris) {
    const raw = entry?.uri?.trim();
    if (!raw || !/^https?:\/\//i.test(raw)) continue;
    try {
      const parsed = new URL(raw);
      const cleaned = parsed.hostname.replace(/^www\./i, "").trim();
      if (cleaned) return cleaned;
    } catch {
      // Ignore malformed URI entries and continue to next URI
    }
  }
  return undefined;
}

function extractInitials(name: string, fallbackHost?: string): string {
  const source = name.trim() || (fallbackHost ? fallbackHost.split(".")[0] : "");
  if (!source) return "?";

  const words = source
    .split(/[\s\-_./:@()[\]]+/)
    .map((part) => part.replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, ""))
    .filter(Boolean);

  if (words.length >= 2) {
    const first = Array.from(words[0])[0] ?? "";
    const second = Array.from(words[1])[0] ?? "";
    const pair = `${first}${second}`.toUpperCase();
    if (pair) return pair;
  }

  if (words.length === 1) {
    const word = words[0];
    const camel = word.match(/[a-z]([A-Z])/);
    if (camel) {
      const first = Array.from(word)[0] ?? "";
      return `${first}${camel[1]}`.toUpperCase();
    }
    const chars = Array.from(word);
    return chars.slice(0, 2).join("").toUpperCase();
  }

  const fallbackChars = Array.from(source.replace(/\s+/g, ""));
  return fallbackChars.slice(0, 2).join("").toUpperCase() || "?";
}

export function getCipherAvatar(cipher: {
  name: string;
  type: number;
  login?: { uris?: Array<{ uri?: string | null }> | null } | null;
}): CipherAvatar {
  const hostname = extractHostname(cipher.login?.uris);
  const initials = extractInitials(cipher.name, hostname);

  let tone: AvatarTone;
  switch (cipher.type) {
    case 3:
      tone = "emerald";
      break;
    case 5:
      tone = "violet";
      break;
    case 2:
      tone = "amber";
      break;
    case 4:
      tone = "rose";
      break;
    case 1: {
      const seed = (hostname || cipher.name.trim()).toLowerCase();
      tone = seed
        ? LOGIN_TONES[hashString(seed) % LOGIN_TONES.length]
        : "slate";
      break;
    }
    default:
      tone = "slate";
      break;
  }

  return hostname ? { initials, tone, hostname } : { initials, tone };
}

function classifyChar(ch: string): PasswordToken["kind"] {
  if (/^\p{L}$/u.test(ch)) return "alpha";
  if (/^[0-9]$/.test(ch)) return "num";
  return "sym";
}

export function tokenizePassword(pw: string): PasswordToken[] {
  if (!pw) return [];
  const tokens: PasswordToken[] = [];
  for (const ch of pw) {
    const kind = classifyChar(ch);
    const prev = tokens[tokens.length - 1];
    if (prev && prev.kind === kind) {
      prev.text += ch;
    } else {
      tokens.push({ kind, text: ch });
    }
  }
  return tokens;
}
