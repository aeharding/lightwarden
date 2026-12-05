import type { CipherView } from "./types";

export interface ReusedPasswordGroup {
  hashKey: string;
  count: number;
  ciphers: CipherView[];
}

export interface WeakPasswordIssue {
  cipher: CipherView;
  reasons: string[];
  entropyBits: number;
}

export interface InsecureUriIssue {
  cipher: CipherView;
  uri: string;
}

export interface VaultHealthReport {
  score: number;
  totalLogins: number;
  reusedGroups: ReusedPasswordGroup[];
  reusedItemCount: number;
  weakPasswords: WeakPasswordIssue[];
  missingTotp: CipherView[];
  insecureUris: InsecureUriIssue[];
}

function estimateEntropyBits(pw: string): number {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  if (pool === 0 || pw.length === 0) return 0;
  return Math.round(pw.length * Math.log2(pool));
}

function isLocalOrPrivateHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  if (
    h === "localhost" ||
    h === "127.0.0.1" ||
    h === "::1" ||
    h.endsWith(".local") ||
    h.endsWith(".home.arpa") ||
    h.endsWith(".lan") ||
    h.endsWith(".internal")
  ) {
    return true;
  }
  if (/^10\.\d+\.\d+\.\d+$/.test(h)) return true;
  if (/^192\.168\.\d+\.\d+$/.test(h)) return true;
  const m172 = /^172\.(\d+)\.\d+\.\d+$/.exec(h);
  if (m172 && Number(m172[1]) >= 16 && Number(m172[1]) <= 31) return true;
  return false;
}

export function analyzeVaultHealth(ciphers: CipherView[]): VaultHealthReport {
  const activeLogins = ciphers.filter(
    (c) => c.type === 1 && !c.deletedDate && c.viewPassword !== false,
  );

  // 1. Reused passwords
  const byPassword = new Map<string, CipherView[]>();
  for (const c of activeLogins) {
    const pw = c.login?.password;
    if (!pw || pw.length === 0) continue;
    const list = byPassword.get(pw);
    if (list) list.push(c);
    else byPassword.set(pw, [c]);
  }
  const reusedGroups: ReusedPasswordGroup[] = [];
  let reusedItemCount = 0;
  let groupIndex = 0;
  for (const [, group] of byPassword) {
    if (group.length > 1) {
      groupIndex++;
      reusedGroups.push({
        hashKey: `group-${groupIndex}`,
        count: group.length,
        ciphers: group,
      });
      reusedItemCount += group.length;
    }
  }
  reusedGroups.sort((a, b) => b.count - a.count);

  // 2. Weak passwords
  const weakPasswords: WeakPasswordIssue[] = [];
  for (const c of activeLogins) {
    const pw = c.login?.password;
    if (!pw) continue;
    const reasons: string[] = [];
    const entropyBits = estimateEntropyBits(pw);
    if (pw.length < 12) reasons.push(`Short (${pw.length} chars)`);
    if (entropyBits < 55) reasons.push(`Low entropy (~${entropyBits} bits)`);
    if (/^(.)\1+$/.test(pw) || /^(1234|password|qwerty|admin)/i.test(pw)) {
      reasons.push("Common pattern");
    }
    if (reasons.length > 0) {
      weakPasswords.push({ cipher: c, reasons, entropyBits });
    }
  }
  weakPasswords.sort((a, b) => a.entropyBits - b.entropyBits);

  // 3. Logins with passwords but no TOTP
  const missingTotp = activeLogins.filter(
    (c) => Boolean(c.login?.password) && !c.login?.totp && !(c.login?.fido2Credentials?.length),
  );

  // 4. Non-local HTTP URIs
  const insecureUris: InsecureUriIssue[] = [];
  for (const c of activeLogins) {
    for (const u of c.login?.uris ?? []) {
      const raw = u.uri?.trim();
      if (!raw || !raw.toLowerCase().startsWith("http://")) continue;
      try {
        const parsed = new URL(raw);
        if (!isLocalOrPrivateHost(parsed.hostname)) {
          insecureUris.push({ cipher: c, uri: raw });
        }
      } catch {
        // ignore unparseable URIs
      }
    }
  }

  // Score calculation (0-100)
  let score = 100;
  if (activeLogins.length > 0) {
    const reusedRatio = reusedItemCount / activeLogins.length;
    const weakRatio = weakPasswords.length / activeLogins.length;
    const httpRatio = Math.min(1, insecureUris.length / activeLogins.length);
    const no2faRatio = missingTotp.length / activeLogins.length;
    score = Math.max(
      0,
      Math.round(100 - reusedRatio * 45 - weakRatio * 35 - httpRatio * 10 - no2faRatio * 10),
    );
  }

  return {
    score,
    totalLogins: activeLogins.length,
    reusedGroups,
    reusedItemCount,
    weakPasswords,
    missingTotp,
    insecureUris,
  };
}
