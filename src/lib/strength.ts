export interface PasswordStrength {
  level: "weak" | "fair" | "good" | "strong";
  label: string;
  widthClass: "w-25" | "w-50" | "w-75" | "w-100";
  bits: number;
}

const COMMON_PREFIX_RE =
  /^(password|passw0rd|123456|12345678|qwerty|admin|letmein|welcome|abc123|iloveyou|monkey|dragon|football|baseball)/i;

export function evaluatePasswordStrength(password: string): PasswordStrength {
  if (!password) {
    return { level: "weak", label: "Weak", widthClass: "w-25", bits: 0 };
  }

  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9\s]/.test(password)) pool += 33;
  if (/\s/.test(password)) pool += 1;
  if (/[^\x00-\x7f]/.test(password)) pool += 64;

  let effectiveBits = pool > 1 ? password.length * Math.log2(pool) : 0;

  // Penalize repetitive or well-known weak patterns
  if (/^(.)\1+$/.test(password)) {
    effectiveBits = Math.min(effectiveBits, 8);
  } else {
    if (password.length >= 4 && new Set(password).size <= Math.min(3, password.length)) {
      effectiveBits *= 0.45;
    }
    if (password.length < 16 && COMMON_PREFIX_RE.test(password)) {
      effectiveBits *= 0.5;
    }
  }

  const bits = Math.max(0, Math.round(effectiveBits));

  if (password.length < 8 || bits < 40) {
    return { level: "weak", label: "Weak", widthClass: "w-25", bits };
  }
  if (password.length < 12 || bits < 60) {
    return { level: "fair", label: "Fair", widthClass: "w-50", bits };
  }
  if (bits < 85) {
    return { level: "good", label: "Good", widthClass: "w-75", bits };
  }
  return { level: "strong", label: "Strong", widthClass: "w-100", bits };
}
