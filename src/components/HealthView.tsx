import { useMemo, useState } from "preact/hooks";
import { analyzeVaultHealth } from "../lib/health";
import type { CipherView } from "../lib/types";
import { IconKey, IconShield } from "./Icons";

interface HealthViewProps {
  ciphers: CipherView[];
  onOpenCipher: (cipherId: string) => void;
}

const GAUGE_RADIUS = 38;
const GAUGE_CIRCUMFERENCE = 2 * Math.PI * GAUGE_RADIUS;

export function HealthView({ ciphers, onOpenCipher }: HealthViewProps) {
  const [showAllMissing2fa, setShowAllMissing2fa] = useState(false);
  const report = useMemo(() => analyzeVaultHealth(ciphers), [ciphers]);

  const scoreTone =
    report.score >= 85 ? "ok" : report.score >= 60 ? "warn" : "danger";
  const scoreBadge = `badge-${scoreTone}`;
  const scoreSummary =
    report.score >= 85
      ? "Strong vault hygiene"
      : report.score >= 60
        ? "A few passwords need attention"
        : "Action recommended";

  const clampedScore = Math.max(0, Math.min(100, report.score));
  const dashOffset = GAUGE_CIRCUMFERENCE * (1 - clampedScore / 100);

  const visibleMissing2fa = showAllMissing2fa
    ? report.missingTotp
    : report.missingTotp.slice(0, 20);

  return (
    <div className="detail-inner">
      <div className="health-hero">
        <div
          className="health-gauge-wrap"
          role="img"
          aria-label={`Vault health score ${report.score} out of 100`}
        >
          <svg
            className="health-gauge-svg"
            viewBox="0 0 92 92"
            aria-hidden="true"
          >
            <circle
              cx="46"
              cy="46"
              r={GAUGE_RADIUS}
              fill="none"
              strokeWidth="7"
              className="health-gauge-track"
            />
            <circle
              cx="46"
              cy="46"
              r={GAUGE_RADIUS}
              fill="none"
              strokeWidth="7"
              strokeLinecap="round"
              strokeDasharray={GAUGE_CIRCUMFERENCE}
              strokeDashoffset={dashOffset}
              transform="rotate(-90 46 46)"
              className={`health-gauge-fill ${scoreTone}`}
            />
          </svg>
          <div className="health-gauge-center">
            <span className="health-gauge-score">{report.score}</span>
            <span className="health-gauge-sub">/ 100</span>
          </div>
        </div>

        <div className="flex-1">
          <h2 className="detail-title">Vault Health</h2>
          <div className="detail-meta-row">
            <span className={`badge ${scoreBadge}`}>
              <IconShield size={11} /> {scoreSummary}
            </span>
          </div>
          <p className="auth-subtitle mt-10">Reused, weak, and unprotected logins.</p>
        </div>
      </div>

      <div className="stats-grid">
        <div className="stat-card">
          <div className="stat-value">{report.totalLogins}</div>
          <div className="stat-label">Active Logins</div>
        </div>
        <div className="stat-card">
          <div className="stat-value">{report.reusedItemCount}</div>
          <div className="stat-label">Reused Passwords</div>
        </div>
        <div className="stat-card">
          <div className="stat-value">{report.weakPasswords.length}</div>
          <div className="stat-label">Weak Passwords</div>
        </div>
        <div className="stat-card">
          <div className="stat-value">{report.missingTotp.length}</div>
          <div className="stat-label">Without 2FA / Passkey</div>
        </div>
      </div>

      {/* Reused Passwords */}
      <div className="card">
        <div className="card-header">
          <span>Reused Passwords</span>
          <span className={`badge ${report.reusedGroups.length === 0 ? "badge-ok" : "badge-danger"}`}>
            {report.reusedGroups.length} {report.reusedGroups.length === 1 ? "group" : "groups"}
          </span>
        </div>
        {report.reusedGroups.length === 0 ? (
          <div className="card-body muted">No reused passwords detected across your logins.</div>
        ) : (
          report.reusedGroups.map((group) => (
            <div className="kv-row" key={group.hashKey}>
              <div className="kv-left">
                <div className="kv-label">Shared across {group.count} items</div>
                <div className="detail-meta-row">
                  {group.ciphers.map((c) => (
                    <button
                      key={c.id}
                      type="button"
                      className="btn btn-sm"
                      onClick={() => c.id && onOpenCipher(c.id)}
                    >
                      <IconKey size={12} /> {c.name}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Weak Passwords */}
      <div className="card">
        <div className="card-header">
          <span>Weak or Short Passwords</span>
          <span className={`badge ${report.weakPasswords.length === 0 ? "badge-ok" : "badge-warn"}`}>
            {report.weakPasswords.length}
          </span>
        </div>
        {report.weakPasswords.length === 0 ? (
          <div className="card-body muted">All login passwords meet strong length & entropy baselines.</div>
        ) : (
          report.weakPasswords.map((item) => (
            <div className="kv-row" key={item.cipher.id}>
              <div className="kv-left">
                <div className="kv-value">{item.cipher.name}</div>
                <div className="muted">{item.reasons.join(" · ")}</div>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => item.cipher.id && onOpenCipher(item.cipher.id)}
              >
                Rotate
              </button>
            </div>
          ))
        )}
      </div>

      {/* Insecure HTTP URIs */}
      {report.insecureUris.length > 0 && (
        <div className="card">
          <div className="card-header">
            <span>Unencrypted Public HTTP URIs</span>
            <span className="badge badge-warn">{report.insecureUris.length}</span>
          </div>
          {report.insecureUris.map((item, idx) => (
            <div className="kv-row" key={`${item.cipher.id}-${idx}`}>
              <div className="kv-left">
                <div className="kv-value">{item.cipher.name}</div>
                <div className="mono muted">{item.uri}</div>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => item.cipher.id && onOpenCipher(item.cipher.id)}
              >
                Open
              </button>
            </div>
          ))}
        </div>
      )}

      {/* Missing 2FA */}
      <div className="card">
        <div className="card-header">
          <span>Logins Without TOTP or Passkey</span>
          <div className="detail-actions">
            {report.missingTotp.length > 20 && (
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setShowAllMissing2fa((v) => !v)}
              >
                {showAllMissing2fa ? "Show top 20" : `Show all (${report.missingTotp.length})`}
              </button>
            )}
            <span className="badge">{report.missingTotp.length}</span>
          </div>
        </div>
        {report.missingTotp.length === 0 ? (
          <div className="card-body muted">Every login has TOTP or a passkey attached.</div>
        ) : (
          visibleMissing2fa.map((c) => (
            <div className="kv-row" key={c.id}>
              <div className="kv-left">
                <div className="kv-value">{c.name}</div>
                <div className="muted">{c.login?.username || c.login?.uris?.[0]?.uri || ""}</div>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => c.id && onOpenCipher(c.id)}
              >
                Open
              </button>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
