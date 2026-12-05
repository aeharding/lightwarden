import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { buildTotpUri, generateQrMatrix } from "../lib/qr";
import type { VaultCryptoSession } from "../lib/sdk";
import { IconCheck, IconCopy, IconQr, IconX } from "./Icons";

interface TotpDisplayProps {
  secret: string;
  label: string;
  crypto: VaultCryptoSession;
  onCopy: (text: string, label: string) => void;
}

function formatTotpCode(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

export function TotpDisplay({ secret, label, crypto, onCopy }: TotpDisplayProps) {
  const [now, setNow] = useState(() => Date.now());
  const [copied, setCopied] = useState(false);
  const [showQr, setShowQr] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 500);
    return () => window.clearInterval(id);
  }, []);

  useEffect(() => {
    setShowQr(false);
    setCopied(false);
    if (copyTimerRef.current) {
      window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
  }, [secret]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (!showQr) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        setShowQr(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showQr]);

  const epochSec = Math.floor(now / 1000);

  const totp = useMemo(() => {
    try {
      const res = crypto.generateTotp(secret, epochSec * 1000);
      const period = res.period || 30;
      const remaining = period - (epochSec % period);
      return { code: res.code, period, remaining, error: null };
    } catch (err) {
      return {
        code: "",
        period: 30,
        remaining: 0,
        error: err instanceof Error ? err.message : "Invalid TOTP secret",
      };
    }
  }, [secret, crypto, epochSec]);

  const qrMatrix = useMemo(() => {
    if (!showQr) return null;
    try {
      const uri = buildTotpUri(secret, label);
      return { uri, matrix: generateQrMatrix(uri), error: null };
    } catch (err) {
      return { uri: "", matrix: null, error: err instanceof Error ? err.message : "QR error" };
    }
  }, [showQr, secret, label]);

  if (totp.error) {
    return (
      <div className="kv-row">
        <div className="kv-left">
          <div className="kv-label">Authenticator (TOTP)</div>
          <span className="badge badge-danger">Invalid TOTP: {totp.error}</span>
        </div>
      </div>
    );
  }

  const formatted = formatTotpCode(totp.code);

  const radius = 14;
  const circumference = 2 * Math.PI * radius;
  const progress = totp.remaining / totp.period;
  const dashOffset = circumference * (1 - progress);
  const isLow = totp.remaining <= 5;

  const handleCopy = () => {
    onCopy(totp.code, "TOTP code");
    setCopied(true);
    if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopied(false), 1400);
  };

  const handleRowClick = (e: MouseEvent) => {
    if (window.getSelection()?.toString()) return;
    if ((e.target as HTMLElement | null)?.closest("a, button")) return;
    handleCopy();
  };

  return (
    <>
      <div
        className={`kv-row kv-row-copyable ${copied ? "kv-row-copied" : ""}`}
        title="Click to copy TOTP code"
        onClick={handleRowClick}
      >
        <div className="kv-left">
          <div className="kv-label">Authenticator (TOTP)</div>
          <div className="totp-row">
            <span className="totp-code">{formatted}</span>
            <div className="totp-ring-wrap" aria-label={`${totp.remaining} seconds remaining`}>
              <svg className="totp-ring-svg" viewBox="0 0 34 34" aria-hidden="true">
                <circle cx="17" cy="17" r={radius} fill="none" strokeWidth="2.6" className="totp-ring-track" />
                <circle
                  cx="17"
                  cy="17"
                  r={radius}
                  fill="none"
                  strokeWidth="2.6"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  strokeDashoffset={dashOffset}
                  transform="rotate(-90 17 17)"
                  className={isLow ? "totp-ring-warn" : "totp-ring-prog"}
                />
              </svg>
              <span className={`totp-ring-num mono ${isLow ? "is-low" : ""}`}>{totp.remaining}</span>
            </div>
          </div>
        </div>
        <div className="kv-actions" onClick={(e) => e.stopPropagation()}>
          <button
            type="button"
            className="btn btn-icon"
            title="Show QR code"
            aria-label="Show QR code"
            onClick={() => setShowQr(true)}
          >
            <IconQr size={18} />
          </button>
          <button
            type="button"
            className={`btn btn-icon ${copied ? "btn-copied" : ""}`}
            title="Copy TOTP code"
            aria-label="Copy TOTP code"
            onClick={handleCopy}
          >
            {copied ? <IconCheck size={18} /> : <IconCopy size={18} />}
          </button>
        </div>
      </div>

      {showQr && (
        <div className="modal-backdrop" onClick={() => setShowQr(false)}>
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-label={`TOTP QR Code for ${label}`}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h3 className="modal-title">TOTP QR Code — {label}</h3>
              <button
                type="button"
                className="btn btn-icon btn-ghost"
                aria-label="Close QR dialog"
                onClick={() => setShowQr(false)}
              >
                <IconX />
              </button>
            </div>
            <div className="modal-body">
              {qrMatrix?.matrix ? (
                <div className="qr-wrap">
                  <div className="qr-frame">
                    <svg
                      width={216}
                      height={216}
                      viewBox={`0 0 ${qrMatrix.matrix.size} ${qrMatrix.matrix.size}`}
                      shapeRendering="crispEdges"
                      role="img"
                      aria-label={`TOTP QR code for ${label}`}
                    >
                      <rect width={qrMatrix.matrix.size} height={qrMatrix.matrix.size} fill="#ffffff" />
                      {qrMatrix.matrix.modules.map((row, r) =>
                        row.map((dark, c) =>
                          dark ? <rect key={`${r}-${c}`} x={c} y={r} width={1} height={1} fill="#09090b" /> : null,
                        ),
                      )}
                    </svg>
                  </div>
                  <p className="muted">Scan with your authenticator app.</p>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onCopy(qrMatrix.uri, "otpauth URI")}
                  >
                    <IconCopy size={13} /> Copy otpauth:// URI
                  </button>
                </div>
              ) : (
                <div className="alert alert-danger">{qrMatrix?.error ?? "Unable to render QR"}</div>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
