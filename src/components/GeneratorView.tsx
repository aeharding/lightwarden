import { useEffect, useRef, useState } from "preact/hooks";
import { tokenizePassword } from "../lib/avatar";
import type { GeneratorPrefs } from "../lib/prefs";
import type { VaultCryptoSession } from "../lib/sdk";
import { evaluatePasswordStrength } from "../lib/strength";
import { IconCheck, IconCopy, IconRefresh } from "./Icons";

interface GeneratorViewProps {
  crypto: VaultCryptoSession;
  prefs: GeneratorPrefs;
  onUpdatePrefs: (patch: Partial<GeneratorPrefs>) => void;
  onCopy: (val: string, label: string, sensitive?: boolean) => void;
}

export function GeneratorView({ crypto, prefs, onUpdatePrefs, onCopy }: GeneratorViewProps) {
  const {
    mode,
    length,
    lowercase,
    uppercase,
    numbers,
    special,
    avoidAmbiguous,
    numWords,
    wordSeparator: separator,
    capitalize,
    includeNumber,
  } = prefs;

  const [output, setOutput] = useState("");
  const [genError, setGenError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  const regenerate = () => {
    try {
      setGenError(null);
      if (mode === "password") {
        const useLower = lowercase || (!uppercase && !numbers && !special);
        setOutput(
          crypto.generatePassword({
            length,
            lowercase: useLower,
            uppercase,
            numbers,
            special,
            avoidAmbiguous,
            minLowercase: useLower ? 1 : undefined,
            minUppercase: uppercase ? 1 : undefined,
            minNumber: numbers ? 1 : undefined,
            minSpecial: special ? 1 : undefined,
          }),
        );
      } else {
        setOutput(
          crypto.generatePassphrase({
            numWords,
            wordSeparator: separator,
            capitalize,
            includeNumber,
          }),
        );
      }
    } catch (err) {
      setOutput("");
      setGenError(err instanceof Error ? err.message : "Generation error");
    }
  };

  useEffect(() => {
    regenerate();
  }, [
    mode,
    length,
    lowercase,
    uppercase,
    numbers,
    special,
    avoidAmbiguous,
    numWords,
    separator,
    capitalize,
    includeNumber,
  ]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  const handleCopy = () => {
    if (!output) return;
    onCopy(output, mode === "password" ? "Generated password" : "Generated passphrase", true);
    setCopied(true);
    if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopied(false), 1400);
  };

  const strength = output ? evaluatePasswordStrength(output) : null;

  return (
    <div className="detail-inner">
      <div className="detail-header">
        <div>
          <h2 className="detail-title">Generator</h2>
          <p className="muted">Create strong passwords and passphrases.</p>
        </div>
        <div className="seg-control">
          <button
            type="button"
            className={`seg-btn ${mode === "password" ? "active" : ""}`}
            onClick={() => onUpdatePrefs({ mode: "password" })}
          >
            Password
          </button>
          <button
            type="button"
            className={`seg-btn ${mode === "passphrase" ? "active" : ""}`}
            onClick={() => onUpdatePrefs({ mode: "passphrase" })}
          >
            Passphrase
          </button>
        </div>
      </div>

      <div className="card">
        <div className="card-body">
          {genError ? (
            <div className="alert alert-danger" role="alert">
              {genError}
            </div>
          ) : (
            <div className="pass-output pw-rendered">
              {tokenizePassword(output).map((tok, idx) =>
                tok.kind === "num" ? (
                  <span key={idx} className="pw-num">{tok.text}</span>
                ) : tok.kind === "sym" ? (
                  <span key={idx} className="pw-sym">{tok.text}</span>
                ) : (
                  <span key={idx}>{tok.text}</span>
                ),
              )}
            </div>
          )}
          {strength && (
            <div className="strength-meter" aria-label={`Password strength: ${strength.label}`}>
              <div className="strength-track">
                <div className={`strength-fill ${strength.level} ${strength.widthClass}`} />
              </div>
              <span className="strength-label">{strength.label}</span>
            </div>
          )}
          <div className="detail-actions">
            <button type="button" className="btn btn-primary" onClick={handleCopy} disabled={!output}>
              {copied ? <IconCheck size={15} /> : <IconCopy size={15} />}
              {copied ? "Copied" : "Copy"}
            </button>
            <button type="button" className="btn" onClick={regenerate}>
              <IconRefresh size={15} /> Regenerate
            </button>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">Options (saved automatically)</div>
        <div className="card-body">
          {mode === "password" ? (
            <>
              <div className="field">
                <label htmlFor="gen-len">Length: <span className="mono">{length}</span></label>
                <input
                  id="gen-len"
                  type="range"
                  min={8}
                  max={64}
                  value={length}
                  onInput={(e) => onUpdatePrefs({ length: Number((e.target as HTMLInputElement).value) })}
                />
              </div>
              <div className="form-row">
                <label className="check-row">
                  <input
                    type="checkbox"
                    className="lw-checkbox"
                    checked={uppercase}
                    onChange={(e) => onUpdatePrefs({ uppercase: (e.target as HTMLInputElement).checked })}
                  />
                  Uppercase (A–Z)
                </label>
                <label className="check-row">
                  <input
                    type="checkbox"
                    className="lw-checkbox"
                    checked={lowercase}
                    onChange={(e) => onUpdatePrefs({ lowercase: (e.target as HTMLInputElement).checked })}
                  />
                  Lowercase (a–z)
                </label>
                <label className="check-row">
                  <input
                    type="checkbox"
                    className="lw-checkbox"
                    checked={numbers}
                    onChange={(e) => onUpdatePrefs({ numbers: (e.target as HTMLInputElement).checked })}
                  />
                  Numbers (0–9)
                </label>
                <label className="check-row">
                  <input
                    type="checkbox"
                    className="lw-checkbox"
                    checked={special}
                    onChange={(e) => onUpdatePrefs({ special: (e.target as HTMLInputElement).checked })}
                  />
                  Symbols (!@#$%^)
                </label>
              </div>
              <label className="check-row">
                <input
                  type="checkbox"
                  className="lw-checkbox"
                  checked={avoidAmbiguous}
                  onChange={(e) =>
                    onUpdatePrefs({ avoidAmbiguous: (e.target as HTMLInputElement).checked })
                  }
                />
                Avoid ambiguous characters (l, 1, I, 0, O)
              </label>
            </>
          ) : (
            <>
              <div className="field">
                <label htmlFor="gen-words">Words: <span className="mono">{numWords}</span></label>
                <input
                  id="gen-words"
                  type="range"
                  min={3}
                  max={12}
                  value={numWords}
                  onInput={(e) =>
                    onUpdatePrefs({ numWords: Number((e.target as HTMLInputElement).value) })
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="gen-sep">Word Separator</label>
                <input
                  id="gen-sep"
                  className="input mono"
                  maxLength={3}
                  value={separator}
                  onInput={(e) =>
                    onUpdatePrefs({ wordSeparator: (e.target as HTMLInputElement).value })
                  }
                />
              </div>
              <div className="form-row">
                <label className="check-row">
                  <input
                    type="checkbox"
                    className="lw-checkbox"
                    checked={capitalize}
                    onChange={(e) =>
                      onUpdatePrefs({ capitalize: (e.target as HTMLInputElement).checked })
                    }
                  />
                  Capitalize words
                </label>
                <label className="check-row">
                  <input
                    type="checkbox"
                    className="lw-checkbox"
                    checked={includeNumber}
                    onChange={(e) =>
                      onUpdatePrefs({ includeNumber: (e.target as HTMLInputElement).checked })
                    }
                  />
                  Include number
                </label>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
