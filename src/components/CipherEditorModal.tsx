import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import type { VaultCryptoSession } from "../lib/sdk";
import { evaluatePasswordStrength } from "../lib/strength";
import type { CipherView, FolderView } from "../lib/types";
import { IconEye, IconEyeOff, IconPlus, IconSparkles, IconX } from "./Icons";

interface CipherEditorModalProps {
  initial?: CipherView | null;
  folders: FolderView[];
  crypto: VaultCryptoSession;
  onSave: (view: CipherView, isNew: boolean) => Promise<void>;
  onClose: () => void;
}

type CipherFieldView = NonNullable<CipherView["fields"]>[number];
type EditableFieldType = 0 | 1 | 2;

interface EditableCustomField {
  key: number;
  name: string;
  value: string;
  type: EditableFieldType;
  original?: CipherFieldView;
}

export function CipherEditorModal({
  initial,
  folders,
  crypto,
  onSave,
  onClose,
}: CipherEditorModalProps) {
  const isNew = !initial?.id;
  const nextFieldKey = useRef(1);

  const [type, setType] = useState<number>(initial?.type ?? 1);
  const [name, setName] = useState(initial?.name ?? "");
  const [folderId, setFolderId] = useState(initial?.folderId ?? "");
  const [favorite, setFavorite] = useState(Boolean(initial?.favorite));
  const [notes, setNotes] = useState(initial?.notes ?? "");

  // Login fields
  const [username, setUsername] = useState(initial?.login?.username ?? "");
  const [password, setPassword] = useState(initial?.login?.password ?? "");
  const [showPass, setShowPass] = useState(false);
  const [totp, setTotp] = useState(initial?.login?.totp ?? "");
  const [urisText, setUrisText] = useState(
    (initial?.login?.uris ?? [])
      .map((u) => u.uri ?? "")
      .filter(Boolean)
      .join("\n"),
  );

  // Card fields
  const [cardholderName, setCardholderName] = useState(initial?.card?.cardholderName ?? "");
  const [cardBrand, setCardBrand] = useState(initial?.card?.brand ?? "");
  const [cardNumber, setCardNumber] = useState(initial?.card?.number ?? "");
  const [expMonth, setExpMonth] = useState(initial?.card?.expMonth ?? "");
  const [expYear, setExpYear] = useState(initial?.card?.expYear ?? "");
  const [cardCode, setCardCode] = useState(initial?.card?.code ?? "");

  // Identity fields
  const [firstName, setFirstName] = useState(initial?.identity?.firstName ?? "");
  const [lastName, setLastName] = useState(initial?.identity?.lastName ?? "");
  const [idEmail, setIdEmail] = useState(initial?.identity?.email ?? "");
  const [phone, setPhone] = useState(initial?.identity?.phone ?? "");
  const [company, setCompany] = useState(initial?.identity?.company ?? "");
  const [address1, setAddress1] = useState(initial?.identity?.address1 ?? "");
  const [city, setCity] = useState(initial?.identity?.city ?? "");
  const [stateVal, setStateVal] = useState(initial?.identity?.state ?? "");
  const [postalCode, setPostalCode] = useState(initial?.identity?.postalCode ?? "");
  const [country, setCountry] = useState(initial?.identity?.country ?? "");

  // Custom fields: Text (0), Hidden (1), Boolean (2) are editable; Linked (3) preserved untouched
  const linkedFields = useMemo(
    () => (initial?.fields ?? []).filter((f) => f.type === 3),
    [initial],
  );
  const [customFields, setCustomFields] = useState<EditableCustomField[]>(() =>
    (initial?.fields ?? [])
      .filter((f) => f.type === 0 || f.type === 1 || f.type === 2)
      .map((f) => ({
        key: nextFieldKey.current++,
        name: f.name ?? "",
        value: f.type === 2 ? (f.value === "true" ? "true" : "false") : (f.value ?? ""),
        type: f.type as EditableFieldType,
        original: f,
      })),
  );

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const nameRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    nameRef.current?.focus();
    const raf = requestAnimationFrame(() => nameRef.current?.focus());
    return () => cancelAnimationFrame(raf);
  }, []);

  const pwStrength = useMemo(() => evaluatePasswordStrength(password), [password]);

  // Escape key closes modal when not saving
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [busy, onClose]);

  const handleGenerate = () => {
    try {
      const pw = crypto.generatePassword({
        lowercase: true,
        uppercase: true,
        numbers: true,
        special: true,
        length: 24,
        avoidAmbiguous: true,
        minLowercase: 1,
        minUppercase: 1,
        minNumber: 1,
        minSpecial: 1,
      });
      setPassword(pw);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate password");
    }
  };

  const handleAddCustomField = () => {
    setCustomFields((prev) => [
      ...prev,
      { key: nextFieldKey.current++, name: "", value: "", type: 0 },
    ]);
  };

  const handleUpdateCustomField = (
    key: number,
    patch: Partial<Pick<EditableCustomField, "name" | "value" | "type">>,
  ) => {
    setCustomFields((prev) =>
      prev.map((f) => {
        if (f.key !== key) return f;
        const next: EditableCustomField = { ...f, ...patch };
        if (patch.type !== undefined && patch.type !== f.type) {
          if (patch.type === 2) {
            next.value = f.value === "true" ? "true" : "false";
          } else if (f.type === 2 && f.value === "false") {
            next.value = "";
          }
        }
        return next;
      }),
    );
  };

  const handleRemoveCustomField = (key: number) => {
    setCustomFields((prev) => prev.filter((f) => f.key !== key));
  };

  const handleSubmit = async (e: Event) => {
    e.preventDefault();
    setError(null);
    if (!name.trim()) {
      setError("Item name is required.");
      return;
    }

    const now = new Date().toISOString();
    // Start from the existing CipherView so unedited / advanced fields
    // (fido2Credentials, linked fields, passwordHistory, attachments, sshKey, org metadata)
    // are preserved verbatim on round-trip!
    const base: CipherView = initial
      ? structuredClone(initial)
      : {
          collectionIds: [],
          name: "",
          type,
          favorite: false,
          reprompt: 0,
          organizationUseTotp: false,
          edit: true,
          viewPassword: true,
          creationDate: now,
          revisionDate: now,
        };

    base.name = name.trim();
    base.folderId = folderId || undefined;
    base.favorite = favorite;
    base.notes = notes.trim() ? notes : undefined;
    base.type = type;
    base.revisionDate = now;

    // Merge edited custom fields (Text/Hidden/Boolean) + preserved Linked fields (type === 3)
    const editedFields: CipherFieldView[] = [];
    for (const f of customFields) {
      const trimmedName = f.name.trim();
      const isEmptyRow = !trimmedName && (f.type === 2 ? f.value !== "true" : !f.value);
      if (isEmptyRow) continue;
      const clonedOriginal = f.original ? structuredClone(f.original) : undefined;
      editedFields.push({
        ...(clonedOriginal ?? {}),
        name: trimmedName || undefined,
        value: f.type === 2 ? (f.value === "true" ? "true" : "false") : f.value || undefined,
        type: f.type,
      });
    }
    const mergedFields: CipherFieldView[] = [
      ...editedFields,
      ...linkedFields.map((lf) => structuredClone(lf)),
    ];
    base.fields = mergedFields.length > 0 ? mergedFields : undefined;

    if (type === 1) {
      const existingUris = initial?.login?.uris ?? [];
      const lines = urisText
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean);
      const uris = lines.map((uri, i) => ({
        ...(existingUris[i] ?? {}),
        uri,
      }));

      // Record password change in passwordHistory if editing an existing login
      const prevPw = initial?.login?.password;
      if (!isNew && prevPw && prevPw !== password) {
        const history = [...(base.passwordHistory ?? [])];
        history.unshift({ password: prevPw, lastUsedDate: now });
        base.passwordHistory = history.slice(0, 5);
      }

      base.login = {
        ...(base.login ?? {}),
        username: username.trim() || undefined,
        password: password || undefined,
        totp: totp.trim() || undefined,
        uris: uris.length > 0 ? uris : undefined,
      };
    } else if (type === 2) {
      base.secureNote = { ...(base.secureNote ?? {}), type: 0 };
    } else if (type === 3) {
      base.card = {
        ...(base.card ?? {}),
        cardholderName: cardholderName.trim() || undefined,
        brand: cardBrand.trim() || undefined,
        number: cardNumber.trim() || undefined,
        expMonth: expMonth.trim() || undefined,
        expYear: expYear.trim() || undefined,
        code: cardCode.trim() || undefined,
      };
    } else if (type === 4) {
      base.identity = {
        ...(base.identity ?? {}),
        firstName: firstName.trim() || undefined,
        lastName: lastName.trim() || undefined,
        email: idEmail.trim() || undefined,
        phone: phone.trim() || undefined,
        company: company.trim() || undefined,
        address1: address1.trim() || undefined,
        city: city.trim() || undefined,
        state: stateVal.trim() || undefined,
        postalCode: postalCode.trim() || undefined,
        country: country.trim() || undefined,
      };
    }

    setBusy(true);
    try {
      await onSave(base, isNew);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save item.");
    } finally {
      setBusy(false);
    }
  };

  const preservedExtras: string[] = [];
  if (initial?.login?.fido2Credentials?.length) {
    preservedExtras.push(`${initial.login.fido2Credentials.length} passkey(s)`);
  }
  if (linkedFields.length > 0) {
    preservedExtras.push(`${linkedFields.length} linked field(s)`);
  }
  if (initial?.attachments?.length) {
    preservedExtras.push(`${initial.attachments.length} attachment(s)`);
  }
  if (initial?.type === 5 && initial?.sshKey) {
    preservedExtras.push("SSH key material");
  }

  return (
    <div className="modal-backdrop" onClick={() => { if (!busy) onClose(); }}>
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-label={isNew ? "New Vault Item" : `Edit ${initial?.name}`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <h3 className="modal-title">{isNew ? "New Vault Item" : `Edit ${initial?.name}`}</h3>
          <button
            type="button"
            className="btn btn-icon btn-ghost"
            aria-label="Close modal"
            onClick={onClose}
            disabled={busy}
          >
            <IconX />
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="modal-body">
            {error && <div className="alert alert-danger" role="alert">{error}</div>}
            {preservedExtras.length > 0 && (
              <div className="alert alert-info">
                Round-trip safe: preserving {preservedExtras.join(", ")} untouched.
              </div>
            )}

            <div className="form-row">
              <div className="field">
                <label htmlFor="ed-type">Type</label>
                <select
                  id="ed-type"
                  className="select"
                  value={type}
                  disabled={!isNew || busy}
                  onChange={(e) => setType(Number((e.target as HTMLSelectElement).value))}
                >
                  <option value={1}>Login</option>
                  <option value={2}>Secure Note</option>
                  <option value={3}>Card</option>
                  <option value={4}>Identity</option>
                  {!isNew && type === 5 && <option value={5}>SSH Key</option>}
                </select>
              </div>
              <div className="field">
                <label htmlFor="ed-folder">Folder</label>
                <select
                  id="ed-folder"
                  className="select"
                  value={folderId}
                  disabled={busy}
                  onChange={(e) => setFolderId((e.target as HTMLSelectElement).value)}
                >
                  <option value="">No Folder</option>
                  {folders.map((f) => (
                    <option key={f.id} value={f.id ?? ""}>
                      {f.name}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="field">
              <label htmlFor="ed-name">Name</label>
              <input
                ref={nameRef}
                id="ed-name"
                className="input"
                value={name}
                autoFocus
                placeholder="e.g. GitHub"
                onInput={(e) => setName((e.target as HTMLInputElement).value)}
                disabled={busy}
              />
            </div>

            {type === 1 && (
              <>
                <div className="field">
                  <label htmlFor="ed-user">Username</label>
                  <input
                    id="ed-user"
                    className="input"
                    value={username}
                    placeholder="user@example.com"
                    onInput={(e) => setUsername((e.target as HTMLInputElement).value)}
                    disabled={busy}
                  />
                </div>
                <div className="field">
                  <label htmlFor="ed-pass">Password</label>
                  <div className="input-with-btn">
                    <input
                      id="ed-pass"
                      className="input mono"
                      type={showPass ? "text" : ("password" as "text")}
                      autoComplete="new-password"
                      autoCorrect="off"
                      autoCapitalize="off"
                      spellcheck={false}
                      value={password}
                      placeholder="Enter or generate password"
                      onInput={(e) => setPassword((e.target as HTMLInputElement).value)}
                      disabled={busy}
                    />
                    <button
                      type="button"
                      className="btn btn-icon"
                      title={showPass ? "Hide password" : "Show password"}
                      aria-label={showPass ? "Hide password" : "Show password"}
                      onClick={() => setShowPass((v) => !v)}
                      disabled={busy}
                    >
                      {showPass ? <IconEyeOff size={16} /> : <IconEye size={16} />}
                    </button>
                    <button
                      type="button"
                      className="btn"
                      title="Generate 24-char password"
                      onClick={handleGenerate}
                      disabled={busy}
                    >
                      <IconSparkles size={14} /> Generate
                    </button>
                  </div>
                  {password.length > 0 && (
                    <div
                      className="strength-meter"
                      title={`Estimated ~${pwStrength.bits} bits of entropy`}
                    >
                      <div className="strength-track">
                        <div className={`strength-fill ${pwStrength.level} ${pwStrength.widthClass}`} />
                      </div>
                      <span className={`strength-label ${pwStrength.level}`}>{pwStrength.label}</span>
                    </div>
                  )}
                </div>
                <div className="field">
                  <label htmlFor="ed-totp">Authenticator Key (TOTP secret or otpauth://)</label>
                  <input
                    id="ed-totp"
                    className="input mono"
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="off"
                    spellcheck={false}
                    value={totp}
                    placeholder="JBSWY3DPEHPK3PXP"
                    onInput={(e) => setTotp((e.target as HTMLInputElement).value)}
                    disabled={busy}
                  />
                </div>
                <div className="field">
                  <label htmlFor="ed-uris">Websites (one URL per line)</label>
                  <textarea
                    id="ed-uris"
                    className="textarea mono"
                    value={urisText}
                    placeholder="https://example.com"
                    onInput={(e) => setUrisText((e.target as HTMLTextAreaElement).value)}
                    disabled={busy}
                  />
                </div>
              </>
            )}

            {type === 3 && (
              <>
                <div className="form-row">
                  <div className="field">
                    <label htmlFor="ed-ch">Cardholder Name</label>
                    <input
                      id="ed-ch"
                      className="input"
                      value={cardholderName}
                      onInput={(e) => setCardholderName((e.target as HTMLInputElement).value)}
                      disabled={busy}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="ed-brand">Brand</label>
                    <input
                      id="ed-brand"
                      className="input"
                      placeholder="Visa, Mastercard, Amex…"
                      value={cardBrand}
                      onInput={(e) => setCardBrand((e.target as HTMLInputElement).value)}
                      disabled={busy}
                    />
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="ed-num">Card Number</label>
                  <input
                    id="ed-num"
                    className="input mono"
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="off"
                    spellcheck={false}
                    value={cardNumber}
                    onInput={(e) => setCardNumber((e.target as HTMLInputElement).value)}
                    disabled={busy}
                  />
                </div>
                <div className="form-row">
                  <div className="field">
                    <label htmlFor="ed-expm">Exp Month</label>
                    <input
                      id="ed-expm"
                      className="input mono"
                      placeholder="01..12"
                      value={expMonth}
                      onInput={(e) => setExpMonth((e.target as HTMLInputElement).value)}
                      disabled={busy}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="ed-expy">Exp Year</label>
                    <input
                      id="ed-expy"
                      className="input mono"
                      placeholder="2029"
                      value={expYear}
                      onInput={(e) => setExpYear((e.target as HTMLInputElement).value)}
                      disabled={busy}
                    />
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="ed-cvv">Security Code (CVV)</label>
                  <input
                    id="ed-cvv"
                    className="input mono"
                    type="password"
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="off"
                    spellcheck={false}
                    value={cardCode}
                    onInput={(e) => setCardCode((e.target as HTMLInputElement).value)}
                    disabled={busy}
                  />
                </div>
              </>
            )}

            {type === 4 && (
              <>
                <div className="form-row">
                  <div className="field">
                    <label htmlFor="ed-fn">First Name</label>
                    <input
                      id="ed-fn"
                      className="input"
                      value={firstName}
                      onInput={(e) => setFirstName((e.target as HTMLInputElement).value)}
                      disabled={busy}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="ed-ln">Last Name</label>
                    <input
                      id="ed-ln"
                      className="input"
                      value={lastName}
                      onInput={(e) => setLastName((e.target as HTMLInputElement).value)}
                      disabled={busy}
                    />
                  </div>
                </div>
                <div className="form-row">
                  <div className="field">
                    <label htmlFor="ed-em">Email</label>
                    <input
                      id="ed-em"
                      className="input"
                      value={idEmail}
                      onInput={(e) => setIdEmail((e.target as HTMLInputElement).value)}
                      disabled={busy}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="ed-ph">Phone</label>
                    <input
                      id="ed-ph"
                      className="input"
                      value={phone}
                      onInput={(e) => setPhone((e.target as HTMLInputElement).value)}
                      disabled={busy}
                    />
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="ed-co">Company</label>
                  <input
                    id="ed-co"
                    className="input"
                    value={company}
                    onInput={(e) => setCompany((e.target as HTMLInputElement).value)}
                    disabled={busy}
                  />
                </div>
                <div className="field">
                  <label htmlFor="ed-a1">Address</label>
                  <input
                    id="ed-a1"
                    className="input"
                    value={address1}
                    onInput={(e) => setAddress1((e.target as HTMLInputElement).value)}
                    disabled={busy}
                  />
                </div>
                <div className="form-row">
                  <div className="field">
                    <label htmlFor="ed-city">City</label>
                    <input
                      id="ed-city"
                      className="input"
                      value={city}
                      onInput={(e) => setCity((e.target as HTMLInputElement).value)}
                      disabled={busy}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="ed-st">State / Postal</label>
                    <div className="input-with-btn">
                      <input
                        id="ed-st"
                        className="input"
                        placeholder="State"
                        value={stateVal}
                        onInput={(e) => setStateVal((e.target as HTMLInputElement).value)}
                        disabled={busy}
                      />
                      <input
                        className="input"
                        placeholder="ZIP"
                        aria-label="Postal code"
                        value={postalCode}
                        onInput={(e) => setPostalCode((e.target as HTMLInputElement).value)}
                        disabled={busy}
                      />
                    </div>
                  </div>
                </div>
                <div className="field">
                  <label htmlFor="ed-cty">Country</label>
                  <input
                    id="ed-cty"
                    className="input"
                    value={country}
                    onInput={(e) => setCountry((e.target as HTMLInputElement).value)}
                    disabled={busy}
                  />
                </div>
              </>
            )}

            <div className="field">
              <label htmlFor="ed-notes">Notes</label>
              <textarea
                id="ed-notes"
                className="textarea"
                autoComplete="off"
                spellcheck={false}
                value={notes}
                placeholder="Optional notes…"
                onInput={(e) => setNotes((e.target as HTMLTextAreaElement).value)}
                disabled={busy}
              />
            </div>

            {/* Custom Fields (Text / Hidden / Boolean) */}
            <div className="field">
              <div className="list-toolbar">
                <label>Custom Fields</label>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={handleAddCustomField}
                  disabled={busy}
                >
                  <IconPlus size={12} /> Add Field
                </button>
              </div>
              {customFields.map((f) => (
                <div className="custom-field-row" key={f.key}>
                  <input
                    className="input"
                    placeholder="Field name"
                    aria-label="Custom field name"
                    value={f.name}
                    onInput={(e) =>
                      handleUpdateCustomField(f.key, {
                        name: (e.target as HTMLInputElement).value,
                      })
                    }
                    disabled={busy}
                  />
                  {f.type === 2 ? (
                    <label className="check-row">
                      <input
                        type="checkbox"
                        className="lw-checkbox"
                        checked={f.value === "true"}
                        onChange={(e) =>
                          handleUpdateCustomField(f.key, {
                            value: (e.target as HTMLInputElement).checked ? "true" : "false",
                          })
                        }
                        disabled={busy}
                      />
                      {f.value === "true" ? "True" : "False"}
                    </label>
                  ) : (
                    <input
                      className={`input ${f.type === 1 ? "mono" : ""}`}
                      type={f.type === 1 ? ("password" as "text") : "text"}
                      autoComplete="off"
                      autoCorrect="off"
                      autoCapitalize="off"
                      spellcheck={false}
                      placeholder={f.type === 1 ? "Hidden value" : "Value"}
                      aria-label="Custom field value"
                      value={f.value}
                      onInput={(e) =>
                        handleUpdateCustomField(f.key, {
                          value: (e.target as HTMLInputElement).value,
                        })
                      }
                      disabled={busy}
                    />
                  )}
                  <select
                    className="select select-compact"
                    aria-label="Custom field type"
                    value={f.type}
                    onChange={(e) =>
                      handleUpdateCustomField(f.key, {
                        type: Number((e.target as HTMLSelectElement).value) as EditableFieldType,
                      })
                    }
                    disabled={busy}
                  >
                    <option value={0}>Text</option>
                    <option value={1}>Hidden</option>
                    <option value={2}>Boolean</option>
                  </select>
                  <button
                    type="button"
                    className="btn btn-icon btn-ghost"
                    title="Remove custom field"
                    aria-label="Remove custom field"
                    onClick={() => handleRemoveCustomField(f.key)}
                    disabled={busy}
                  >
                    <IconX size={13} />
                  </button>
                </div>
              ))}
            </div>

            <label className="check-row">
              <input
                type="checkbox"
                className="lw-checkbox"
                checked={favorite}
                onChange={(e) => setFavorite((e.target as HTMLInputElement).checked)}
                disabled={busy}
              />
              Mark as favorite
            </label>
          </div>

          <div className="modal-footer">
            <button type="button" className="btn btn-ghost" onClick={onClose} disabled={busy}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? "Encrypting & Saving…" : isNew ? "Create Item" : "Save Changes"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
