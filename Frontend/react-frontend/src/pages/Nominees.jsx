import { useCallback, useEffect, useState } from "react";
import { apiFetch } from "../api";
import { useAuth } from "../context/useAuth";
import { canManageMasterData, isClaimant as checkIsClaimant } from "../permissions";

const PHONE_ERROR_MESSAGE = "Enter a valid 10-digit Indian mobile number.";
const EMAIL_ERROR_MESSAGE = "Enter a valid email address.";
const RELATIONSHIPS = ["Spouse", "Child", "Parent", "Sibling", "Other"];
const EMAIL_RE =
  /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
const NAME_HAS_LETTER_RE = /\p{L}/u;
const NAME_ALLOWED_RE = /^[\p{L}\s.'’-]+$/u;
const PRIMARY_NOMINEE_HELP =
  "Only one primary nominee is allowed per policy. Edit the existing primary nominee first before assigning primary status to another nominee.";

function validateOptionalIndianMobile(raw) {
  const cleaned = (raw || "").trim();
  if (!cleaned) return { valid: true, normalized: null };
  if (!/^\+?[0-9\s-]+$/.test(cleaned)) return { valid: false, normalized: null };
  const compact = cleaned.replace(/[\s-]+/g, "");
  let digits = compact;
  if (compact.startsWith("+91")) {
    digits = compact.slice(3);
  } else if (compact.startsWith("+")) {
    return { valid: false, normalized: null };
  } else if (compact.length === 12 && compact.startsWith("91")) {
    digits = compact.slice(2);
  }
  if (!/^[6-9]\d{9}$/.test(digits)) return { valid: false, normalized: null };
  return { valid: true, normalized: digits };
}

function validateOptionalEmail(raw) {
  const cleaned = (raw || "").trim();
  if (!cleaned) return { valid: true, normalized: null };
  if (cleaned.length > 255 || cleaned.includes(" ") || cleaned.includes("..")) {
    return { valid: false, normalized: null };
  }
  const atIndex = cleaned.indexOf("@");
  if (atIndex <= 0) return { valid: false, normalized: null };
  const localPart = cleaned.slice(0, atIndex);
  if (localPart.startsWith(".") || localPart.endsWith(".")) {
    return { valid: false, normalized: null };
  }
  if (!EMAIL_RE.test(cleaned)) {
    return { valid: false, normalized: null };
  }
  return { valid: true, normalized: cleaned };
}

function validateNomineeName(raw) {
  const cleaned = (raw || "").trim().replace(/\s+/g, " ");
  if (!cleaned) return { valid: false, message: "Nominee name is required.", normalized: "" };
  if (cleaned.length < 2) {
    return { valid: false, message: "Nominee name must be at least 2 characters.", normalized: cleaned };
  }
  if (cleaned.length > 200) {
    return { valid: false, message: "Nominee name must not exceed 200 characters.", normalized: cleaned };
  }
  if (!NAME_HAS_LETTER_RE.test(cleaned)) {
    return { valid: false, message: "Nominee name must contain alphabetic characters.", normalized: cleaned };
  }
  if (!NAME_ALLOWED_RE.test(cleaned)) {
    return {
      valid: false,
      message: "Nominee name may contain only letters, spaces, periods, apostrophes, and hyphens.",
      normalized: cleaned,
    };
  }
  return { valid: true, message: "", normalized: cleaned };
}

function validateSharePercentage(raw) {
  const cleaned = String(raw ?? "").trim();
  if (!cleaned) {
    return { valid: false, message: "Share percentage is required.", value: null };
  }
  const num = Number(cleaned);
  if (!Number.isFinite(num) || num <= 0 || num > 100) {
    return {
      valid: false,
      message: "Share percentage must be greater than 0 and at most 100.",
      value: null,
    };
  }
  return { valid: true, message: "", value: num };
}

function validateNomineeForm(values, { requirePolicy = true } = {}) {
  const errors = {};
  if (requirePolicy && !String(values.policy_id || "").trim()) {
    errors.policy_id = "Select a policy.";
  }
  const nameCheck = validateNomineeName(values.full_name);
  if (!nameCheck.valid) errors.full_name = nameCheck.message;

  if (!RELATIONSHIPS.includes(values.relationship_to_insured)) {
    errors.relationship_to_insured = `Relationship must be one of: ${RELATIONSHIPS.join(", ")}.`;
  }

  const shareCheck = validateSharePercentage(values.share_percentage);
  if (!shareCheck.valid) errors.share_percentage = shareCheck.message;

  const phoneCheck = validateOptionalIndianMobile(values.phone);
  if (!phoneCheck.valid) errors.phone = PHONE_ERROR_MESSAGE;

  const emailCheck = validateOptionalEmail(values.email);
  if (!emailCheck.valid) errors.email = EMAIL_ERROR_MESSAGE;

  return {
    valid: Object.keys(errors).length === 0,
    errors,
    cleaned: {
      full_name: nameCheck.normalized,
      relationship_to_insured: values.relationship_to_insured,
      share_percentage: shareCheck.value,
      is_primary: Boolean(values.is_primary),
      phone: phoneCheck.normalized,
      email: emailCheck.normalized,
      user_id: String(values.user_id || "").trim() ? Number(String(values.user_id).trim()) : null,
    },
  };
}

const INITIAL_FORM = {
  policy_id: "",
  full_name: "",
  relationship_to_insured: "Spouse",
  share_percentage: "100",
  is_primary: true,
  phone: "",
  email: "",
  user_id: "",
};

const RequiredMark = () => (
  <span aria-hidden="true" style={{ color: "#b91c1c", marginLeft: 3 }}>
    *
  </span>
);

function Nominees() {
  const { user } = useAuth();
  const isStaff = canManageMasterData(user?.roleCode);
  const isClaimant = checkIsClaimant(user?.roleCode);

  const [nominees, setNominees] = useState([]);
  const [policies, setPolicies] = useState([]);
  const [claimantOptions, setClaimantOptions] = useState([]);
  const [claimantSearch, setClaimantSearch] = useState("");
  const [selectedNominee, setSelectedNominee] = useState(null);
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState(INITIAL_FORM);
  const [formErrors, setFormErrors] = useState({});
  const [editingNominee, setEditingNominee] = useState(null);
  const [editForm, setEditForm] = useState(INITIAL_FORM);
  const [editClaimantSearch, setEditClaimantSearch] = useState("");
  const [editErrors, setEditErrors] = useState({});
  const [savingEdit, setSavingEdit] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [saving, setSaving] = useState(false);

  const loadData = useCallback(async () => {
    setError("");
    try {
      const requests = [
        apiFetch("/api/nominees"),
        apiFetch("/api/policies"),
      ];
      if (isStaff) {
        requests.push(apiFetch("/api/nominees/claimant-options"));
      }
      const [nomRows, polRows, claimantRows] = await Promise.all(requests);
      setNominees(nomRows);
      setPolicies(polRows);
      if (Array.isArray(claimantRows)) {
        setClaimantOptions(claimantRows);
      }
      if (!form.policy_id && polRows.length > 0) {
        setForm((p) => ({ ...p, policy_id: String(polRows[0].id) }));
      }
    } catch (err) {
      setError(err.message);
    }
  }, [form.policy_id, isStaff]);

  useEffect(() => {
    let cancelled = false;
    const timeoutId = window.setTimeout(() => {
      if (!cancelled) {
        loadData();
      }
    }, 0);
    return () => {
      cancelled = true;
      window.clearTimeout(timeoutId);
    };
  }, [loadData]);

  const policyMap = Object.fromEntries(policies.map((p) => [p.id, p]));
  const filteredClaimants = claimantOptions.filter((c) => {
    const q = claimantSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      (c.full_name || "").toLowerCase().includes(q) ||
      (c.email || "").toLowerCase().includes(q)
    );
  });
  const selectedClaimant = claimantOptions.find(
    (c) => String(c.id) === String(form.user_id)
  );
  const filteredEditClaimants = claimantOptions.filter((c) => {
    const q = editClaimantSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      (c.full_name || "").toLowerCase().includes(q) ||
      (c.email || "").toLowerCase().includes(q)
    );
  });
  const selectedEditClaimant = claimantOptions.find(
    (c) => String(c.id) === String(editForm.user_id)
  );

  function startEditNominee(nominee) {
    if (savingEdit) return;
    setShowForm(false);
    setFormErrors({});
    setError("");
    setSuccess("");
    setEditingNominee(nominee);
    setEditClaimantSearch("");
    setEditErrors({});
    setEditForm({
      policy_id: String(nominee.policy_id),
      full_name: nominee.full_name || "",
      relationship_to_insured: RELATIONSHIPS.includes(nominee.relationship_to_insured)
        ? nominee.relationship_to_insured
        : "Other",
      share_percentage: String(nominee.share_percentage ?? ""),
      is_primary: Boolean(nominee.is_primary),
      phone: nominee.phone || "",
      email: nominee.email || "",
      user_id: nominee.user_id != null ? String(nominee.user_id) : "",
    });
  }

  async function handleAddNominee(e) {
    e.preventDefault();
    setError("");
    setSuccess("");
    const check = validateNomineeForm(form, { requirePolicy: true });
    setFormErrors(check.errors);
    if (!check.valid) {
      setError("Please fix the highlighted nominee fields before saving.");
      return;
    }
    setSaving(true);
    try {
      const created = await apiFetch("/api/nominees", {
        method: "POST",
        body: JSON.stringify({
          policy_id: Number(form.policy_id),
          ...check.cleaned,
        }),
      });
      setSuccess(
        `Added nominee ${created.full_name} (${created.share_percentage}% share)` +
          (selectedClaimant ? `, linked to ${selectedClaimant.email}.` : ".")
      );
      setForm({ ...INITIAL_FORM, policy_id: form.policy_id });
      setFormErrors({});
      setClaimantSearch("");
      setShowForm(false);
      await loadData();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  async function handleUpdateNominee(e) {
    e.preventDefault();
    if (!editingNominee) return;
    setError("");
    setSuccess("");
    const check = validateNomineeForm(editForm, { requirePolicy: false });
    setEditErrors(check.errors);
    if (!check.valid) {
      setError("Please fix the highlighted nominee fields before saving changes.");
      return;
    }
    setSavingEdit(true);
    try {
      const updated = await apiFetch(`/api/nominees/${editingNominee.id}`, {
        method: "PATCH",
        body: JSON.stringify(check.cleaned),
      });
      setSuccess(
        `Updated nominee ${updated.full_name} (${updated.share_percentage}% share).`
      );
      if (selectedNominee && selectedNominee.id === updated.id) {
        setSelectedNominee(updated);
      }
      setEditingNominee(null);
      setEditErrors({});
      setEditClaimantSearch("");
      await loadData();
    } catch (err) {
      setError(err.message);
    } finally {
      setSavingEdit(false);
    }
  }

  const addPhoneInvalid = Boolean(
    form.phone.trim() && !validateOptionalIndianMobile(form.phone).valid
  );
  const addEmailInvalid = Boolean(
    form.email.trim() && !validateOptionalEmail(form.email).valid
  );
  const editPhoneInvalid = Boolean(
    editForm.phone.trim() && !validateOptionalIndianMobile(editForm.phone).valid
  );
  const editEmailInvalid = Boolean(
    editForm.email.trim() && !validateOptionalEmail(editForm.email).valid
  );

  return (
    <>
      <div className="page-head">
        <div>
          <div className="crumb">
            {isClaimant ? "CLAIMANT PORTAL / MY NOMINEES" : "MASTER DATA / NOMINEES"}
          </div>
          <h1>{isClaimant ? "My Nominees" : "Nominees"}</h1>
          <p className="sub">
            {isClaimant
              ? "Read-only view of your authorized nominee records and share allocations."
              : "View policy beneficiaries and share allocations (validated to not exceed 100% per policy)."}
          </p>
        </div>
        {isStaff && (
          <button
            type="button"
            className="btn primary"
            onClick={() => {
              setShowForm((p) => !p);
              setEditingNominee(null);
              setFormErrors({});
              setError("");
              setSuccess("");
            }}
          >
            {showForm ? "Close Form" : "＋ Add Nominee"}
          </button>
        )}
      </div>

      {error && (
        <div className="notice" style={{ marginBottom: 16 }}>
          {error}
        </div>
      )}
      {success && (
        <div className="notice info" style={{ marginBottom: 16 }}>
          {success}
        </div>
      )}

      {isStaff && showForm && (
        <form className="panel" style={{ marginBottom: 16 }} onSubmit={handleAddNominee} noValidate>
          <h2>Add Nominee</h2>
          <div className="form-grid">
            <div className="form-group">
              <label htmlFor="nomPolicy">
                Policy
                <RequiredMark />
              </label>
              <select
                id="nomPolicy"
                value={form.policy_id}
                onChange={(e) => {
                  setForm((p) => ({ ...p, policy_id: e.target.value }));
                  setFormErrors((prev) => ({ ...prev, policy_id: undefined }));
                }}
                aria-invalid={Boolean(formErrors.policy_id)}
                required
              >
                {policies.map((pol) => (
                  <option key={pol.id} value={pol.id}>
                    {pol.policy_number} — {pol.policyholder_name}
                  </option>
                ))}
              </select>
              {formErrors.policy_id && (
                <div className="small" style={{ color: "#b91c1c", marginTop: 4 }}>
                  {formErrors.policy_id}
                </div>
              )}
            </div>
            <div className="form-group">
              <label htmlFor="nomFullName">
                Nominee Full Name
                <RequiredMark />
              </label>
              <input
                id="nomFullName"
                maxLength={200}
                placeholder="e.g. Ananya Deshmukh"
                value={form.full_name}
                onChange={(e) => {
                  setForm((p) => ({ ...p, full_name: e.target.value }));
                  setFormErrors((prev) => ({ ...prev, full_name: undefined }));
                }}
                aria-invalid={Boolean(formErrors.full_name)}
                required
              />
              {formErrors.full_name && (
                <div className="small" style={{ color: "#b91c1c", marginTop: 4 }}>
                  {formErrors.full_name}
                </div>
              )}
            </div>
            <div className="form-group">
              <label htmlFor="nomRel">
                Relationship
                <RequiredMark />
              </label>
              <select
                id="nomRel"
                value={form.relationship_to_insured}
                onChange={(e) => {
                  setForm((p) => ({ ...p, relationship_to_insured: e.target.value }));
                  setFormErrors((prev) => ({ ...prev, relationship_to_insured: undefined }));
                }}
                aria-invalid={Boolean(formErrors.relationship_to_insured)}
                required
              >
                {RELATIONSHIPS.map((rel) => (
                  <option key={rel} value={rel}>
                    {rel}
                  </option>
                ))}
              </select>
              {formErrors.relationship_to_insured && (
                <div className="small" style={{ color: "#b91c1c", marginTop: 4 }}>
                  {formErrors.relationship_to_insured}
                </div>
              )}
            </div>
            <div className="form-group">
              <label htmlFor="nomShare">
                Share Percentage (%)
                <RequiredMark />
              </label>
              <input
                id="nomShare"
                type="number"
                inputMode="decimal"
                min="0.01"
                max="100"
                step="0.01"
                placeholder="e.g. 100 or 50"
                value={form.share_percentage}
                onChange={(e) => {
                  setForm((p) => ({ ...p, share_percentage: e.target.value }));
                  setFormErrors((prev) => ({ ...prev, share_percentage: undefined }));
                }}
                aria-invalid={Boolean(formErrors.share_percentage)}
                required
              />
              {formErrors.share_percentage ? (
                <div className="small" style={{ color: "#b91c1c", marginTop: 4 }}>
                  {formErrors.share_percentage}
                </div>
              ) : (
                <div className="small muted" style={{ marginTop: 4 }}>
                  Greater than 0 and up to 100%. Combined shares per policy cannot exceed 100%.
                </div>
              )}
            </div>
            <div className="form-group">
              <label htmlFor="nomPhone">Phone (optional)</label>
              <input
                id="nomPhone"
                type="tel"
                inputMode="numeric"
                maxLength={25}
                placeholder="10-digit mobile number (e.g. 9876543210)"
                value={form.phone}
                onChange={(e) => {
                  setForm((p) => ({ ...p, phone: e.target.value }));
                  setFormErrors((prev) => ({ ...prev, phone: undefined }));
                }}
                aria-invalid={Boolean(formErrors.phone || addPhoneInvalid)}
              />
              {(formErrors.phone || addPhoneInvalid) && (
                <div className="small" style={{ color: "#b91c1c", marginTop: 4 }}>
                  {formErrors.phone || PHONE_ERROR_MESSAGE}
                </div>
              )}
            </div>
            <div className="form-group">
              <label htmlFor="nomEmail">Email (optional)</label>
              <input
                id="nomEmail"
                type="email"
                inputMode="email"
                maxLength={255}
                placeholder="name@example.com"
                value={form.email}
                onChange={(e) => {
                  setForm((p) => ({ ...p, email: e.target.value }));
                  setFormErrors((prev) => ({ ...prev, email: undefined }));
                }}
                aria-invalid={Boolean(formErrors.email || addEmailInvalid)}
              />
              {(formErrors.email || addEmailInvalid) && (
                <div className="small" style={{ color: "#b91c1c", marginTop: 4 }}>
                  {formErrors.email || EMAIL_ERROR_MESSAGE}
                </div>
              )}
            </div>
            <div className="form-group">
              <label htmlFor="nomClaimantSearch">Link to Registered Claimant (optional)</label>
              <input
                id="nomClaimantSearch"
                type="search"
                placeholder="Search claimant by name or email..."
                value={claimantSearch}
                onChange={(e) => setClaimantSearch(e.target.value)}
                style={{ marginBottom: 6 }}
              />
              <select
                id="nomClaimantSelect"
                value={form.user_id}
                onChange={(e) => setForm((p) => ({ ...p, user_id: e.target.value }))}
              >
                <option value="">No linked account (unregistered nominee)</option>
                {filteredClaimants.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.full_name} — {c.email}
                  </option>
                ))}
              </select>
              {claimantSearch.trim() && filteredClaimants.length === 0 && (
                <div className="small muted" style={{ marginTop: 4 }}>
                  No registered claimant accounts match &ldquo;{claimantSearch.trim()}&rdquo;.
                </div>
              )}
              {selectedClaimant && (
                <div className="small muted" style={{ marginTop: 4 }}>
                  Selected: <strong>{selectedClaimant.full_name}</strong> ({selectedClaimant.email})
                </div>
              )}
            </div>
            <div className="form-group" style={{ justifyContent: "center" }}>
              <label>
                <input
                  type="checkbox"
                  checked={form.is_primary}
                  onChange={(e) => setForm((p) => ({ ...p, is_primary: e.target.checked }))}
                />{" "}
                Primary Nominee
              </label>
              <div className="small muted" style={{ marginTop: 4 }}>
                {PRIMARY_NOMINEE_HELP}
              </div>
            </div>
          </div>
          <div style={{ marginTop: 16, display: "flex", gap: 8 }}>
            <button type="submit" className="btn primary" disabled={saving}>
              {saving ? "Saving..." : "Save Nominee"}
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => {
                setShowForm(false);
                setFormErrors({});
                setClaimantSearch("");
              }}
              disabled={saving}
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {isStaff && editingNominee && (
        <form className="panel" style={{ marginBottom: 16 }} onSubmit={handleUpdateNominee} noValidate>
          <h2>Edit Nominee</h2>
          <p className="small muted" style={{ marginTop: -6, marginBottom: 12 }}>
            Policy:{" "}
            <strong>
              {policyMap[editingNominee.policy_id]?.policy_number || editingNominee.policy_id}
            </strong>{" "}
            — {policyMap[editingNominee.policy_id]?.policyholder_name || "Policyholder"} (policy
            cannot be changed after creation).
          </p>
          <div className="form-grid">
            <div className="form-group">
              <label htmlFor="editNomFullName">
                Nominee Full Name
                <RequiredMark />
              </label>
              <input
                id="editNomFullName"
                maxLength={200}
                placeholder="e.g. Ananya Deshmukh"
                value={editForm.full_name}
                onChange={(e) => {
                  setEditForm((p) => ({ ...p, full_name: e.target.value }));
                  setEditErrors((prev) => ({ ...prev, full_name: undefined }));
                }}
                aria-invalid={Boolean(editErrors.full_name)}
                required
              />
              {editErrors.full_name && (
                <div className="small" style={{ color: "#b91c1c", marginTop: 4 }}>
                  {editErrors.full_name}
                </div>
              )}
            </div>
            <div className="form-group">
              <label htmlFor="editNomRel">
                Relationship
                <RequiredMark />
              </label>
              <select
                id="editNomRel"
                value={editForm.relationship_to_insured}
                onChange={(e) => {
                  setEditForm((p) => ({ ...p, relationship_to_insured: e.target.value }));
                  setEditErrors((prev) => ({ ...prev, relationship_to_insured: undefined }));
                }}
                aria-invalid={Boolean(editErrors.relationship_to_insured)}
                required
              >
                {RELATIONSHIPS.map((rel) => (
                  <option key={rel} value={rel}>
                    {rel}
                  </option>
                ))}
              </select>
              {editErrors.relationship_to_insured && (
                <div className="small" style={{ color: "#b91c1c", marginTop: 4 }}>
                  {editErrors.relationship_to_insured}
                </div>
              )}
            </div>
            <div className="form-group">
              <label htmlFor="editNomShare">
                Share Percentage (%)
                <RequiredMark />
              </label>
              <input
                id="editNomShare"
                type="number"
                inputMode="decimal"
                min="0.01"
                max="100"
                step="0.01"
                placeholder="e.g. 100 or 50"
                value={editForm.share_percentage}
                onChange={(e) => {
                  setEditForm((p) => ({ ...p, share_percentage: e.target.value }));
                  setEditErrors((prev) => ({ ...prev, share_percentage: undefined }));
                }}
                aria-invalid={Boolean(editErrors.share_percentage)}
                required
              />
              {editErrors.share_percentage ? (
                <div className="small" style={{ color: "#b91c1c", marginTop: 4 }}>
                  {editErrors.share_percentage}
                </div>
              ) : (
                <div className="small muted" style={{ marginTop: 4 }}>
                  Greater than 0 and up to 100%. Combined shares per policy cannot exceed 100%.
                </div>
              )}
            </div>
            <div className="form-group">
              <label htmlFor="editNomPhone">Phone (optional)</label>
              <input
                id="editNomPhone"
                type="tel"
                inputMode="numeric"
                maxLength={25}
                placeholder="10-digit mobile number (e.g. 9876543210)"
                value={editForm.phone}
                onChange={(e) => {
                  setEditForm((p) => ({ ...p, phone: e.target.value }));
                  setEditErrors((prev) => ({ ...prev, phone: undefined }));
                }}
                aria-invalid={Boolean(editErrors.phone || editPhoneInvalid)}
              />
              {(editErrors.phone || editPhoneInvalid) && (
                <div className="small" style={{ color: "#b91c1c", marginTop: 4 }}>
                  {editErrors.phone || PHONE_ERROR_MESSAGE}
                </div>
              )}
            </div>
            <div className="form-group">
              <label htmlFor="editNomEmail">Email (optional)</label>
              <input
                id="editNomEmail"
                type="email"
                inputMode="email"
                maxLength={255}
                placeholder="name@example.com"
                value={editForm.email}
                onChange={(e) => {
                  setEditForm((p) => ({ ...p, email: e.target.value }));
                  setEditErrors((prev) => ({ ...prev, email: undefined }));
                }}
                aria-invalid={Boolean(editErrors.email || editEmailInvalid)}
              />
              {(editErrors.email || editEmailInvalid) && (
                <div className="small" style={{ color: "#b91c1c", marginTop: 4 }}>
                  {editErrors.email || EMAIL_ERROR_MESSAGE}
                </div>
              )}
            </div>
            <div className="form-group">
              <label htmlFor="editNomClaimantSearch">Link to Registered Claimant (optional)</label>
              <input
                id="editNomClaimantSearch"
                type="search"
                placeholder="Search claimant by name or email..."
                value={editClaimantSearch}
                onChange={(e) => setEditClaimantSearch(e.target.value)}
                style={{ marginBottom: 6 }}
              />
              <select
                id="editNomClaimantSelect"
                value={editForm.user_id}
                onChange={(e) => setEditForm((p) => ({ ...p, user_id: e.target.value }))}
              >
                <option value="">No linked account (unregistered nominee)</option>
                {filteredEditClaimants.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.full_name} — {c.email}
                  </option>
                ))}
              </select>
              {editClaimantSearch.trim() && filteredEditClaimants.length === 0 && (
                <div className="small muted" style={{ marginTop: 4 }}>
                  No registered claimant accounts match &ldquo;{editClaimantSearch.trim()}&rdquo;.
                </div>
              )}
              {selectedEditClaimant && (
                <div className="small muted" style={{ marginTop: 4 }}>
                  Selected: <strong>{selectedEditClaimant.full_name}</strong> (
                  {selectedEditClaimant.email})
                </div>
              )}
            </div>
            <div className="form-group" style={{ justifyContent: "center" }}>
              <label>
                <input
                  type="checkbox"
                  checked={editForm.is_primary}
                  onChange={(e) => setEditForm((p) => ({ ...p, is_primary: e.target.checked }))}
                />{" "}
                Primary Nominee
              </label>
              <div className="small muted" style={{ marginTop: 4 }}>
                {PRIMARY_NOMINEE_HELP}
              </div>
            </div>
          </div>
          <div style={{ marginTop: 16, display: "flex", gap: 8 }}>
            <button type="submit" className="btn primary" disabled={savingEdit}>
              {savingEdit ? "Saving..." : "Save Changes"}
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => {
                setEditingNominee(null);
                setEditErrors({});
                setEditClaimantSearch("");
              }}
              disabled={savingEdit}
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      <section className="panel">
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Policy Number</th>
                <th>Policyholder</th>
                <th>Nominee Name</th>
                <th>Relationship</th>
                <th>Share %</th>
                <th>Primary</th>
                {isStaff && <th>Email</th>}
                {isStaff && <th>Linked User ID</th>}
                <th />
              </tr>
            </thead>
            <tbody>
              {nominees.length === 0 ? (
                <tr>
                  <td colSpan={isStaff ? 9 : 7} className="muted">
                    No nominee records available yet.
                  </td>
                </tr>
              ) : (
                nominees.map((n) => (
                  <tr key={n.id}>
                    <td>{policyMap[n.policy_id]?.policy_number || n.policy_id}</td>
                    <td>{policyMap[n.policy_id]?.policyholder_name || "—"}</td>
                    <td>{n.full_name}</td>
                    <td>{n.relationship_to_insured}</td>
                    <td>{n.share_percentage}%</td>
                    <td>{n.is_primary ? "Yes" : "No"}</td>
                    {isStaff && <td>{n.email || "—"}</td>}
                    {isStaff && <td>{n.user_id ?? "—"}</td>}
                    <td>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <button
                          type="button"
                          className="btn"
                          disabled={savingEdit}
                          onClick={() => {
                            if (!savingEdit) setSelectedNominee(n);
                          }}
                        >
                          View Details
                        </button>
                        {isStaff && (
                          <button
                            type="button"
                            className="btn"
                            disabled={savingEdit}
                            onClick={() => startEditNominee(n)}
                          >
                            Edit
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {selectedNominee && (
        <section className="panel" style={{ marginTop: 16 }}>
          <div className="page-head">
            <h2>Nominee Record Details (Read-Only)</h2>
            <div style={{ display: "flex", gap: 8 }}>
              {isStaff && (
                <button
                  type="button"
                  className="btn primary"
                  disabled={savingEdit}
                  onClick={() => startEditNominee(selectedNominee)}
                >
                  Edit Nominee
                </button>
              )}
              <button
                type="button"
                className="btn"
                onClick={() => setSelectedNominee(null)}
              >
                Close
              </button>
            </div>
          </div>
          <div className="table-wrap">
            <table>
              <tbody>
                <tr>
                  <th>Policy Number</th>
                  <td>
                    {policyMap[selectedNominee.policy_id]?.policy_number ||
                      selectedNominee.policy_id}
                  </td>
                </tr>
                <tr>
                  <th>Policyholder Name</th>
                  <td>
                    {policyMap[selectedNominee.policy_id]?.policyholder_name || "—"}
                  </td>
                </tr>
                <tr>
                  <th>Nominee Name</th>
                  <td>{selectedNominee.full_name}</td>
                </tr>
                <tr>
                  <th>Relationship</th>
                  <td>{selectedNominee.relationship_to_insured}</td>
                </tr>
                <tr>
                  <th>Nominee Share</th>
                  <td>{selectedNominee.share_percentage}%</td>
                </tr>
                <tr>
                  <th>Primary Nominee</th>
                  <td>{selectedNominee.is_primary ? "Yes" : "No"}</td>
                </tr>
                <tr>
                  <th>Registered Phone</th>
                  <td>{selectedNominee.phone || "—"}</td>
                </tr>
                <tr>
                  <th>Email</th>
                  <td>{selectedNominee.email || "—"}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
}

export default Nominees;
