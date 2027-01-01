import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { apiFetch } from "../api";

const EMPTY_FORM = {
  link_type: "POLICYHOLDER",
  policy_number: "",
  policyholder_name: "",
  date_of_birth: "",
  phone: "",
  nominee_name: "",
  nominee_phone: "",
  nominee_date_of_birth: "",
};

function RegisterPolicy() {
  const [form, setForm] = useState(EMPTY_FORM);
  const [lookupLoading, setLookupLoading] = useState(false);
  const [lookupResult, setLookupResult] = useState(null);
  const [lookupError, setLookupError] = useState("");
  const lastLookedUpRef = useRef("");
  const lookupReqIdRef = useRef(0);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [linkedResult, setLinkedResult] = useState(null);

  function clearLookupState() {
    lookupReqIdRef.current += 1;
    lastLookedUpRef.current = "";
    setLookupLoading(false);
    setLookupResult(null);
    setLookupError("");
  }

  function handlePolicyNumberChange(value) {
    setForm((p) => ({ ...p, policy_number: value }));
    clearLookupState();
    setError("");
    setSuccess("");
    setLinkedResult(null);
  }

  function handleLinkTypeChange(nextType) {
    setForm((p) => ({
      ...p,
      link_type: nextType,
      ...(nextType === "POLICYHOLDER"
        ? {
            nominee_name: "",
            nominee_phone: "",
            nominee_date_of_birth: "",
          }
        : {}),
    }));
    setError("");
    setSuccess("");
    setLinkedResult(null);
  }

  async function performPolicyLookup(rawNumber, { force = false } = {}) {
    const normalized = (rawNumber || "").trim();
    if (!normalized) {
      clearLookupState();
      return;
    }
    if (normalized.length < 3) {
      lookupReqIdRef.current += 1;
      lastLookedUpRef.current = "";
      setLookupLoading(false);
      setLookupResult(null);
      setLookupError("Enter a valid policy number (at least 3 characters).");
      return;
    }
    if (!force && normalized.toLowerCase() === lastLookedUpRef.current.toLowerCase()) {
      return;
    }

    const reqId = ++lookupReqIdRef.current;
    lastLookedUpRef.current = normalized;
    setLookupLoading(true);
    setLookupResult(null);
    setLookupError("");
    try {
      const data = await apiFetch(
        `/api/policies/lookup?policy_number=${encodeURIComponent(normalized)}`
      );
      if (reqId !== lookupReqIdRef.current) return;
      setLookupResult(data);
    } catch (err) {
      if (reqId !== lookupReqIdRef.current) return;
      setLookupResult(null);
      setLookupError(err.message);
    } finally {
      if (reqId === lookupReqIdRef.current) {
        setLookupLoading(false);
      }
    }
  }

  const isFormValid =
    form.policy_number.trim().length >= 3 &&
    form.policyholder_name.trim().length >= 2 &&
    Boolean(form.date_of_birth) &&
    form.phone.trim().length >= 7 &&
    (form.link_type !== "NOMINEE" || form.nominee_name.trim().length >= 2);

  async function handleSubmit(e) {
    e.preventDefault();
    if (!isFormValid) return;
    setError("");
    setSuccess("");
    setLinkedResult(null);
    setSubmitting(true);
    try {
      const res = await apiFetch("/api/policies/link", {
        method: "POST",
        body: JSON.stringify({
          link_type: form.link_type,
          policy_number: form.policy_number.trim(),
          policyholder_name: form.policyholder_name.trim(),
          date_of_birth: form.date_of_birth,
          phone: form.phone.trim(),
          ...(form.link_type === "NOMINEE"
            ? {
                nominee_name: form.nominee_name.trim() || null,
                nominee_phone: form.nominee_phone.trim() || null,
                nominee_date_of_birth: form.nominee_date_of_birth || null,
              }
            : {}),
        }),
      });
      setSuccess(res.message);
      setLinkedResult(res);
      clearLookupState();
      setForm((prev) => ({
        ...EMPTY_FORM,
        link_type: prev.link_type,
      }));
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <>
      <div className="page-head">
        <div>
          <div className="crumb">CLAIMANT PORTAL / REGISTER POLICY</div>
          <h1>Register / Link Existing Policy</h1>
          <p className="sub">
            Verify your identity details against an existing life insurance policy in
            ClaimSync to link it as Policyholder or Registered Nominee.
          </p>
        </div>
        <Link className="btn" to="/policies">
          View My Policies
        </Link>
      </div>

      {error && (
        <div className="notice" style={{ marginBottom: 16 }}>
          {error}
        </div>
      )}
      {success && (
        <div className="notice info" style={{ marginBottom: 16 }}>
          {success}{" "}
          <Link to="/policies" style={{ color: "#2563eb", marginLeft: 8 }}>
            My Policies
          </Link>{" "}
          ·{" "}
          <Link to="/nominees" style={{ color: "#2563eb" }}>
            My Nominees
          </Link>{" "}
          ·{" "}
          <Link to="/claims/new" style={{ color: "#2563eb" }}>
            Register Claim
          </Link>
        </div>
      )}

      <form className="panel" onSubmit={handleSubmit}>
        <h2>Verify Policy Details</h2>
        <p className="small muted" style={{ marginBottom: 16 }}>
          All policy identity fields must match PostgreSQL records before linking. Claimants
          cannot create arbitrary policies or modify policyholder ownership.
        </p>

        <div className="form-grid">
          <div className="form-group full">
            <label htmlFor="linkType">Link Relationship</label>
            <select
              id="linkType"
              value={form.link_type}
              onChange={(e) => handleLinkTypeChange(e.target.value)}
            >
              <option value="POLICYHOLDER">Policyholder (policy owner)</option>
              <option value="NOMINEE">Registered Nominee (beneficiary)</option>
            </select>
          </div>
          <div className="form-group full">
            <label htmlFor="linkPolicyNumber">Policy Number</label>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <input
                id="linkPolicyNumber"
                placeholder="e.g. LIC-DEMO-2026-001"
                value={form.policy_number}
                onChange={(e) => handlePolicyNumberChange(e.target.value)}
                onBlur={() => performPolicyLookup(form.policy_number)}
                style={{ flex: 1 }}
                required
              />
              <button
                type="button"
                className="btn"
                disabled={lookupLoading || !form.policy_number.trim()}
                onClick={() => performPolicyLookup(form.policy_number, { force: true })}
              >
                {lookupLoading ? "Looking up..." : "Look Up"}
              </button>
            </div>
            {lookupLoading && (
              <div className="small muted" style={{ marginTop: 6 }}>
                Looking up policy details...
              </div>
            )}
            {lookupError && !lookupLoading && (
              <div className="small" style={{ color: "#b91c1c", marginTop: 6 }}>
                {lookupError}
              </div>
            )}
            {lookupResult && !lookupLoading && (
              <div
                className="notice info"
                style={{ marginTop: 10, padding: "10px 14px" }}
                aria-live="polite"
              >
                <div style={{ fontWeight: 600, marginBottom: 4 }}>
                  Policy found: {lookupResult.policy_number}
                </div>
                <div className="small">
                  <strong>Plan:</strong> {lookupResult.plan_name} ({lookupResult.policy_type}) ·{" "}
                  <strong>Status:</strong> {lookupResult.status}
                </div>
                <div className="small">
                  <strong>Policyholder (masked):</strong>{" "}
                  {lookupResult.policyholder_name_masked || "—"} ·{" "}
                  <strong>Registered Mobile (masked):</strong> {lookupResult.phone_masked || "—"}
                </div>
                <div className="small muted" style={{ marginTop: 4 }}>
                  For your security, please enter the full identity details below to verify and
                  link this policy.
                </div>
              </div>
            )}
          </div>
          <div className="form-group">
            <label htmlFor="linkHolderName">Policyholder Name</label>
            <input
              id="linkHolderName"
              placeholder="Full name as on policy"
              value={form.policyholder_name}
              onChange={(e) => setForm((p) => ({ ...p, policyholder_name: e.target.value }))}
              required
            />
          </div>
          <div className="form-group">
            <label htmlFor="linkDob">Policyholder Date of Birth</label>
            <input
              id="linkDob"
              type="date"
              value={form.date_of_birth}
              onChange={(e) => setForm((p) => ({ ...p, date_of_birth: e.target.value }))}
              required
            />
          </div>
          <div className="form-group">
            <label htmlFor="linkPhone">Policyholder Registered Mobile Number</label>
            <input
              id="linkPhone"
              placeholder="e.g. 9000000101"
              value={form.phone}
              onChange={(e) => setForm((p) => ({ ...p, phone: e.target.value }))}
              required
            />
          </div>

          {form.link_type === "NOMINEE" && (
            <>
              <div className="form-group">
                <label htmlFor="linkNomineeName">Your Registered Nominee Name</label>
                <input
                  id="linkNomineeName"
                  placeholder="Full name on nominee record"
                  value={form.nominee_name}
                  onChange={(e) => setForm((p) => ({ ...p, nominee_name: e.target.value }))}
                  required
                />
              </div>
              <div className="form-group">
                <label htmlFor="linkNomineePhone">Nominee Mobile (if on record)</label>
                <input
                  id="linkNomineePhone"
                  placeholder="Optional for disambiguation"
                  value={form.nominee_phone}
                  onChange={(e) => setForm((p) => ({ ...p, nominee_phone: e.target.value }))}
                />
              </div>
              <div className="form-group">
                <label htmlFor="linkNomineeDob">Nominee Date of Birth (optional)</label>
                <input
                  id="linkNomineeDob"
                  type="date"
                  value={form.nominee_date_of_birth}
                  onChange={(e) =>
                    setForm((p) => ({ ...p, nominee_date_of_birth: e.target.value }))
                  }
                />
              </div>
            </>
          )}
        </div>

        <div style={{ marginTop: 16, display: "flex", gap: 8 }}>
          <button
            type="submit"
            className="btn primary"
            disabled={submitting || !isFormValid}
          >
            {submitting ? "Verifying..." : "Verify & Link Policy"}
          </button>
          <Link className="btn" to="/policies">
            Cancel
          </Link>
        </div>
      </form>

      {linkedResult?.policy && (
        <section className="panel" style={{ marginTop: 16 }}>
          <h2>Linked Policy Summary</h2>
          <div className="table-wrap">
            <table>
              <tbody>
                <tr>
                  <th>Verified Relationship</th>
                  <td>
                    <span className="badge blue">
                      {linkedResult.relationship === "NOMINEE"
                        ? "Registered Nominee"
                        : "Policyholder"}
                    </span>
                  </td>
                </tr>
                <tr>
                  <th>Policy Number</th>
                  <td>{linkedResult.policy.policy_number}</td>
                </tr>
                <tr>
                  <th>Plan Name</th>
                  <td>{linkedResult.policy.plan_name}</td>
                </tr>
                <tr>
                  <th>Policyholder</th>
                  <td>{linkedResult.policy.policyholder_name}</td>
                </tr>
                <tr>
                  <th>Sum Assured</th>
                  <td>{linkedResult.policy.sum_assured}</td>
                </tr>
                <tr>
                  <th>Status</th>
                  <td>{linkedResult.policy.status}</td>
                </tr>
                {linkedResult.nominee && (
                  <>
                    <tr>
                      <th>Linked Nominee</th>
                      <td>
                        {linkedResult.nominee.full_name} (
                        {linkedResult.nominee.relationship_to_insured})
                      </td>
                    </tr>
                    <tr>
                      <th>Nominee Share</th>
                      <td>{linkedResult.nominee.share_percentage}%</td>
                    </tr>
                  </>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
}

export default RegisterPolicy;
