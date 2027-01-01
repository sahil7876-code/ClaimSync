import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { apiFetch } from "../api";

function Verification() {
  const [assignedClaims, setAssignedClaims] = useState([]);
  const [claimId, setClaimId] = useState("");
  const [statusMessage, setStatusMessage] = useState("");
  const [error, setError] = useState("");
  const [checks, setChecks] = useState([]);
  const [running, setRunning] = useState(false);

  useEffect(() => {
    let active = true;
    apiFetch("/api/claims")
      .then((rows) => {
        if (!active || !Array.isArray(rows)) return;
        setAssignedClaims(rows);
        if (rows.length > 0) {
          setClaimId((prev) => prev || rows[0].claim_number);
        }
      })
      .catch(() => {
        // Non-blocking
      });
    return () => {
      active = false;
    };
  }, []);

  async function handleRunCheck() {
    setError("");
    setStatusMessage("");
    if (!claimId.trim()) {
      setError("Select or enter a Claim ID first to run verification.");
      return;
    }
    setRunning(true);
    try {
      const res = await apiFetch("/api/verification/run", {
        method: "POST",
        body: JSON.stringify({ claim_id: claimId.trim() }),
      });
      setChecks(res.results || []);
      setStatusMessage(
        `Executed ${res.checks_count} decision-support check(s) for ${res.claim_number}. ` +
          (res.note || "")
      );
    } catch (err) {
      setError(err.message);
    } finally {
      setRunning(false);
    }
  }

  async function handleLoadExisting() {
    setError("");
    setStatusMessage("");
    if (!claimId.trim()) return;
    try {
      const rows = await apiFetch(`/api/verification/${encodeURIComponent(claimId.trim())}`);
      setChecks(rows || []);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleMarkReviewed(resultId) {
    setError("");
    try {
      const updated = await apiFetch(`/api/verification/results/${resultId}/review`, {
        method: "PATCH",
        body: JSON.stringify({}),
      });
      setChecks((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
      setStatusMessage(`Marked check "${updated.check_name}" as reviewed.`);
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <>
      <div className="page-head">
        <div>
          <div className="crumb">VERIFICATION DESK</div>
          <h1>AI &amp; Field Verification</h1>
          <p className="sub">
            Assigned verification tasks only. Verification results are decision-support only;
            final claim decisions require ADMIN or SUPER_ADMIN.
          </p>
        </div>
        <Link className="btn" to="/documents">
          Documents
        </Link>
      </div>

      {error && (
        <div className="notice" style={{ marginBottom: 16 }}>
          {error}
        </div>
      )}
      {statusMessage && (
        <div className="notice info" style={{ marginBottom: 16 }}>
          {statusMessage}
        </div>
      )}

      <div className="toolbar">
        <select
          className="select"
          value={claimId}
          onChange={(e) => setClaimId(e.target.value)}
        >
          <option value="">Select assigned claim...</option>
          {assignedClaims.map((c) => (
            <option key={c.id} value={c.claim_number}>
              {c.claim_number} — {c.policyholder_name || c.policy_number} ({c.status})
            </option>
          ))}
        </select>
        <input
          className="field"
          placeholder="Or enter Claim ID..."
          value={claimId}
          onChange={(e) => setClaimId(e.target.value)}
        />
        <button type="button" className="btn" onClick={handleLoadExisting}>
          Load Checks
        </button>
        <button
          type="button"
          className="btn primary"
          disabled={running}
          onClick={handleRunCheck}
        >
          {running ? "Running..." : "Run Verification"}
        </button>
      </div>

      <section className="panel">
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Field / Check</th>
                <th>Policy / Registry</th>
                <th>Extracted (OCR)</th>
                <th>OCR / Cls / Sim / Ver</th>
                <th>Outcome</th>
                <th>Review</th>
              </tr>
            </thead>
            <tbody>
              {checks.length === 0 ? (
                <tr>
                  <td colSpan={6} className="muted">
                    No verification results loaded yet.
                  </td>
                </tr>
              ) : (
                checks.map((row) => (
                  <tr
                    key={row.id}
                    style={
                      row.check_category === "claim_match" &&
                      row.verification_status === "MISMATCH"
                        ? { background: "#fef2f2" }
                        : undefined
                    }
                  >
                    <td>
                      {row.check_name}
                      {row.check_category === "claim_match" &&
                        row.verification_status === "MISMATCH" && (
                          <div
                            className="small"
                            style={{ color: "#b91c1c", fontWeight: 700, marginTop: 2 }}
                          >
                            DOCUMENT-TO-CLAIM MISMATCH
                          </div>
                        )}
                      {row.explanation && (
                        <div className="small muted" style={{ marginTop: 2 }}>
                          {row.explanation}
                        </div>
                      )}
                    </td>
                    <td>{row.expected_value || "—"}</td>
                    <td>{row.extracted_value || "—"}</td>
                    <td>
                      {row.ocr_confidence ?? "—"} / {row.classification_confidence ?? "—"} /{" "}
                      {row.similarity_score ?? "—"} / {row.verification_confidence ?? "—"}
                    </td>
                    <td>
                      <span
                        className={
                          row.verification_status === "MATCH"
                            ? "badge blue"
                            : row.verification_status === "MISMATCH"
                              ? "badge"
                              : "badge"
                        }
                        style={
                          row.verification_status === "MISMATCH"
                            ? { background: "#fee2e2", color: "#991b1b" }
                            : undefined
                        }
                      >
                        {row.verification_status}
                      </span>
                    </td>
                    <td>
                      {row.is_human_reviewed ? (
                        <span className="badge blue">Reviewed</span>
                      ) : (
                        <button
                          type="button"
                          className="btn"
                          onClick={() => handleMarkReviewed(row.id)}
                        >
                          Mark Reviewed
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

export default Verification;
