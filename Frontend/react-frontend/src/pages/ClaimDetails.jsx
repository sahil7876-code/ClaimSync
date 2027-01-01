import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { apiDownloadFile, apiFetch } from "../api";
import { useAuth } from "../context/useAuth";
import {
  ROLES,
  canAssignClaims,
  canDecideClaims,
  canRecommendClaims,
  canUpdateClaimStatus,
  isStaff as checkIsStaff,
} from "../permissions";

const TABS = ["Overview", "Documents", "Verification", "Audit History"];

import {
  formatClaimStatus,
  getClaimStatusBadgeClass,
  getDocumentStatusBadgeClass,
} from "../statusLabels";

function ClaimDetails() {
  const { claimId } = useParams();
  const { user } = useAuth();
  const roleCode = user?.roleCode;
  const activeClaimId = claimId || "";

  const [activeTab, setActiveTab] = useState("Overview");
  const [reviewNote, setReviewNote] = useState("");
  const [recommendationAction, setRecommendationAction] = useState("APPROVE");
  const [recommendationNote, setRecommendationNote] = useState("");
  const [statusMessage, setStatusMessage] = useState("");
  const [errorMessage, setErrorMessage] = useState("");
  const [claimData, setClaimData] = useState(null);
  const [officerList, setOfficerList] = useState([]);
  const [verifierList, setVerifierList] = useState([]);
  const [selectedOfficer, setSelectedOfficer] = useState("");
  const [selectedVerifier, setSelectedVerifier] = useState("");
  const [deletingDocId, setDeletingDocId] = useState(null);
  const [replacingDoc, setReplacingDoc] = useState(null);
  const [replacingBusy, setReplacingBusy] = useState(false);

  const isStaff = checkIsStaff(roleCode);
  const canAssign = canAssignClaims(roleCode);
  const canDecide = canDecideClaims(roleCode);
  const canRecommend = canRecommendClaims(roleCode);
  const canChangeStatus = canUpdateClaimStatus(roleCode);
  const isClaimant = roleCode === ROLES.CLAIMANT;

  const loadClaim = useCallback(async () => {
    if (!activeClaimId) return;
    setErrorMessage("");
    try {
      const data = await apiFetch(`/api/claims/${encodeURIComponent(activeClaimId)}`);
      setClaimData(data);
      setSelectedOfficer(data.assigned_officer_id ? String(data.assigned_officer_id) : "");
      setSelectedVerifier(data.assigned_verifier_id ? String(data.assigned_verifier_id) : "");
      if (canAssign) {
        try {
          const [officers, verifiers] = await Promise.all([
            apiFetch("/api/admin/staff?role=CLAIMS_OFFICER"),
            apiFetch("/api/admin/staff?role=VERIFIER"),
          ]);
          setOfficerList(officers);
          setVerifierList(verifiers);
        } catch {
          // Ignore silently if role cannot list staff
        }
      }
    } catch (err) {
      setErrorMessage(err.message);
    }
  }, [activeClaimId, canAssign]);

  useEffect(() => {
    let cancelled = false;
    const timeoutId = window.setTimeout(() => {
      if (!cancelled) {
        loadClaim();
      }
    }, 0);
    return () => {
      cancelled = true;
      window.clearTimeout(timeoutId);
    };
  }, [loadClaim]);

  const claim = claimData
    ? {
        id: claimData.id,
        claimId: claimData.claim_number,
        policyNumber: claimData.policy_number || "—",
        policyholder: claimData.policyholder_name || "—",
        claimType: claimData.claim_type_name || "—",
        submittedDate: claimData.submitted_at ? claimData.submitted_at.slice(0, 10) : "Draft",
        status: claimData.status,
        completeness: `${Number(claimData.completeness_score || 0).toFixed(0)}%`,
        assignedOfficer: claimData.assigned_officer_name || "Unassigned",
        assignedVerifier: claimData.assigned_verifier_name || "Unassigned",
        recommendedAction: claimData.recommended_action || null,
        recommendedBy: claimData.recommended_by_name || null,
        recommendationRemarks: claimData.recommendation_remarks || null,
        amount: claimData.claim_amount,
      }
    : {
        claimId: activeClaimId,
        policyNumber: "—",
        policyholder: "—",
        claimType: "—",
        submittedDate: "—",
        status: "Loading...",
        completeness: "0%",
        assignedOfficer: "Unassigned",
        assignedVerifier: "Unassigned",
        recommendedAction: null,
        recommendedBy: null,
        recommendationRemarks: null,
        amount: "—",
      };

  const documents = claimData?.documents || [];
  const verificationChecks = claimData?.verification_results || [];
  const history = claimData?.status_history || [];
  const isFinalized = ["APPROVED", "REJECTED", "SETTLED"].includes(claim.status);

  async function handleStatusUpdate(newStatus) {
    setErrorMessage("");
    setStatusMessage("");
    try {
      await apiFetch(`/api/claims/${encodeURIComponent(activeClaimId)}/status`, {
        method: "PATCH",
        body: JSON.stringify({
          status: newStatus,
          remarks: reviewNote || null,
          decision_reason: reviewNote || null,
        }),
      });
      setStatusMessage(`Claim status updated to ${newStatus}.`);
      setReviewNote("");
      await loadClaim();
    } catch (err) {
      setErrorMessage(err.message);
    }
  }

  async function handleAssignStaff() {
    setErrorMessage("");
    setStatusMessage("");
    try {
      await apiFetch(`/api/admin/claims/${encodeURIComponent(activeClaimId)}/assign`, {
        method: "PATCH",
        body: JSON.stringify({
          assigned_officer_id: selectedOfficer ? Number(selectedOfficer) : null,
          assigned_verifier_id: selectedVerifier ? Number(selectedVerifier) : null,
          remarks: reviewNote || null,
        }),
      });
      setStatusMessage("Claim assignments updated.");
      await loadClaim();
    } catch (err) {
      setErrorMessage(err.message);
    }
  }

  async function handleSubmitRecommendation(e) {
    e.preventDefault();
    setErrorMessage("");
    setStatusMessage("");
    try {
      await apiFetch(`/api/claims/${encodeURIComponent(activeClaimId)}/recommend`, {
        method: "POST",
        body: JSON.stringify({
          recommended_action: recommendationAction,
          remarks: recommendationNote || null,
        }),
      });
      setStatusMessage(`Recommendation submitted (${recommendationAction}). Final decision requires ADMIN or SUPER_ADMIN.`);
      setRecommendationNote("");
      await loadClaim();
    } catch (err) {
      setErrorMessage(err.message);
    }
  }

  async function handleMarkReviewed(resultId) {
    setErrorMessage("");
    try {
      await apiFetch(`/api/verification/results/${resultId}/review`, {
        method: "PATCH",
        body: JSON.stringify({ reviewer_notes: reviewNote || null }),
      });
      setReviewNote("");
      await loadClaim();
    } catch (err) {
      setErrorMessage(err.message);
    }
  }

  async function handleSubmitDraft() {
    if (!claimData?.id) return;
    setErrorMessage("");
    setStatusMessage("");
    try {
      await apiFetch(`/api/claims/${claimData.id}/submit`, { method: "POST" });
      setStatusMessage("Draft claim submitted for review.");
      await loadClaim();
    } catch (err) {
      setErrorMessage(err.message);
    }
  }

  async function handleRunVerification() {
    setErrorMessage("");
    setStatusMessage("");
    try {
      const res = await apiFetch("/api/verification/run", {
        method: "POST",
        body: JSON.stringify({ claim_id: activeClaimId }),
      });
      setStatusMessage(
        `Verification completed (${res.checks_count} checks). Human review required for final decision.`
      );
      await loadClaim();
    } catch (err) {
      setErrorMessage(err.message);
    }
  }

  async function handleDeleteClaimDoc(doc) {
    if (deletingDocId || replacingBusy) return;
    const confirmed = window.confirm(
      isStaff
        ? `Delete "${doc.original_filename}" from ${claim.claimId}?\n\nThis action is recorded in the audit log and allows you to upload a corrected replacement.`
        : `Delete "${doc.original_filename}" from ${claim.claimId}?\n\nYou can upload a corrected copy afterwards.`
    );
    if (!confirmed) return;
    setErrorMessage("");
    setStatusMessage("");
    setDeletingDocId(doc.id);
    try {
      await apiFetch(`/api/documents/${doc.id}`, { method: "DELETE" });
      if (replacingDoc?.id === doc.id) setReplacingDoc(null);
      setStatusMessage(
        isStaff
          ? `Deleted "${doc.original_filename}". Recorded in audit log.`
          : `Removed "${doc.original_filename}". You can now upload a corrected copy.`
      );
      await loadClaim();
    } catch (err) {
      setErrorMessage(err.message);
    } finally {
      setDeletingDocId(null);
    }
  }

  async function handleReplaceClaimDocFile(e) {
    const file = (e.target.files || [])[0];
    e.target.value = "";
    if (!file || !replacingDoc || replacingBusy) return;
    const target = replacingDoc;
    setErrorMessage("");
    setStatusMessage("");
    setReplacingBusy(true);
    try {
      const formData = new FormData();
      formData.append("file", file);
      const res = await apiFetch(`/api/documents/${target.id}/replace`, {
        method: "POST",
        body: formData,
      });
      setReplacingDoc(null);
      if (isStaff) {
        setStatusMessage(
          `Replaced "${target.original_filename}" with "${res.document?.original_filename || file.name}".` +
            (res?.claim_match?.match_status === "MISMATCH"
              ? " WARNING: DOCUMENT-TO-CLAIM MISMATCH detected — human review required."
              : "")
        );
      } else {
        setStatusMessage(
          `Replaced "${target.original_filename}" with "${res.document?.original_filename || file.name}". ${
            res?.status_message || "Your updated document has been received and is under review."
          }`
        );
      }
      await loadClaim();
    } catch (err) {
      setErrorMessage(err.message);
    } finally {
      setReplacingBusy(false);
    }
  }

  const visibleTabs = isClaimant
    ? TABS.filter((t) => t !== "Verification")
    : TABS;

  return (
    <>
      <div className="page-head">
        <div>
          <div className="crumb">
            {isClaimant ? "CLAIMANT PORTAL / MY CLAIM" : "CLAIMS OPERATIONS / CLAIM DETAILS"}
          </div>
          <h1>{claim.claimId}</h1>
          <p className="sub">
            {isClaimant
              ? "View your claim summary, upload or replace documents, and follow updates."
              : "Decision-support view. Final APPROVED / REJECTED / SETTLED decisions remain strictly with ADMIN and SUPER_ADMIN."}
          </p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <Link className="btn" to="/claims">
            Back to Claims
          </Link>
          <Link className="btn" to="/documents">
            Documents
          </Link>
        </div>
      </div>

      {errorMessage && (
        <div className="notice" style={{ marginBottom: 16 }}>
          {errorMessage}
        </div>
      )}
      {statusMessage && (
        <div className="notice info" style={{ marginBottom: 16 }}>
          {statusMessage}
        </div>
      )}

      <div className="tabs" style={{ marginBottom: 16 }}>
        {visibleTabs.map((tab) => (
          <button
            key={tab}
            type="button"
            className={`tab ${activeTab === tab ? "active" : ""}`}
            onClick={() => setActiveTab(tab)}
          >
            {tab}
          </button>
        ))}
      </div>

      {activeTab === "Overview" && (
        <div className="grid two-col">
          <section className="panel">
            <h2>Claim Summary</h2>
            <div className="table-wrap">
              <table>
                <tbody>
                  <tr>
                    <th>Claim ID</th>
                    <td>{claim.claimId}</td>
                  </tr>
                  <tr>
                    <th>Policy Number</th>
                    <td>{claim.policyNumber}</td>
                  </tr>
                  <tr>
                    <th>Policyholder</th>
                    <td>{claim.policyholder}</td>
                  </tr>
                  <tr>
                    <th>Claim Type</th>
                    <td>{claim.claimType}</td>
                  </tr>
                  <tr>
                    <th>Claim Amount</th>
                    <td>{claim.amount}</td>
                  </tr>
                  <tr>
                    <th>Submitted</th>
                    <td>{claim.submittedDate}</td>
                  </tr>
                  {isStaff && (
                    <>
                      <tr>
                        <th>Assigned Officer</th>
                        <td>{claim.assignedOfficer}</td>
                      </tr>
                      <tr>
                        <th>Assigned Verifier</th>
                        <td>{claim.assignedVerifier}</td>
                      </tr>
                    </>
                  )}
                  <tr>
                    <th>{isClaimant ? "Documents" : "Completeness"}</th>
                    <td>{claim.completeness}</td>
                  </tr>
                  <tr>
                    <th>Status</th>
                    <td>
                      <span className={getClaimStatusBadgeClass(claim.status)}>
                        {formatClaimStatus(claim.status, { friendly: isClaimant })}
                      </span>
                    </td>
                  </tr>
                  {isStaff && claim.recommendedAction && (
                    <tr>
                      <th>Officer Recommendation</th>
                      <td>
                        <span className="badge">{claim.recommendedAction}</span>{" "}
                        {claim.recommendedBy ? `by ${claim.recommendedBy}` : ""}
                        {claim.recommendationRemarks ? ` — ${claim.recommendationRemarks}` : ""}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            {claim.status === "DRAFT" && (isClaimant || canDecide) && (
              <div style={{ marginTop: 12 }}>
                <button type="button" className="btn primary" onClick={handleSubmitDraft}>
                  Submit Draft Claim
                </button>
              </div>
            )}
          </section>

          <section className="panel">
            <h2>{isClaimant ? "Claim Progress" : "Review & Workflow Actions"}</h2>

            {canAssign && (
              <div className="form-group" style={{ marginBottom: 12 }}>
                <label>Assign Officer &amp; Verifier</label>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <select
                    className="select"
                    value={selectedOfficer}
                    onChange={(e) => setSelectedOfficer(e.target.value)}
                    aria-label="Assign Claims Officer"
                  >
                    <option value="">Officer: Unassigned</option>
                    {officerList.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.full_name} (CLAIMS_OFFICER)
                      </option>
                    ))}
                  </select>
                  <select
                    className="select"
                    value={selectedVerifier}
                    onChange={(e) => setSelectedVerifier(e.target.value)}
                    aria-label="Assign Verifier"
                  >
                    <option value="">Verifier: Unassigned</option>
                    {verifierList.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.full_name} (VERIFIER)
                      </option>
                    ))}
                  </select>
                  <button type="button" className="btn" onClick={handleAssignStaff}>
                    Save Assignments
                  </button>
                </div>
              </div>
            )}

            {isStaff && (
              <div className="form-group">
                <label htmlFor="reviewNote">Internal Note / Decision Reason</label>
                <textarea
                  id="reviewNote"
                  rows={3}
                  placeholder="Add verification notes or decision reason..."
                  value={reviewNote}
                  onChange={(e) => setReviewNote(e.target.value)}
                />
              </div>
            )}

            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
              {canChangeStatus && !isFinalized && (
                <>
                  <button
                    type="button"
                    className="btn primary"
                    onClick={() => handleStatusUpdate("UNDER_REVIEW")}
                  >
                    Mark Under Review
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => handleStatusUpdate("PENDING_DOCUMENTS")}
                  >
                    Request Documents
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => handleStatusUpdate("ADDITIONAL_INFO_REQUIRED")}
                  >
                    Request Info
                  </button>
                </>
              )}
              {isStaff && !isFinalized && (
                <button type="button" className="btn" onClick={handleRunVerification}>
                  Run Verification
                </button>
              )}
              {canDecide && !isFinalized && (
                <>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => handleStatusUpdate("APPROVED")}
                  >
                    Approve (Final)
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => handleStatusUpdate("REJECTED")}
                  >
                    Reject (Final)
                  </button>
                </>
              )}
              {canDecide && claim.status === "APPROVED" && (
                <button
                  type="button"
                  className="btn primary"
                  onClick={() => handleStatusUpdate("SETTLED")}
                >
                  Mark Settled
                </button>
              )}
            </div>

            {canRecommend && !isFinalized && claim.status !== "DRAFT" && (
              <form
                onSubmit={handleSubmitRecommendation}
                style={{ marginTop: 16, paddingTop: 12, borderTop: "1px solid #e2e8f0" }}
              >
                <h3>Submit Officer Recommendation</h3>
                <div className="form-grid">
                  <div className="form-group">
                    <label htmlFor="recAction">Recommended Action</label>
                    <select
                      id="recAction"
                      value={recommendationAction}
                      onChange={(e) => setRecommendationAction(e.target.value)}
                    >
                      <option value="APPROVE">APPROVE</option>
                      <option value="REJECT">REJECT</option>
                      <option value="REQUEST_DOCUMENTS">REQUEST_DOCUMENTS</option>
                      <option value="ESCALATE">ESCALATE</option>
                    </select>
                  </div>
                  <div className="form-group full">
                    <label htmlFor="recRemarks">Recommendation Remarks</label>
                    <textarea
                      id="recRemarks"
                      rows={2}
                      value={recommendationNote}
                      onChange={(e) => setRecommendationNote(e.target.value)}
                      placeholder="Summarize rationale for ADMIN / SUPER_ADMIN review..."
                    />
                  </div>
                </div>
                <button type="submit" className="btn primary" style={{ marginTop: 8 }}>
                  Submit Recommendation
                </button>
              </form>
            )}

            {isClaimant && (
              <p className="small muted">
                Status updates and final decisions are performed by authorized administrators.
              </p>
            )}
            {roleCode === ROLES.VERIFIER && (
              <p className="small muted" style={{ marginTop: 10 }}>
                As a Verifier, inspect documents and mark checks reviewed in the Verification tab.
                Claim status changes and final decisions are restricted to authorized personnel.
              </p>
            )}
          </section>
        </div>
      )}

      {activeTab === "Documents" && (
        <section className="panel">
          <div className="page-head">
            <h2>Uploaded Documents</h2>
            <Link className="btn" to="/documents">
              Open Document Manager
            </Link>
          </div>
          {replacingDoc && (
            <div
              className="notice info"
              style={{
                marginBottom: 12,
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                gap: 8,
                flexWrap: "wrap",
              }}
            >
              <span>
                <strong>Replacing:</strong> {replacingDoc.original_filename} (
                {replacingDoc.document_type_name || "Unknown"})
              </span>
              <div style={{ display: "flex", gap: 8 }}>
                <label className="btn primary" style={{ cursor: replacingBusy ? "wait" : "pointer" }}>
                  {replacingBusy ? "Replacing..." : "Choose File"}
                  <input
                    type="file"
                    accept=".pdf,.jpg,.jpeg,.png"
                    disabled={replacingBusy}
                    onChange={handleReplaceClaimDocFile}
                    style={{ display: "none" }}
                  />
                </label>
                <button
                  type="button"
                  className="btn"
                  disabled={replacingBusy}
                  onClick={() => setReplacingDoc(null)}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Document</th>
                  <th>{isStaff ? "Type" : "Document Type"}</th>
                  {isStaff && (
                    <>
                      <th>OCR / Cls / Match</th>
                      <th>OCR Status</th>
                      <th>Flags</th>
                    </>
                  )}
                  {!isStaff && <th>Status</th>}
                  <th />
                </tr>
              </thead>
              <tbody>
                {documents.length === 0 ? (
                  <tr>
                    <td colSpan={isStaff ? 6 : 4} className="muted">
                      No documents uploaded for this claim yet.
                    </td>
                  </tr>
                ) : (
                  documents.map((doc) => (
                    <tr key={doc.id}>
                      <td>{doc.original_filename}</td>
                      <td>{doc.document_type_name || "Unknown"}</td>
                      {isStaff ? (
                        <>
                          <td>
                            {doc.ocr_confidence ?? "—"}% / {doc.classification_confidence ?? "—"}% /{" "}
                            <strong
                              style={{
                                color:
                                  doc.claim_match?.match_status === "MISMATCH"
                                    ? "#b91c1c"
                                    : "inherit",
                              }}
                            >
                              {doc.claim_match ? `${doc.claim_match.claim_match_score}%` : "—"}
                            </strong>
                          </td>
                          <td>{doc.ocr_status}</td>
                          <td>
                            {[
                              doc.claim_match?.match_status === "MISMATCH"
                                ? "DOCUMENT-TO-CLAIM MISMATCH"
                                : null,
                              doc.is_duplicate ? "Duplicate" : null,
                              doc.is_suspicious ? "Suspicious" : null,
                            ]
                              .filter(Boolean)
                              .join(", ") || "None"}
                          </td>
                        </>
                      ) : (
                        <td>
                          <span
                            className={getDocumentStatusBadgeClass(
                              doc.display_status || "Under Review"
                            )}
                          >
                            {doc.display_status || "Under Review"}
                          </span>
                          {doc.display_status === "Needs Attention" && doc.status_message && (
                            <div
                              className="small"
                              style={{ color: "#92400e", marginTop: 4, maxWidth: 320 }}
                            >
                              {doc.status_message}
                            </div>
                          )}
                        </td>
                      )}
                      <td>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className="btn"
                            onClick={() =>
                              apiDownloadFile(
                                `/api/documents/${doc.id}/download`,
                                doc.original_filename
                              ).catch((err) => setErrorMessage(err.message))
                            }
                          >
                            Download
                          </button>
                          {doc.can_delete && (
                            <>
                              <button
                                type="button"
                                className="btn"
                                disabled={replacingBusy || deletingDocId === doc.id}
                                onClick={() => setReplacingDoc(doc)}
                              >
                                Replace
                              </button>
                              <button
                                type="button"
                                className="btn"
                                disabled={deletingDocId === doc.id || replacingBusy}
                                onClick={() => handleDeleteClaimDoc(doc)}
                                style={{ color: "#b91c1c" }}
                              >
                                {deletingDocId === doc.id ? "Deleting..." : "Delete"}
                              </button>
                            </>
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
      )}

      {!isClaimant && activeTab === "Verification" && (
        <section className="panel">
          <h2>AI &amp; Field Verification (Decision-Support Only)</h2>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Check</th>
                  <th>Expected</th>
                  <th>Actual</th>
                  <th>Scores (OCR / Cls / Sim / Ver)</th>
                  <th>Outcome</th>
                  <th>Review</th>
                </tr>
              </thead>
              <tbody>
                {verificationChecks.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="muted">
                      No verification results available yet.
                    </td>
                  </tr>
                ) : (
                  verificationChecks.map((row) => (
                    <tr key={row.id}>
                      <td>{row.check_name}</td>
                      <td>{row.expected_value || "—"}</td>
                      <td>{row.extracted_value || "—"}</td>
                      <td>
                        {row.ocr_confidence ?? "—"} / {row.classification_confidence ?? "—"} /{" "}
                        {row.similarity_score ?? "—"} / {row.verification_confidence ?? "—"}
                      </td>
                      <td>{row.verification_status}</td>
                      <td>
                        {row.is_human_reviewed ? (
                          <span className="badge blue">
                            Reviewed{row.reviewer_notes ? `: ${row.reviewer_notes}` : ""}
                          </span>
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
      )}

      {activeTab === "Audit History" && (
        <section className="panel">
          <h2>Status &amp; Review History</h2>
          {history.length === 0 ? (
            <p className="small muted">No audit entries recorded yet.</p>
          ) : (
            history.map((entry) => (
              <div className="line-item" key={entry.id}>
                <span className="dot" />
                <div>
                  <strong>
                    {entry.action} {!isClaimant && entry.is_ai_note ? "(AI Note)" : ""}
                  </strong>
                  <div className="small muted">
                    {entry.changed_by_name}
                    {entry.actor_role ? ` · ${entry.actor_role}` : ""} ·{" "}
                    {entry.created_at?.slice(0, 19).replace("T", " ")}
                    {entry.remarks ? ` — ${entry.remarks}` : ""}
                  </div>
                </div>
              </div>
            ))
          )}
        </section>
      )}
    </>
  );
}

export default ClaimDetails;
