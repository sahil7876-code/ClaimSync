import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { apiDownloadFile, apiFetch } from "../api";
import { useAuth } from "../context/useAuth";
import { canUploadDocuments, isStaff as checkIsStaff } from "../permissions";
import { getDocumentStatusBadgeClass } from "../statusLabels";

function formatOcrBadge(status) {
  if (status === "COMPLETED") return "COMPLETED";
  if (status === "FAILED") return "FAILED";
  if (status === "UNREADABLE") return "UNREADABLE";
  return "PENDING REVIEW";
}

function Documents() {
  const { user } = useAuth();
  const isStaff = checkIsStaff(user?.roleCode);
  const canUpload = canUploadDocuments(user?.roleCode);

  const [claimFilter, setClaimFilter] = useState("");
  const [uploadClaimId, setUploadClaimId] = useState("");
  const [uploadDocTypeCode, setUploadDocTypeCode] = useState("");
  const [typeFilter, setTypeFilter] = useState("All document types");
  const [accessibleClaims, setAccessibleClaims] = useState([]);
  const [documentTypes, setDocumentTypes] = useState([]);
  const [documents, setDocuments] = useState([]);
  const [selectedDocDetail, setSelectedDocDetail] = useState(null);
  const [inspectingDocId, setInspectingDocId] = useState(null);
  const [inspectError, setInspectError] = useState("");
  const inspectRequestIdRef = useRef(0);
  const detailPanelRef = useRef(null);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [uploading, setUploading] = useState(false);
  const [retryingOcr, setRetryingOcr] = useState(false);
  const [deletingDocId, setDeletingDocId] = useState(null);
  const [replacingDoc, setReplacingDoc] = useState(null);
  const [replacingBusy, setReplacingBusy] = useState(false);
  const [lastMismatchAlert, setLastMismatchAlert] = useState(null);

  const loadDocuments = useCallback(async () => {
    try {
      const [rows, claimsRows, docTypeRows] = await Promise.all([
        apiFetch("/api/documents"),
        apiFetch("/api/claims").catch(() => []),
        apiFetch("/api/document-types").catch(() => []),
      ]);
      setDocuments(
        rows.map((d) => ({
          id: d.id,
          name: d.original_filename,
          claimId: d.claim_number || String(d.claim_id),
          type: d.document_type_name || "Unknown",
          ocrStatus: d.ocr_status,
          ocrConfidence: d.ocr_confidence,
          clsConfidence: d.classification_confidence,
          claimMatch: d.claim_match || null,
          displayStatus: d.display_status || "Under Review",
          statusMessage: d.status_message || "Your document has been received and is under review.",
          actionRequired: Boolean(d.action_required),
          canDelete: Boolean(d.can_delete),
          verificationStatus:
            [
              d.claim_match?.match_status === "MISMATCH" ? "Mismatch" : null,
              d.is_duplicate ? "Duplicate" : null,
              d.is_suspicious ? "Suspicious" : null,
            ]
              .filter(Boolean)
              .join(", ") || "Pending Review",
          uploadedAt: d.uploaded_at ? d.uploaded_at.slice(0, 10) : "—",
        }))
      );
      if (Array.isArray(claimsRows)) {
        setAccessibleClaims(claimsRows);
      }
      if (Array.isArray(docTypeRows)) {
        setDocumentTypes(docTypeRows);
      }
    } catch (err) {
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    const timeoutId = window.setTimeout(() => {
      if (!cancelled) {
        loadDocuments();
      }
    }, 0);
    return () => {
      cancelled = true;
      window.clearTimeout(timeoutId);
    };
  }, [loadDocuments]);

  const filteredDocuments = documents.filter((doc) => {
    const matchesClaim =
      !claimFilter.trim() ||
      doc.claimId?.toLowerCase().includes(claimFilter.trim().toLowerCase());
    const matchesType =
      typeFilter === "All document types" || doc.type === typeFilter;
    return matchesClaim && matchesType;
  });

  async function handleFileChange(e) {
    const files = Array.from(e.target.files || []);
    e.target.value = "";
    if (!files.length) return;

    const targetClaim = uploadClaimId.trim() || claimFilter.trim();
    if (!targetClaim) {
      setError("Select an accessible Claim ID before uploading files.");
      return;
    }

    setError("");
    setNotice("");
    setUploading(true);
    try {
      let duplicateCount = 0;
      let lastDetail = null;
      for (const file of files) {
        const formData = new FormData();
        formData.append("claim_id", targetClaim);
        if (uploadDocTypeCode) {
          formData.append("document_type_code", uploadDocTypeCode);
        }
        formData.append("file", file);
        const res = await apiFetch("/api/documents/upload", {
          method: "POST",
          body: formData,
        });
        if (res.is_duplicate) duplicateCount += 1;
        lastDetail = res;
      }
      if (isStaff && lastDetail) {
        setSelectedDocDetail(lastDetail);
      }
      if (isStaff && lastDetail?.claim_match?.match_status === "MISMATCH") {
        setLastMismatchAlert({
          filename: lastDetail.document?.original_filename || files[files.length - 1].name,
          claimNumber: targetClaim,
          claimMatch: lastDetail.claim_match,
        });
      } else {
        setLastMismatchAlert(null);
      }
      if (isStaff) {
        setNotice(
          `Processed ${files.length} file(s) for ${targetClaim} — OCR: ${
            lastDetail?.ocr_status ? formatOcrBadge(lastDetail.ocr_status) : "PENDING REVIEW"
          }.` +
            (duplicateCount
              ? ` (${duplicateCount} flagged as duplicate for human review.)`
              : "") +
            (lastDetail?.claim_match?.match_status === "MISMATCH"
              ? " WARNING: DOCUMENT-TO-CLAIM MISMATCH detected — human review required."
              : "")
        );
      } else {
        const msg = lastDetail?.status_message || "Your document has been uploaded and is under review.";
        setNotice(`Uploaded ${files.length} file(s) for ${targetClaim}. ${msg}`);
      }
      await loadDocuments();
    } catch (err) {
      setError(err.message);
    } finally {
      setUploading(false);
    }
  }

  async function handleDeleteDocument(doc) {
    if (deletingDocId || replacingBusy) return;
      const confirmed = window.confirm(
        isStaff
          ? `Delete "${doc.name}" from ${doc.claimId}?\n\nThis action is recorded in the audit log and allows you to upload a corrected replacement.`
          : `Delete "${doc.name}" from ${doc.claimId}?\n\nYou will be able to upload a replacement document afterwards.`
      );
      if (!confirmed) return;

      setError("");
      setNotice("");
      setDeletingDocId(doc.id);
      try {
        const res = await apiFetch(`/api/documents/${doc.id}`, { method: "DELETE" });
        if (selectedDocDetail?.document?.id === doc.id) {
          setSelectedDocDetail(null);
        }
        if (replacingDoc?.id === doc.id) {
          setReplacingDoc(null);
        }
        setLastMismatchAlert(null);
        setNotice(
          isStaff
            ? `Deleted "${doc.name}" from ${res.claim_number}. Deletion recorded in audit log. You may now upload a corrected replacement.`
            : `Removed "${doc.name}" from ${res.claim_number}. You can now upload a corrected document.`
        );
      await loadDocuments();
    } catch (err) {
      setError(err.message);
    } finally {
      setDeletingDocId(null);
    }
  }

  async function handleReplaceFileChange(e) {
    const file = (e.target.files || [])[0];
    e.target.value = "";
    if (!file || !replacingDoc || replacingBusy) return;

    const target = replacingDoc;
    setError("");
    setNotice("");
    setReplacingBusy(true);
    try {
      const formData = new FormData();
      formData.append("file", file);
      const res = await apiFetch(`/api/documents/${target.id}/replace`, {
        method: "POST",
        body: formData,
      });
      if (isStaff) {
        setSelectedDocDetail(res);
        if (res?.claim_match?.match_status === "MISMATCH") {
          setLastMismatchAlert({
            filename: res.document?.original_filename || file.name,
            claimNumber: target.claimId,
            claimMatch: res.claim_match,
          });
        } else {
          setLastMismatchAlert(null);
        }
        setReplacingDoc(null);
        setNotice(
          `Replaced "${target.name}" with "${res.document?.original_filename || file.name}" on ${target.claimId}. Original upload and replacement history are preserved in the audit log.` +
            (res?.claim_match?.match_status === "MISMATCH"
              ? " WARNING: DOCUMENT-TO-CLAIM MISMATCH detected — human review required."
              : "")
        );
      } else {
        setLastMismatchAlert(null);
        setReplacingDoc(null);
        const msg = res?.status_message || "Your updated document has been received and is under review.";
        setNotice(
          `Replaced "${target.name}" with "${res.document?.original_filename || file.name}" on ${target.claimId}. ${msg}`
        );
      }
      await loadDocuments();
    } catch (err) {
      setError(err.message);
    } finally {
      setReplacingBusy(false);
    }
  }

  useEffect(() => {
    if (selectedDocDetail && detailPanelRef.current?.scrollIntoView) {
      detailPanelRef.current.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }, [selectedDocDetail]);

  async function handleInspect(doc) {
    if (inspectingDocId === doc.id) return;
    const requestId = inspectRequestIdRef.current + 1;
    inspectRequestIdRef.current = requestId;
    setError("");
    setInspectError("");
    setInspectingDocId(doc.id);
    try {
      const detail = await apiFetch(`/api/documents/${doc.id}`);
      if (inspectRequestIdRef.current !== requestId) return;
      if (!detail || !detail.document) {
        setSelectedDocDetail(null);
        setInspectError("Document OCR details could not be loaded (empty response from server).");
        return;
      }
      setSelectedDocDetail(detail);
    } catch (err) {
      if (inspectRequestIdRef.current !== requestId) return;
      setSelectedDocDetail(null);
      setInspectError(err.message || "Failed to load OCR details for this document.");
    } finally {
      if (inspectRequestIdRef.current === requestId) {
        setInspectingDocId(null);
      }
    }
  }

  async function handleRetryOcr(docId) {
    if (retryingOcr) return;
    setError("");
    setInspectError("");
    setNotice("");
    setRetryingOcr(true);
    try {
      const ocrRes = await apiFetch(`/api/documents/${docId}/ocr`, { method: "POST" });
      const detail = await apiFetch(`/api/documents/${docId}`);
      if (detail?.document) {
        setSelectedDocDetail(detail);
      }
      const statusVal = detail?.document?.ocr_status || ocrRes?.ocr_status;
      setNotice(
        `OCR ${statusVal === "COMPLETED" ? "completed" : "re-executed"} (${formatOcrBadge(statusVal)}).`
      );
      await loadDocuments();
    } catch (err) {
      setInspectError(err.message || "Failed to execute OCR for this document.");
    } finally {
      setRetryingOcr(false);
    }
  }

  async function handleDownload(doc) {
    setError("");
    try {
      await apiDownloadFile(`/api/documents/${doc.id}/download`, doc.name);
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <>
      <div className="page-head">
        <div>
          <div className="crumb">
            {isStaff ? "CLAIMS OPERATIONS / DOCUMENTS" : "CLAIMANT PORTAL / MY DOCUMENTS"}
          </div>
          <h1>{isStaff ? "Document Management" : "My Documents"}</h1>
          {!isStaff && (
            <p className="sub">
              Upload, review, and replace supporting documents for your claims.
            </p>
          )}
        </div>
        <Link className="btn" to="/completeness">
          {isStaff ? "Check Completeness" : "View Required Checklist"}
        </Link>
      </div>

      {error && (
        <div className="notice" style={{ marginBottom: 16 }}>
          {error}
        </div>
      )}
      {isStaff && lastMismatchAlert && (
        <div
          className="notice"
          role="alert"
          style={{
            marginBottom: 16,
            background: "#fef2f2",
            borderColor: "#dc2626",
            color: "#991b1b",
          }}
        >
          <strong>DOCUMENT-TO-CLAIM MISMATCH</strong> — &ldquo;{lastMismatchAlert.filename}&rdquo;
          on <strong>{lastMismatchAlert.claimNumber}</strong> scored{" "}
          <strong>{lastMismatchAlert.claimMatch.claim_match_score}%</strong> Claim Match Score.
          {(lastMismatchAlert.claimMatch.mismatched_fields || []).length > 0 && (
            <span>
              {" "}
              Mismatched:{" "}
              <strong>{lastMismatchAlert.claimMatch.mismatched_fields.join(", ")}</strong>.
            </span>
          )}{" "}
          {(lastMismatchAlert.claimMatch.match_reasons || []).join(" ")} Human review required.
        </div>
      )}
      {notice && (
        <div className="notice info" style={{ marginBottom: 16 }}>
          {notice}
        </div>
      )}
      {replacingDoc && (
        <div
          className="panel"
          style={{
            marginBottom: 16,
            border: "1px solid #2563eb",
            background: "#eff6ff",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
            flexWrap: "wrap",
          }}
        >
          <div>
            <strong>Replacing Document:</strong> {replacingDoc.name} ({replacingDoc.type}) on{" "}
            <strong>{replacingDoc.claimId}</strong>
            <div className="small muted">
              {isStaff
                ? "The original upload and replacement event will be preserved in the audit log."
                : "Upload a clearer or corrected copy to replace the previous file."}
            </div>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <label className="btn primary" style={{ cursor: replacingBusy ? "wait" : "pointer" }}>
              {replacingBusy ? "Replacing..." : "Choose Replacement File"}
              <input
                type="file"
                accept=".pdf,.jpg,.jpeg,.png"
                disabled={replacingBusy}
                onChange={handleReplaceFileChange}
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

      <div className="toolbar">
        <input
          className="field"
          placeholder="Filter table by Claim ID..."
          value={claimFilter}
          onChange={(e) => setClaimFilter(e.target.value)}
        />
        {canUpload && (
          <select
            className="select"
            value={uploadClaimId}
            onChange={(e) => setUploadClaimId(e.target.value)}
          >
            <option value="">Select claim for upload...</option>
            {accessibleClaims.map((c) => (
              <option key={c.id} value={c.claim_number}>
                {c.claim_number} — {c.policyholder_name || c.policy_number}
              </option>
            ))}
          </select>
        )}
        {canUpload && (
          <select
            className="select"
            value={uploadDocTypeCode}
            onChange={(e) => setUploadDocTypeCode(e.target.value)}
          >
            <option value="">
              {isStaff ? "Auto-classify (ML)" : "Identify document type automatically"}
            </option>
            {documentTypes.map((dt) => (
              <option key={dt.id} value={dt.code}>
                {dt.name}
              </option>
            ))}
          </select>
        )}
        <select
          className="select"
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
        >
          <option>All document types</option>
          <option>Death Certificate</option>
          <option>Identity Proof</option>
          <option>Policy Document</option>
          <option>Claim Form</option>
          <option>Bank Proof</option>
          <option>Medical Record</option>
        </select>
        {canUpload && (
          <label className="btn primary" style={{ cursor: "pointer" }}>
            {uploading
              ? isStaff
                ? "Processing PDF/OCR..."
                : "Uploading document..."
              : "Upload Files"}
            <input
              type="file"
              multiple
              accept=".pdf,.jpg,.jpeg,.png"
              disabled={uploading}
              onChange={handleFileChange}
              style={{ display: "none" }}
            />
          </label>
        )}
      </div>

      {!isStaff && canUpload && !uploadDocTypeCode && (
        <p className="small muted" style={{ marginTop: -8, marginBottom: 12 }}>
          We&apos;ll identify the document type automatically. You can also select it above.
        </p>
      )}

      <section className="panel">
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Document</th>
                <th>Claim ID</th>
                <th>{isStaff ? "Type" : "Document Type"}</th>
                {isStaff && <th>OCR / Cls / Match</th>}
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredDocuments.length === 0 ? (
                <tr>
                  <td colSpan={isStaff ? 6 : 5} className="muted">
                    No documents available yet.
                  </td>
                </tr>
              ) : (
                filteredDocuments.map((doc) => (
                  <tr key={doc.id}>
                    <td>{doc.name}</td>
                    <td>
                      <Link to={`/claims/${doc.claimId}`}>{doc.claimId}</Link>
                    </td>
                    <td>{doc.type}</td>
                    {isStaff && (
                      <td>
                        {doc.ocrConfidence ?? "—"}% / {doc.clsConfidence ?? "—"}% /{" "}
                        <strong
                          style={{
                            color:
                              doc.claimMatch?.match_status === "MISMATCH"
                                ? "#b91c1c"
                                : "inherit",
                          }}
                        >
                          {doc.claimMatch ? `${doc.claimMatch.claim_match_score}%` : "—"}
                        </strong>
                      </td>
                    )}
                    <td>
                      {isStaff ? (
                        <>
                          {formatOcrBadge(doc.ocrStatus)} · {doc.verificationStatus}
                          {doc.claimMatch?.match_status === "MISMATCH" && (
                            <div
                              className="small"
                              style={{ color: "#b91c1c", fontWeight: 700, marginTop: 2 }}
                            >
                              DOCUMENT-TO-CLAIM MISMATCH
                            </div>
                          )}
                        </>
                      ) : (
                        <>
                          <span className={getDocumentStatusBadgeClass(doc.displayStatus)}>
                            {doc.displayStatus}
                          </span>
                          {doc.displayStatus === "Needs Attention" && doc.statusMessage && (
                            <div
                              className="small"
                              style={{ color: "#92400e", marginTop: 4, maxWidth: 320 }}
                            >
                              {doc.statusMessage}
                            </div>
                          )}
                        </>
                      )}
                    </td>
                    <td>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        {isStaff && (
                          <button
                            type="button"
                            className="btn"
                            disabled={inspectingDocId === doc.id}
                            aria-busy={inspectingDocId === doc.id}
                            onClick={() => handleInspect(doc)}
                          >
                            {inspectingDocId === doc.id ? "Loading OCR..." : "Inspect OCR"}
                          </button>
                        )}
                        <button type="button" className="btn" onClick={() => handleDownload(doc)}>
                          Download
                        </button>
                        {doc.canDelete && (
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
                              onClick={() => handleDeleteDocument(doc)}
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

      {isStaff && inspectError && (
        <div className="notice" role="alert" style={{ marginTop: 16 }}>
          <strong>Inspect OCR Error:</strong> {inspectError}
        </div>
      )}

      {isStaff && inspectingDocId !== null && !selectedDocDetail && (
        <section className="panel" style={{ marginTop: 16 }} aria-live="polite">
          <p className="muted" style={{ margin: 0 }}>
            Loading OCR details, extracted fields, and verification results...
          </p>
        </section>
      )}

      {isStaff && selectedDocDetail && (
        <section className="panel" ref={detailPanelRef} style={{ marginTop: 16 }}>
          <div className="page-head">
            <div>
              <h2>
                Document Processing Result:{" "}
                {selectedDocDetail.document.original_filename}
              </h2>
              <p className="small muted">
                Claim: {selectedDocDetail.document.claim_number} · Predicted Type:{" "}
                <strong>{selectedDocDetail.document.document_type_name}</strong> ·
                Upload: <strong>UPLOADED</strong> · OCR:{" "}
                <strong>
                  {formatOcrBadge(selectedDocDetail.document.ocr_status)}
                </strong>
              </p>
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              {isStaff &&
                (!selectedDocDetail.latest_ocr ||
                  ["PENDING", "FAILED", "UNREADABLE"].includes(
                    selectedDocDetail.document.ocr_status
                  )) && (
                  <button
                    type="button"
                    className="btn"
                    disabled={retryingOcr}
                    onClick={() => handleRetryOcr(selectedDocDetail.document.id)}
                  >
                    {retryingOcr
                      ? "Running OCR..."
                      : !selectedDocDetail.latest_ocr ||
                          selectedDocDetail.document.ocr_status === "PENDING"
                        ? "Run OCR"
                        : "Retry OCR"}
                  </button>
                )}
              <button
                type="button"
                className="btn"
                onClick={() =>
                  handleDownload({
                    id: selectedDocDetail.document.id,
                    name: selectedDocDetail.document.original_filename,
                  })
                }
              >
                Download
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => setSelectedDocDetail(null)}
              >
                Close
              </button>
            </div>
          </div>

          <div className="grid stats" style={{ marginBottom: 14 }}>
            <div className="stat">
              <div className="label">OCR Confidence</div>
              <div className="value">
                {selectedDocDetail.latest_ocr?.ocr_confidence ?? "—"}
                {selectedDocDetail.latest_ocr?.ocr_confidence != null ? "%" : ""}
              </div>
              <div className="note">
                Pages: {selectedDocDetail.latest_ocr?.page_count ?? "—"} · Runs:{" "}
                {selectedDocDetail.ocr_runs_count}
              </div>
            </div>
            <div className="stat">
              <div className="label">ML Classification Conf.</div>
              <div className="value">
                {selectedDocDetail.analysis?.classification_confidence ?? "—"}
                {selectedDocDetail.analysis?.classification_confidence != null ? "%" : ""}
              </div>
              <div className="note">
                Method: {selectedDocDetail.analysis?.classification_method || "—"}
              </div>
            </div>
            <div
              className="stat"
              style={
                selectedDocDetail.claim_match?.match_status === "MISMATCH"
                  ? { borderColor: "#dc2626", background: "#fef2f2" }
                  : undefined
              }
            >
              <div className="label">Claim Match Score</div>
              <div
                className="value"
                style={
                  selectedDocDetail.claim_match?.match_status === "MISMATCH"
                    ? { color: "#b91c1c" }
                    : undefined
                }
              >
                {selectedDocDetail.claim_match
                  ? `${selectedDocDetail.claim_match.claim_match_score}%`
                  : "—"}
              </div>
              <div className="note">
                {selectedDocDetail.claim_match?.match_status || "UNVERIFIED"}
              </div>
            </div>
            <div className="stat">
              <div className="label">Flags</div>
              <div className="value">
                {selectedDocDetail.claim_match?.match_status === "MISMATCH"
                  ? "MISMATCH"
                  : selectedDocDetail.document.is_duplicate
                    ? "DUPLICATE"
                    : selectedDocDetail.document.is_suspicious
                      ? "FLAGGED"
                      : "CLEAR"}
              </div>
              <div className="note">
                {(selectedDocDetail.analysis?.suspicious_flags || []).join(", ") ||
                  "No suspicious flags"}
              </div>
            </div>
            <div className="stat">
              <div className="label">Missing Fields</div>
              <div className="value">
                {(selectedDocDetail.analysis?.missing_required_fields || []).length}
              </div>
              <div className="note">
                {(selectedDocDetail.analysis?.missing_required_fields || []).join(", ") ||
                  "None detected"}
              </div>
            </div>
          </div>

          {selectedDocDetail.claim_match?.match_status === "MISMATCH" && (
            <div
              className="notice"
              role="alert"
              style={{
                marginBottom: 12,
                background: "#fef2f2",
                borderColor: "#dc2626",
                color: "#991b1b",
              }}
            >
              <strong>DOCUMENT-TO-CLAIM MISMATCH</strong> (Claim Match Score:{" "}
              {selectedDocDetail.claim_match.claim_match_score}%)
              <div className="small" style={{ marginTop: 4 }}>
                <strong>Mismatched fields:</strong>{" "}
                {(selectedDocDetail.claim_match.mismatched_fields || []).join(", ") || "None"} ·{" "}
                <strong>Missing fields:</strong>{" "}
                {(selectedDocDetail.claim_match.missing_fields || []).join(", ") || "None"}
              </div>
              <ul className="small" style={{ marginTop: 4, marginBottom: 0, paddingLeft: 18 }}>
                {(selectedDocDetail.claim_match.match_reasons || []).map((reason, idx) => (
                  <li key={idx}>{reason}</li>
                ))}
              </ul>
            </div>
          )}

          {!selectedDocDetail.latest_ocr && (
            <div className="notice info" style={{ marginBottom: 12 }}>
              <strong>No OCR result yet.</strong> OCR has not been executed for this document
              {selectedDocDetail.document.ocr_status === "PENDING"
                ? " (status: PENDING)"
                : ""}
              . Click <strong>Run OCR</strong> above to extract text and structured fields.
            </div>
          )}

          {selectedDocDetail.latest_ocr?.error_message && (
            <div className="notice" style={{ marginBottom: 12 }}>
              OCR Error: {selectedDocDetail.latest_ocr.error_message}
            </div>
          )}
          {selectedDocDetail.analysis?.summary && (
            <div className="notice info" style={{ marginBottom: 12 }}>
              <strong>Verification Summary:</strong>{" "}
              {selectedDocDetail.analysis.summary} (Decision-support only — final
              claim decision requires human authorization.)
            </div>
          )}

          <div className="grid two-col" style={{ marginBottom: 16 }}>
            <div>
              <h3>Extracted Fields</h3>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Field</th>
                      <th>Value</th>
                      <th>State</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(selectedDocDetail.extracted_fields || []).length === 0 ? (
                      <tr>
                        <td colSpan={3} className="muted">
                          No structured fields extracted from this document.
                        </td>
                      </tr>
                    ) : (
                      (selectedDocDetail.extracted_fields || []).map((f) => (
                        <tr key={f.field_name}>
                          <td>{f.field_name}</td>
                          <td>{f.normalized_value || f.field_value || "—"}</td>
                          <td>
                            {f.is_missing
                              ? "Missing"
                              : f.is_unreadable
                                ? "Unreadable"
                                : "Extracted"}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
            <div>
              <h3>Latest Extracted Text</h3>
              <pre
                style={{
                  whiteSpace: "pre-wrap",
                  background: "#f8fafc",
                  border: "1px solid #e2e8f0",
                  borderRadius: 8,
                  padding: 12,
                  maxHeight: 280,
                  overflow: "auto",
                  fontSize: 12,
                }}
              >
                {selectedDocDetail.latest_ocr?.cleaned_text ||
                  selectedDocDetail.latest_ocr?.error_message ||
                  (!selectedDocDetail.latest_ocr
                    ? "OCR has not been run for this document yet. Click 'Run OCR' to extract text."
                    : "No readable OCR text could be extracted from this document.")}
              </pre>
            </div>
          </div>

          <div>
            <h3>Verification Results (Expected DB vs Extracted)</h3>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Check</th>
                    <th>Expected (DB)</th>
                    <th>Extracted</th>
                    <th>Status</th>
                    <th>Explanation</th>
                  </tr>
                </thead>
                <tbody>
                  {(selectedDocDetail.verification_results || []).length === 0 ? (
                    <tr>
                      <td colSpan={5} className="muted">
                        No verification checks recorded for this document yet.
                      </td>
                    </tr>
                  ) : (
                    (selectedDocDetail.verification_results || []).map((vr) => (
                      <tr key={vr.id}>
                        <td>{vr.check_name}</td>
                        <td>{vr.expected_value || "—"}</td>
                        <td>{vr.extracted_value || "—"}</td>
                        <td>
                          <span
                            className={
                              vr.verification_status === "MATCH"
                                ? "badge blue"
                                : "badge"
                            }
                          >
                            {vr.verification_status}
                          </span>
                        </td>
                        <td>{vr.explanation || "—"}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}
    </>
  );
}

export default Documents;
