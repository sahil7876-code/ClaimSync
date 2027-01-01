/**
 * Shared plain-language status labels & badge styles for ClaimSync.
 * Keeps claimant-facing pages consistent and free of internal/technical jargon.
 */

export const CLAIM_STATUS_LABELS = {
  DRAFT: "Draft",
  SUBMITTED: "Submitted",
  PENDING_DOCUMENTS: "Documents Needed",
  UNDER_REVIEW: "Under Review",
  ADDITIONAL_INFO_REQUIRED: "Action Required",
  APPROVED: "Approved",
  REJECTED: "Rejected",
  SETTLED: "Settled",
};

export function formatClaimStatus(status, { friendly = false } = {}) {
  if (!status) return "—";
  if (friendly) {
    return CLAIM_STATUS_LABELS[status] || status;
  }
  return status;
}

export function getClaimStatusBadgeClass(status) {
  if (status === "APPROVED" || status === "SETTLED") return "badge green";
  if (status === "REJECTED") return "badge red";
  if (status === "PENDING_DOCUMENTS" || status === "ADDITIONAL_INFO_REQUIRED") {
    return "badge amber";
  }
  if (status === "UNDER_REVIEW") return "badge teal";
  return "badge blue";
}

export function getDocumentStatusBadgeClass(displayStatus) {
  if (displayStatus === "Accepted") return "badge green";
  if (displayStatus === "Rejected") return "badge red";
  if (displayStatus === "Needs Attention") return "badge amber";
  if (displayStatus === "Processing") return "badge blue";
  return "badge teal";
}
