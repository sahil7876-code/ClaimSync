import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../context/useAuth";
import { apiFetch } from "../api";
import { ROLES, isAdmin } from "../permissions";
import { formatClaimStatus, getClaimStatusBadgeClass } from "../statusLabels";

const EMPTY_MONTHS = ["May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov"];

const DEFAULT_BREAKDOWN = [
  { label: "Completed", percent: 0, color: "#2563eb" },
  { label: "Pending", percent: 0, color: "#d97706" },
  { label: "Under review", percent: 0, color: "#0d9488" },
];

const DASHBOARD_COPY = {
  [ROLES.SUPER_ADMIN]: {
    crumb: "SYSTEM ADMINISTRATION",
    title: "Super Admin Dashboard",
    sub: "System-wide claims oversight, administrative hierarchy, audit visibility, and system configuration.",
  },
  [ROLES.ADMIN]: {
    crumb: "OPERATIONS ADMINISTRATION",
    title: "Admin Dashboard",
    sub: "Operational claims management, assignments, employee management, and final human decisions.",
  },
  [ROLES.CLAIMS_OFFICER]: {
    crumb: "CLAIMS REVIEW",
    title: "Claims Officer Dashboard",
    sub: "Track claims assigned to you, review documents, and submit recommendations for admin decision.",
  },
  [ROLES.VERIFIER]: {
    crumb: "VERIFICATION DESK",
    title: "Verifier Dashboard",
    sub: "Inspect assigned verification tasks, review OCR checks, and submit verification findings.",
  },
  [ROLES.CLAIMANT]: {
    crumb: "CLAIMANT PORTAL",
    title: "My Dashboard",
    sub: "Track your policies, submit claims, upload documents, and monitor claim status.",
  },
};

function Dashboard() {
  const { user } = useAuth();
  const roleCode = user?.roleCode || null;
  const firstName = user?.name?.split(/\s+/)[0] || "there";
  const [summary, setSummary] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    apiFetch("/api/dashboard/summary")
      .then((data) => {
        if (active) setSummary(data);
      })
      .catch((err) => {
        if (active) setError(err.message);
      });
    return () => {
      active = false;
    };
  }, []);

  const copy = DASHBOARD_COPY[roleCode] || {
    crumb: "CLAIMSYNC",
    title: "Dashboard",
    sub: `Welcome, ${firstName}.`,
  };
  const isClaimant = roleCode === ROLES.CLAIMANT;

  const stats = [
    {
      label:
        roleCode === ROLES.CLAIMS_OFFICER
          ? "Assigned Claims"
          : roleCode === ROLES.VERIFIER
            ? "Assigned Tasks"
            : isClaimant
              ? "My Claims"
              : "Total Claims",
      value: String(summary?.total_claims ?? 0),
      note: summary ? "" : "Loading...",
    },
    {
      label: "Pending Claims",
      value: String(summary?.pending_claims ?? 0),
      note: isClaimant
        ? "Draft, submitted, or waiting for documents"
        : "Draft / Submitted / Pending docs",
    },
    {
      label: "Under Review",
      value: String(summary?.under_review_claims ?? 0),
      note: isClaimant
        ? summary?.claims_with_missing_docs
          ? `${summary.claims_with_missing_docs} need documents`
          : "Being reviewed by our team"
        : `${summary?.flagged_claims ?? 0} flagged for attention`,
    },
    {
      label: isAdmin(roleCode) && summary?.pending_recommendations != null ? "Pending Recommendations" : "Completed Claims",
      value: String(
        isAdmin(roleCode) && summary?.pending_recommendations != null
          ? summary.pending_recommendations
          : (summary?.completed_claims ?? 0)
      ),
      note:
        isAdmin(roleCode) && summary?.pending_recommendations != null
          ? `${summary?.completed_claims ?? 0} finalized · ${summary?.total_users ?? 0} total users`
          : "Approved / Rejected / Settled",
    },
  ];

  const statusBreakdown = summary?.status_breakdown || DEFAULT_BREAKDOWN;
  const recentClaims = summary?.recent_claims || [];

  return (
    <>
      <div className="page-head">
        <div>
          <div className="crumb">{copy.crumb}</div>
          <h1>{copy.title}</h1>
          <p className="sub">Welcome, {firstName}. {copy.sub}</p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          {roleCode === ROLES.SUPER_ADMIN && (
            <Link className="btn primary" to="/users">Manage Admins &amp; Users</Link>
          )}
          {roleCode === ROLES.ADMIN && (
            <Link className="btn primary" to="/users">Manage Users</Link>
          )}
          {roleCode === ROLES.CLAIMANT && (
            <Link className="btn primary" to="/claims/new">＋ Register New Claim</Link>
          )}
          {roleCode === ROLES.VERIFIER && (
            <Link className="btn primary" to="/verification">Open Verification Tasks</Link>
          )}
        </div>
      </div>

      {(user?.syncError || error) && (
        <div className="notice" style={{ marginBottom: 16 }}>
          {user?.syncError || error}
        </div>
      )}

      <div className="grid stats">
        {stats.map((item) => (
          <div className="stat" key={item.label}>
            <div className="label">{item.label}</div>
            <div className="value">{item.value}</div>
            <div className="note">{item.note}</div>
          </div>
        ))}
      </div>

      <div className="grid two-col">
        <section className="panel">
          <h2>Claims Processing Overview</h2>
          <div className="bar-chart">
            {EMPTY_MONTHS.map((month, idx) => {
              const height = summary?.total_claims
                ? Math.min(95, Math.max(8, idx === EMPTY_MONTHS.length - 1 ? summary.total_claims * 15 : 8))
                : 4;
              return <div className="bar" key={month} style={{ height: `${height}%` }} />;
            })}
          </div>
          <div className="bar-labels">
            {EMPTY_MONTHS.map((month) => (
              <span key={month}>{month}</span>
            ))}
          </div>
        </section>

        <section className="panel">
          <h2>Claims by Status</h2>
          {statusBreakdown.map((row) => (
            <div key={row.label}>
              <div className="metric-row">
                <span>{row.label}</span>
                <strong>{row.percent}%</strong>
              </div>
              <div className="progress">
                <span
                  style={{ width: `${row.percent}%`, background: row.color }}
                />
              </div>
            </div>
          ))}
        </section>
      </div>

      <div className="grid two-col">
        <section className="panel">
          <div className="page-head">
            <h2>Recent Claims</h2>
            <Link className="btn" to="/claims">
              View all claims
            </Link>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Claim ID</th>
                  <th>Policyholder</th>
                  <th>Submitted</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {recentClaims.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="muted">
                      No claims loaded yet.
                    </td>
                  </tr>
                ) : (
                  recentClaims.map((claim) => (
                    <tr key={claim.id}>
                      <td>
                        <Link to={`/claims/${claim.id}`}>{claim.id}</Link>
                      </td>
                      <td>{claim.holder}</td>
                      <td>{claim.submitted}</td>
                      <td>
                        <span className={getClaimStatusBadgeClass(claim.status)}>
                          {formatClaimStatus(claim.status, { friendly: isClaimant })}
                        </span>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel">
          <h2>{isClaimant ? "Document Progress" : "Quality Snapshot"}</h2>
          <div className="line-item">
            <span className="dot" />
            <div>
              <strong>
                {isClaimant
                  ? `Required Documents Complete: ${summary?.completenessAvg ?? "0%"}`
                  : `Average Completeness: ${summary?.completenessAvg ?? "0%"}`}
              </strong>
              <div className="small muted">Based on required documents per claim type</div>
            </div>
          </div>
          {isClaimant ? (
            <div className="line-item">
              <span className="dot" />
              <div>
                <strong>
                  {summary?.missing_documents_total
                    ? `${summary.missing_documents_total} document(s) still needed`
                    : "All uploaded documents are with our team"}
                </strong>
                <div className="small muted">
                  Visit <Link to="/documents">My Documents</Link> to upload or replace files.
                </div>
              </div>
            </div>
          ) : (
            <div className="line-item">
              <span className="dot" />
              <div>
                <strong>Average OCR Confidence: {summary?.ocrAccuracy ?? "0%"}</strong>
                <div className="small muted">Decision-support indicator only</div>
              </div>
            </div>
          )}
        </section>
      </div>
    </>
  );
}

export default Dashboard;
