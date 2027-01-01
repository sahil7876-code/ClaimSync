import { useEffect, useMemo, useState } from "react";
import { apiFetch } from "../api";

function AuditLog() {
  const [search, setSearch] = useState("");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [roleFilter, setRoleFilter] = useState("");
  const [dateFilter, setDateFilter] = useState("");
  const [logs, setLogs] = useState([]);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    const params = new URLSearchParams();
    if (sourceFilter) params.set("source", sourceFilter);
    if (roleFilter) params.set("actor_role", roleFilter);
    apiFetch(`/api/audit-logs?${params.toString()}`)
      .then((rows) => {
        if (active) setLogs(rows);
      })
      .catch((err) => {
        if (active) setError(err.message);
      });
    return () => {
      active = false;
    };
  }, [sourceFilter, roleFilter]);

  const filteredLogs = useMemo(() => {
    const q = search.trim().toLowerCase();

    return logs.filter((entry) => {
      const matchesQuery =
        !q ||
        entry.actor?.toLowerCase().includes(q) ||
        entry.action?.toLowerCase().includes(q) ||
        entry.target?.toLowerCase().includes(q) ||
        entry.details?.toLowerCase().includes(q);
      const matchesDate = !dateFilter || entry.dateIso === dateFilter;
      return matchesQuery && matchesDate;
    });
  }, [logs, search, dateFilter]);

  return (
    <>
      <div className="page-head">
        <div>
          <div className="crumb">ADMINISTRATION / AUDIT LOG</div>
          <h1>Audit Log</h1>
          <p className="sub">
            Append-only trail of security events, role changes, claim decisions,
            recommendations, verification reviews, and AI-assisted checks.
          </p>
        </div>
      </div>

      {error && (
        <div className="notice" style={{ marginBottom: 16 }}>
          {error}
        </div>
      )}

      <div className="toolbar">
        <input
          className="field"
          placeholder="Search actor, action, target, or details..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          className="select"
          value={sourceFilter}
          onChange={(e) => setSourceFilter(e.target.value)}
        >
          <option value="all">All sources</option>
          <option value="security">Security &amp; RBAC Audit</option>
          <option value="claims">Claim Status History</option>
        </select>
        <select
          className="select"
          value={roleFilter}
          onChange={(e) => setRoleFilter(e.target.value)}
        >
          <option value="">All actor roles</option>
          <option value="SUPER_ADMIN">SUPER_ADMIN</option>
          <option value="ADMIN">ADMIN</option>
          <option value="CLAIMS_OFFICER">CLAIMS_OFFICER</option>
          <option value="VERIFIER">VERIFIER</option>
          <option value="CLAIMANT">CLAIMANT</option>
        </select>
        <input
          className="field"
          type="date"
          value={dateFilter}
          onChange={(e) => setDateFilter(e.target.value)}
        />
      </div>

      <section className="panel">
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Source</th>
                <th>Actor</th>
                <th>Role</th>
                <th>Action</th>
                <th>Target</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={7} className="muted">
                    No audit entries available yet.
                  </td>
                </tr>
              ) : (
                filteredLogs.map((entry) => (
                  <tr key={entry.id}>
                    <td>{entry.timestamp?.slice(0, 19).replace("T", " ")}</td>
                    <td>
                      <span className="badge">{entry.source || "claims"}</span>
                    </td>
                    <td>{entry.actor}</td>
                    <td>{entry.actor_role || "—"}</td>
                    <td>{entry.action}</td>
                    <td>{entry.target}</td>
                    <td>{entry.details || "—"}</td>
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

export default AuditLog;
