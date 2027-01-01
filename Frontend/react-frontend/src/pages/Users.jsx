import { useCallback, useEffect, useMemo, useState } from "react";
import { apiFetch } from "../api";
import { useAuth } from "../context/useAuth";
import { ROLES, isSuperAdmin } from "../permissions";

const INITIAL_CREATE_FORM = {
  first_name: "",
  last_name: "",
  email: "",
  phone: "",
  role_code: ROLES.CLAIMANT,
  initial_password: "",
};

function Users() {
  const { user: currentUser } = useAuth();
  const actorIsSuperAdmin = isSuperAdmin(currentUser?.roleCode);

  const [search, setSearch] = useState("");
  const [roleFilter, setRoleFilter] = useState("All roles");
  const [users, setUsers] = useState([]);
  const [roles, setRoles] = useState([]);
  const [pendingRoles, setPendingRoles] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [showAddForm, setShowAddForm] = useState(false);
  const [createForm, setCreateForm] = useState(INITIAL_CREATE_FORM);
  const [submitting, setSubmitting] = useState(false);
  const [updatingUserId, setUpdatingUserId] = useState(null);

  const assignableRoles = useMemo(
    () => roles.filter((r) => r.assignable !== false && r.role_code !== ROLES.SUPER_ADMIN),
    [roles]
  );

  const loadData = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [userRows, roleRows] = await Promise.all([
        apiFetch("/api/admin/users"),
        apiFetch("/api/admin/roles"),
      ]);
      setUsers(userRows);
      setRoles(roleRows);
      const initialSelections = {};
      userRows.forEach((u) => {
        initialSelections[u.id] = u.role_code;
      });
      setPendingRoles(initialSelections);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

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

  const filteredUsers = useMemo(() => {
    const q = search.trim().toLowerCase();
    return users.filter((member) => {
      const matchesQuery =
        !q ||
        member.email?.toLowerCase().includes(q) ||
        member.full_name?.toLowerCase().includes(q);
      const matchesRole =
        roleFilter === "All roles" || member.role_code === roleFilter;
      return matchesQuery && matchesRole;
    });
  }, [users, search, roleFilter]);

  function canModifyTarget(member) {
    if (currentUser?.id === member.id) return false;
    if (member.role_code === ROLES.SUPER_ADMIN) return false;
    if (member.role_code === ROLES.ADMIN && !actorIsSuperAdmin) return false;
    return true;
  }

  async function handleRoleChange(member) {
    const nextRoleCode = pendingRoles[member.id];
    if (!nextRoleCode || nextRoleCode === member.role_code) return;

    const nextRoleObj = assignableRoles.find((r) => r.role_code === nextRoleCode);
    const label = nextRoleObj ? `${nextRoleObj.role_name} (${nextRoleCode})` : nextRoleCode;
    const confirmed = window.confirm(
      `Change role for ${member.email} from ${member.role_code} to ${label}?`
    );
    if (!confirmed) {
      setPendingRoles((prev) => ({ ...prev, [member.id]: member.role_code }));
      return;
    }

    setError("");
    setSuccess("");
    setUpdatingUserId(member.id);
    try {
      const updated = await apiFetch(`/api/admin/users/${member.id}/role`, {
        method: "PATCH",
        body: JSON.stringify({ role_code: nextRoleCode }),
      });
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      setPendingRoles((prev) => ({ ...prev, [updated.id]: updated.role_code }));
      setSuccess(`Updated ${updated.email} to ${updated.role_name} (${updated.role_code}).`);
    } catch (err) {
      setPendingRoles((prev) => ({ ...prev, [member.id]: member.role_code }));
      setError(err.message);
    } finally {
      setUpdatingUserId(null);
    }
  }

  async function handleToggleStatus(member) {
    const nextActive = !member.is_active;
    const verb = nextActive ? "Activate" : "Deactivate";
    if (!window.confirm(`${verb} account ${member.email}?`)) return;

    setError("");
    setSuccess("");
    setUpdatingUserId(member.id);
    try {
      const updated = await apiFetch(`/api/admin/users/${member.id}/status`, {
        method: "PATCH",
        body: JSON.stringify({ is_active: nextActive }),
      });
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      setSuccess(`${updated.email} is now ${updated.is_active ? "Active" : "Inactive"}.`);
    } catch (err) {
      setError(err.message);
    } finally {
      setUpdatingUserId(null);
    }
  }

  async function handleCreateUser(e) {
    e.preventDefault();
    setError("");
    setSuccess("");
    setSubmitting(true);
    try {
      const payload = {
        email: createForm.email.trim(),
        first_name: createForm.first_name.trim(),
        last_name: createForm.last_name.trim(),
        phone: createForm.phone.trim() || null,
        role_code: createForm.role_code,
        initial_password: createForm.initial_password.trim() || null,
      };
      const created = await apiFetch("/api/admin/users", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      setSuccess(created.message || `Created account for ${created.email}.`);
      setCreateForm(INITIAL_CREATE_FORM);
      setShowAddForm(false);
      await loadData();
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
          <div className="crumb">
            {actorIsSuperAdmin ? "SYSTEM ADMINISTRATION / ADMINS & USERS" : "ADMINISTRATION / USERS"}
          </div>
          <h1>{actorIsSuperAdmin ? "Admin & User Management" : "User Management"}</h1>
          <p className="sub">
            {actorIsSuperAdmin
              ? "Manage ADMIN accounts, employees, and claimants. SUPER_ADMIN accounts are provisioned exclusively via CLI bootstrap."
              : "Manage CLAIMS_OFFICER, VERIFIER, and CLAIMANT accounts. ADMIN and SUPER_ADMIN hierarchy changes require SUPER_ADMIN."}
          </p>
        </div>
        <button
          type="button"
          className="btn primary"
          onClick={() => {
            setShowAddForm((prev) => !prev);
            setError("");
            setSuccess("");
          }}
        >
          {showAddForm ? "Close Form" : "＋ Add User"}
        </button>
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

      {showAddForm && (
        <form className="panel" style={{ marginBottom: 16 }} onSubmit={handleCreateUser}>
          <h2>Add User</h2>
          <p className="small muted" style={{ marginBottom: 12 }}>
            Creates the account in Firebase Authentication and PostgreSQL. Only roles permitted
            for your authority level are shown.
          </p>
          <div className="form-grid">
            <div className="form-group">
              <label htmlFor="newUserFirstName">First Name</label>
              <input
                id="newUserFirstName"
                value={createForm.first_name}
                onChange={(e) =>
                  setCreateForm((prev) => ({ ...prev, first_name: e.target.value }))
                }
                required
              />
            </div>
            <div className="form-group">
              <label htmlFor="newUserLastName">Last Name</label>
              <input
                id="newUserLastName"
                value={createForm.last_name}
                onChange={(e) =>
                  setCreateForm((prev) => ({ ...prev, last_name: e.target.value }))
                }
                required
              />
            </div>
            <div className="form-group">
              <label htmlFor="newUserEmail">Email</label>
              <input
                id="newUserEmail"
                type="email"
                placeholder="user@company.com"
                value={createForm.email}
                onChange={(e) =>
                  setCreateForm((prev) => ({ ...prev, email: e.target.value }))
                }
                required
              />
            </div>
            <div className="form-group">
              <label htmlFor="newUserPhone">Phone (optional)</label>
              <input
                id="newUserPhone"
                placeholder="e.g. +919876543210"
                value={createForm.phone}
                onChange={(e) =>
                  setCreateForm((prev) => ({ ...prev, phone: e.target.value }))
                }
              />
            </div>
            <div className="form-group">
              <label htmlFor="newUserRole">Role</label>
              <select
                id="newUserRole"
                value={createForm.role_code}
                onChange={(e) =>
                  setCreateForm((prev) => ({ ...prev, role_code: e.target.value }))
                }
              >
                {assignableRoles.map((r) => (
                  <option key={r.role_code} value={r.role_code}>
                    {r.role_name} ({r.role_code})
                  </option>
                ))}
              </select>
            </div>
            <div className="form-group">
              <label htmlFor="newUserPassword">Initial Password (optional, min 6 chars)</label>
              <input
                id="newUserPassword"
                type="password"
                minLength={6}
                placeholder="Leave blank to use Forgot password?"
                value={createForm.initial_password}
                onChange={(e) =>
                  setCreateForm((prev) => ({ ...prev, initial_password: e.target.value }))
                }
              />
            </div>
          </div>
          <div style={{ display: "flex", gap: 8, marginTop: 16 }}>
            <button type="submit" className="btn primary" disabled={submitting}>
              {submitting ? "Creating..." : "Create User"}
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => {
                setShowAddForm(false);
                setCreateForm(INITIAL_CREATE_FORM);
              }}
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="toolbar">
        <input
          className="field"
          placeholder="Search by email or name..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          className="select"
          value={roleFilter}
          onChange={(e) => setRoleFilter(e.target.value)}
        >
          <option value="All roles">All roles</option>
          {roles.map((r) => (
            <option key={r.role_code} value={r.role_code}>
              {r.role_name} ({r.role_code})
            </option>
          ))}
        </select>
      </div>

      <section className="panel">
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Name</th>
                <th>Email</th>
                <th>Current Role</th>
                <th>Change Role</th>
                <th>Status</th>
                <th>Last Active</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={8} className="muted">
                    Loading users...
                  </td>
                </tr>
              ) : filteredUsers.length === 0 ? (
                <tr>
                  <td colSpan={8} className="muted">
                    No matching user accounts found.
                  </td>
                </tr>
              ) : (
                filteredUsers.map((member) => {
                  const editable = canModifyTarget(member);
                  const selectedRole = pendingRoles[member.id] ?? member.role_code;
                  const changed = selectedRole !== member.role_code;
                  return (
                    <tr key={member.id}>
                      <td>{member.id}</td>
                      <td>{member.full_name}</td>
                      <td>{member.email}</td>
                      <td>
                        <span className="badge blue">
                          {member.role_name} ({member.role_code})
                        </span>
                      </td>
                      <td>
                        {editable ? (
                          <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                            <select
                              className="select"
                              value={selectedRole}
                              disabled={updatingUserId === member.id}
                              onChange={(e) =>
                                setPendingRoles((prev) => ({
                                  ...prev,
                                  [member.id]: e.target.value,
                                }))
                              }
                              aria-label={`Role for ${member.email}`}
                            >
                              {assignableRoles.map((r) => (
                                <option key={r.role_code} value={r.role_code}>
                                  {r.role_name}
                                </option>
                              ))}
                            </select>
                            <button
                              type="button"
                              className="btn"
                              disabled={!changed || updatingUserId === member.id}
                              onClick={() => handleRoleChange(member)}
                            >
                              {updatingUserId === member.id ? "Saving..." : "Save"}
                            </button>
                          </div>
                        ) : (
                          <span className="small muted">Protected</span>
                        )}
                      </td>
                      <td>{member.is_active ? "Active" : "Inactive"}</td>
                      <td>
                        {member.last_login_at ? member.last_login_at.slice(0, 10) : "—"}
                      </td>
                      <td>
                        {editable ? (
                          <button
                            type="button"
                            className="btn"
                            disabled={updatingUserId === member.id}
                            onClick={() => handleToggleStatus(member)}
                          >
                            {member.is_active ? "Deactivate" : "Activate"}
                          </button>
                        ) : (
                          <span className="small muted">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

export default Users;
