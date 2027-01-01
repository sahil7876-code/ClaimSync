import { NavLink } from "react-router-dom";
import { useAuth } from "../context/useAuth";
import { ADMIN_ROLES, ROLES, STAFF_ROLES } from "../permissions";

const menuItems = [
  { name: "Dashboard", path: "/dashboard", icon: "▦", roles: [...STAFF_ROLES, ROLES.CLAIMANT] },
  { name: "Claims", path: "/claims", icon: "▤", roles: [...STAFF_ROLES, ROLES.CLAIMANT] },
  { name: "Register New Claim", path: "/claims/new", icon: "＋", roles: [ROLES.CLAIMANT] },
  { name: "Review Queue", path: "/review-queue", icon: "◩", roles: [ROLES.SUPER_ADMIN, ROLES.ADMIN, ROLES.CLAIMS_OFFICER] },
  { name: "Verification", path: "/verification", icon: "✓", roles: STAFF_ROLES },
  { name: "Policyholders", path: "/policyholders", icon: "♙", roles: ADMIN_ROLES },
  { name: "Policies", path: "/policies", icon: "▣", roles: [...STAFF_ROLES, ROLES.CLAIMANT] },
  { name: "Register Policy", path: "/policies/register", icon: "＋", roles: [ROLES.CLAIMANT] },
  { name: "Nominees", path: "/nominees", icon: "◎", roles: [...STAFF_ROLES, ROLES.CLAIMANT] },
  { name: "Documents", path: "/documents", icon: "▧", roles: [...STAFF_ROLES, ROLES.CLAIMANT] },
  { name: "Follow-ups", path: "/followups", icon: "◷", roles: [...STAFF_ROLES, ROLES.CLAIMANT] },
  { name: "Reports", path: "/analytics", icon: "▥", roles: ADMIN_ROLES },
  { name: "Audit Log", path: "/audit", icon: "≡", roles: ADMIN_ROLES },
  { name: "Users", path: "/users", icon: "♧", roles: ADMIN_ROLES },
  { name: "Settings", path: "/settings", icon: "⚙", roles: ADMIN_ROLES },
];

function labelFor(roleCode, item) {
  if (roleCode === ROLES.CLAIMANT) {
    if (item.path === "/dashboard") return "My Dashboard";
    if (item.path === "/claims") return "My Claims";
    if (item.path === "/policies") return "My Policies";
    if (item.path === "/nominees") return "My Nominees";
    if (item.path === "/documents") return "My Documents";
  }
  if (roleCode === ROLES.CLAIMS_OFFICER) {
    if (item.path === "/claims") return "Assigned Claims";
  }
  if (roleCode === ROLES.VERIFIER) {
    if (item.path === "/claims") return "Assigned Tasks";
    if (item.path === "/verification") return "Verification Tasks";
  }
  if (roleCode === ROLES.SUPER_ADMIN && item.path === "/users") {
    return "Admin & Users";
  }
  return item.name;
}

function sectionLabel(roleCode) {
  if (roleCode === ROLES.SUPER_ADMIN) return "SYSTEM ADMINISTRATION";
  if (roleCode === ROLES.ADMIN) return "OPERATIONS ADMIN";
  if (roleCode === ROLES.CLAIMS_OFFICER) return "CLAIMS REVIEW";
  if (roleCode === ROLES.VERIFIER) return "VERIFICATION DESK";
  if (roleCode === ROLES.CLAIMANT) return "CLAIMANT PORTAL";
  return "ACCESS PENDING";
}

function Sidebar() {
  const { user, loading } = useAuth();
  const roleCode = user?.roleCode || null;

  const displayName = loading
    ? "Loading..."
    : user?.name || user?.email || "Signed-in User";
  const displayRole = loading
    ? "Checking role..."
    : user?.role || "Role unavailable";

  // Never fall back to CLAIMANT when roleCode is missing/unverified.
  const visibleItems = roleCode
    ? menuItems
        .filter((item) => item.roles.includes(roleCode))
        .map((item) => ({ ...item, name: labelFor(roleCode, item) }))
    : [{ name: "Dashboard", path: "/dashboard", icon: "▦" }];

  return (
    <aside className="sidebar">
      <NavLink className="brand" to="/dashboard">
        <span className="brand-mark">C</span>
        <span className="brand-name">ClaimSync</span>
      </NavLink>

      <div className="nav-label">{sectionLabel(roleCode)}</div>

      <nav className="nav">
        {visibleItems.map((item) => (
          <NavLink
            key={item.path}
            to={item.path}
            className={({ isActive }) => (isActive ? "active" : "")}
          >
            <span className="ico">{item.icon}</span>
            <span>{item.name}</span>
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-user">
        <div className="avatar">{user?.initials || "?"}</div>
        <div>
          <strong>{displayName}</strong>
          <small>{displayRole}</small>
        </div>
      </div>
    </aside>
  );
}

export default Sidebar;
