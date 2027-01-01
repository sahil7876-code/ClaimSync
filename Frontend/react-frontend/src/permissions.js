export const ROLES = {
  SUPER_ADMIN: "SUPER_ADMIN",
  ADMIN: "ADMIN",
  CLAIMS_OFFICER: "CLAIMS_OFFICER",
  VERIFIER: "VERIFIER",
  CLAIMANT: "CLAIMANT",
};

export const ADMIN_ROLES = [ROLES.SUPER_ADMIN, ROLES.ADMIN];
export const STAFF_ROLES = [
  ROLES.SUPER_ADMIN,
  ROLES.ADMIN,
  ROLES.CLAIMS_OFFICER,
  ROLES.VERIFIER,
];
export const DECISION_ROLES = [ROLES.SUPER_ADMIN, ROLES.ADMIN];
export const ASSIGNMENT_ROLES = [ROLES.SUPER_ADMIN, ROLES.ADMIN];
export const MASTER_DATA_WRITE_ROLES = [ROLES.SUPER_ADMIN, ROLES.ADMIN];
export const CLAIM_CREATE_ROLES = [ROLES.SUPER_ADMIN, ROLES.ADMIN, ROLES.CLAIMANT];
export const CLAIM_STATUS_ROLES = [ROLES.SUPER_ADMIN, ROLES.ADMIN, ROLES.CLAIMS_OFFICER];
export const RECOMMEND_ROLES = [ROLES.SUPER_ADMIN, ROLES.ADMIN, ROLES.CLAIMS_OFFICER];
export const FOLLOWUP_CREATE_ROLES = [ROLES.SUPER_ADMIN, ROLES.ADMIN, ROLES.CLAIMS_OFFICER];
export const DOCUMENT_UPLOAD_ROLES = [
  ROLES.SUPER_ADMIN,
  ROLES.ADMIN,
  ROLES.CLAIMS_OFFICER,
  ROLES.CLAIMANT,
];

export const hasRole = (roleCode, allowed) =>
  Boolean(roleCode) && allowed.includes(roleCode);

export const isSuperAdmin = (roleCode) => roleCode === ROLES.SUPER_ADMIN;
export const isAdmin = (roleCode) => hasRole(roleCode, ADMIN_ROLES);
export const isStaff = (roleCode) => hasRole(roleCode, STAFF_ROLES);
export const isOfficer = (roleCode) => roleCode === ROLES.CLAIMS_OFFICER;
export const isVerifier = (roleCode) => roleCode === ROLES.VERIFIER;
export const isClaimant = (roleCode) => roleCode === ROLES.CLAIMANT;
export const canDecideClaims = (roleCode) => hasRole(roleCode, DECISION_ROLES);
export const canAssignClaims = (roleCode) => hasRole(roleCode, ASSIGNMENT_ROLES);
export const canManageMasterData = (roleCode) => hasRole(roleCode, MASTER_DATA_WRITE_ROLES);
export const canCreateClaims = (roleCode) => hasRole(roleCode, CLAIM_CREATE_ROLES);
export const canRecommendClaims = (roleCode) => hasRole(roleCode, RECOMMEND_ROLES);
export const canUpdateClaimStatus = (roleCode) => hasRole(roleCode, CLAIM_STATUS_ROLES);
export const canCreateFollowups = (roleCode) => hasRole(roleCode, FOLLOWUP_CREATE_ROLES);
export const canUploadDocuments = (roleCode) => hasRole(roleCode, DOCUMENT_UPLOAD_ROLES);
