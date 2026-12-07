"use strict";

const STATUSES = Object.freeze(["New", "Inspection", "Approved", "Rejected"]);
const ROLES = Object.freeze(["Admin", "Inspector", "Staff"]);
const TERMINAL_STATUSES = new Set(["Approved", "Rejected"]);

function isAllowedTransition(fromStatus, toStatus) {
  if (!STATUSES.includes(fromStatus) || !STATUSES.includes(toStatus)) return false;
  return (fromStatus === "New" && toStatus === "Inspection") ||
    (fromStatus === "Inspection" && TERMINAL_STATUSES.has(toStatus));
}

function canTransitionClaim(user, claim, toStatus) {
  if (!user || !claim || !isAllowedTransition(claim.status, toStatus)) return false;
  if (user.role === "Admin") return true;
  return user.role === "Inspector" &&
    user.userId === claim.assignedInspector &&
    claim.status === "New" &&
    toStatus === "Inspection";
}

function canViewClaim(user, claim) {
  if (!user || !claim) return false;
  if (user.role === "Admin") return true;
  if (user.role === "Inspector") return user.userId === claim.assignedInspector;
  return user.role === "Staff" && user.userId === claim.createdBy;
}

module.exports = { STATUSES, ROLES, isAllowedTransition, canTransitionClaim, canViewClaim };
