"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { canTransitionClaim, canViewClaim, isAllowedTransition } = require("../src/workflow");

const admin = { userId: "admin-1", role: "Admin" };
const inspector = { userId: "inspector-1", role: "Inspector" };
const staff = { userId: "staff-1", role: "Staff" };
const assignedNewClaim = { status: "New", assignedInspector: "inspector-1", createdBy: "staff-1" };

test("allows only the specified status transitions", () => {
  assert.equal(isAllowedTransition("New", "Inspection"), true);
  assert.equal(isAllowedTransition("Inspection", "Approved"), true);
  assert.equal(isAllowedTransition("Inspection", "Rejected"), true);
  assert.equal(isAllowedTransition("New", "Approved"), false);
  assert.equal(isAllowedTransition("Approved", "Rejected"), false);
  assert.equal(isAllowedTransition("Rejected", "Inspection"), false);
});

test("admins may apply valid transitions but not skip workflow stages", () => {
  assert.equal(canTransitionClaim(admin, assignedNewClaim, "Inspection"), true);
  assert.equal(canTransitionClaim(admin, assignedNewClaim, "Approved"), false);
});

test("inspectors may start inspection only for claims assigned to them", () => {
  assert.equal(canTransitionClaim(inspector, assignedNewClaim, "Inspection"), true);
  assert.equal(canTransitionClaim({ userId: "inspector-2", role: "Inspector" }, assignedNewClaim, "Inspection"), false);
  assert.equal(canTransitionClaim(inspector, { ...assignedNewClaim, assignedInspector: null }, "Inspection"), false);
});

test("staff cannot transition claims and terminal claims cannot change", () => {
  assert.equal(canTransitionClaim(staff, assignedNewClaim, "Inspection"), false);
  assert.equal(canTransitionClaim(admin, { ...assignedNewClaim, status: "Approved" }, "Rejected"), false);
});

test("claim visibility is scoped to the user's role", () => {
  assert.equal(canViewClaim(admin, assignedNewClaim), true);
  assert.equal(canViewClaim(inspector, assignedNewClaim), true);
  assert.equal(canViewClaim(staff, assignedNewClaim), true);
  assert.equal(canViewClaim({ userId: "staff-2", role: "Staff" }, assignedNewClaim), false);
  assert.equal(canViewClaim({ userId: "inspector-2", role: "Inspector" }, assignedNewClaim), false);
});

test("date validator rejects invalid and impossible calendar dates", () => {
  const { validDate } = require("../server");
  assert.equal(validDate("2026-12-07"), true);
  assert.equal(validDate("2026-02-30"), false);
  assert.equal(validDate("07-12-2026"), false);
});
