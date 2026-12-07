"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const { createApp, createDemoApp } = require("../server");

class AuthPool {
  constructor(user) {
    this.user = user;
    this.queries = [];
  }

  async query(sql, values) {
    this.queries.push({ sql, values });
    if (sql.includes("password_hash")) {
      return { rowCount: 1, rows: [this.user] };
    }
    if (sql.startsWith("UPDATE users SET session_version")) {
      this.user.sessionVersion += 1;
      return { rowCount: 1, rows: [] };
    }
    if (sql.includes("WHERE user_id = $1 AND is_active = TRUE")) {
      return {
        rowCount: 1,
        rows: [{
          userId: this.user.userId,
          email: this.user.email,
          fullName: this.user.fullName,
          role: this.user.role,
          sessionVersion: this.user.sessionVersion
        }]
      };
    }
    if (sql.includes("COUNT(*)::int AS total FROM warranty_claims")) {
      return { rowCount: 1, rows: [{ total: 1 }] };
    }
    if (sql.includes("COUNT(*) FILTER (WHERE c.status")) {
      return { rowCount: 1, rows: [{ total: 1, new: 1, inspection: 0, approved: 0, rejected: 0 }] };
    }
    if (sql.includes('c.claim_id AS "claimId"')) {
      return {
        rowCount: 1,
        rows: [{
          claimId: "00c5e1dd-ff73-4c79-98ac-446c49fe8e41",
          claimNo: "WC-1001",
          serial: "MB12-TEST-0001",
          model: "MB-12V-100Ah",
          city: "Mysuru",
          date: "2026-12-01",
          status: "New",
          assignedInspector: null,
          inspectorName: null,
          inspectionResult: null
        }]
      };
    }
    throw new Error(`Unexpected mock query: ${sql}`);
  }
}

test("demo server opens the dashboard without database configuration or exposing the API", async t => {
  const server = createDemoApp().listen(0);
  await new Promise(resolve => server.once("listening", resolve));
  t.after(() => new Promise((resolve, reject) => {
    server.close(error => error ? reject(error) : resolve());
  }));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  const dashboard = await fetch(baseUrl);
  assert.equal(dashboard.status, 200);
  const html = await dashboard.text();
  assert.match(html, /Battery Warranty Claims/);
  assert.match(html, /id="appShell"/);

  const api = await fetch(`${baseUrl}/api/auth/me`);
  assert.equal(api.status, 503);
});

test("login issues an HttpOnly session cookie and protected routes enforce role checks", async t => {
  const passwordHash = await bcrypt.hash("safe-test-password", 4);
  const pool = new AuthPool({
    userId: "316ea3cc-4fb9-4df3-93ca-7d7a747f145d",
    email: "staff@example.com",
    fullName: "Sample Staff",
    passwordHash,
    role: "Staff",
    sessionVersion: 0
  });
  const server = createApp({ pool, jwtSecret: "test-secret-with-more-than-thirty-two-characters" }).listen(0);
  await new Promise(resolve => server.once("listening", resolve));
  t.after(() => new Promise((resolve, reject) => {
    server.close(error => error ? reject(error) : resolve());
  }));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  const unauthenticated = await fetch(`${baseUrl}/api/claims`);
  assert.equal(unauthenticated.status, 401);

  const rejectedOrigin = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: "https://attacker.example" },
    body: JSON.stringify({ email: "staff@example.com", password: "safe-test-password" })
  });
  assert.equal(rejectedOrigin.status, 403);

  const login = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: " STAFF@example.com ", password: "safe-test-password" })
  });
  assert.equal(login.status, 200);
  const cookie = login.headers.get("set-cookie");
  assert.match(cookie, /HttpOnly/i);
  assert.match(cookie, /SameSite=Strict/i);
  const sessionCookie = cookie.split(";")[0];
  const me = await fetch(`${baseUrl}/api/auth/me`, { headers: { cookie: sessionCookie } });
  assert.equal(me.status, 200);
  assert.deepEqual((await me.json()).user, {
    userId: pool.user.userId,
    email: pool.user.email,
    fullName: pool.user.fullName,
    role: "Staff"
  });

  const deniedUsers = await fetch(`${baseUrl}/api/users`, { headers: { cookie: sessionCookie } });
  assert.equal(deniedUsers.status, 403);

  const claimsResponse = await fetch(`${baseUrl}/api/claims?status=New&q=%27%3Bdrop%20table`, {
    headers: { cookie: sessionCookie }
  });
  assert.equal(claimsResponse.status, 200);
  const claimsData = await claimsResponse.json();
  assert.equal(claimsData.claims[0].claimNo, "WC-1001");
  assert.deepEqual(claimsData.summary, { total: 1, new: 1, inspection: 0, approved: 0, rejected: 0 });
  const filteredQuery = pool.queries.find(query => query.sql.includes('c.claim_id AS "claimId"'));
  assert.match(filteredQuery.sql, /c\.created_by = \$1/);
  assert.equal(filteredQuery.sql.includes("drop table"), false);
  assert.equal(filteredQuery.values.some(value => String(value).includes("drop table")), true);

  const logout = await fetch(`${baseUrl}/api/auth/logout`, {
    method: "POST",
    headers: { cookie: sessionCookie }
  });
  assert.equal(logout.status, 204);
  const expired = await fetch(`${baseUrl}/api/auth/me`, { headers: { cookie: sessionCookie } });
  assert.equal(expired.status, 401);
});
