"use strict";

require("dotenv").config();

const path = require("node:path");
const { randomUUID } = require("node:crypto");
const bcrypt = require("bcryptjs");
const cookieParser = require("cookie-parser");
const express = require("express");
const { rateLimit } = require("express-rate-limit");
const helmet = require("helmet");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const { ROLES, STATUSES, canTransitionClaim, canViewClaim } = require("./src/workflow");

const COOKIE_NAME = "megamp_session";
const SESSION_TTL_SECONDS = 30 * 60;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

function fail(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function configureSecurityHeaders(app) {
  app.disable("x-powered-by");
  app.use(helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", "data:"],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        frameAncestors: ["'none'"]
      }
    }
  }));
}

function validDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function publicUser(user) {
  return {
    userId: user.userId,
    email: user.email,
    fullName: user.fullName,
    role: user.role
  };
}

function createApp({ pool, jwtSecret } = {}) {
  if (!pool) throw new Error("A PostgreSQL pool is required.");
  if (!jwtSecret || jwtSecret.length < 32) throw new Error("JWT_SECRET must contain at least 32 characters.");

  const app = express();
  app.set("trust proxy", process.env.NODE_ENV === "production" ? 1 : false);
  configureSecurityHeaders(app);
  app.use(express.json({ limit: "32kb", strict: true }));
  app.use(cookieParser());

  app.use((req, res, next) => {
    if (!["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) return next();
    const origin = req.get("origin");
    if (origin) {
      let parsedOrigin;
      try {
        parsedOrigin = new URL(origin);
      } catch {
        return next(fail(403, "Request origin is not allowed."));
      }
      const requestOrigin = `${req.protocol}://${req.get("host")}`;
      if (parsedOrigin.origin !== requestOrigin) return next(fail(403, "Request origin is not allowed."));
    }
    return next();
  });

  const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: "Too many sign-in attempts. Try again later." }
  });

  const authenticate = asyncRoute(async (req, res, next) => {
    const token = req.cookies[COOKIE_NAME];
    if (!token) throw fail(401, "Sign in to continue.");
    let payload;
    try {
      payload = jwt.verify(token, jwtSecret, { algorithms: ["HS256"] });
    } catch {
      clearSessionCookie(res);
      throw fail(401, "Your session has expired. Sign in again.");
    }
    const result = await pool.query(
      `SELECT user_id AS "userId", email, full_name AS "fullName", role,
              session_version AS "sessionVersion"
       FROM users WHERE user_id = $1 AND is_active = TRUE`,
      [payload.sub]
    );
    if (!result.rowCount) {
      clearSessionCookie(res);
      throw fail(401, "This account is inactive or no longer exists.");
    }
    if (payload.version !== result.rows[0].sessionVersion) {
      clearSessionCookie(res);
      throw fail(401, "This session has ended. Sign in again.");
    }
    req.user = result.rows[0];
    return next();
  });

  function cookieOptions() {
    return {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
      path: "/",
      maxAge: SESSION_TTL_SECONDS * 1000
    };
  }

  function clearSessionCookie(res) {
    const options = cookieOptions();
    delete options.maxAge;
    res.clearCookie(COOKIE_NAME, options);
  }

  function requireRole(...roles) {
    return (req, res, next) => {
      if (!roles.includes(req.user.role)) return next(fail(403, "You do not have permission to perform this action."));
      return next();
    };
  }

  async function getClaimById(client, claimId, lock = false) {
    const result = await client.query(
      `SELECT claim_id AS "claimId", claim_no AS "claimNo", serial_no AS serial,
              battery_model AS model, city, claim_date::text AS date, status,
              created_by AS "createdBy", assigned_inspector AS "assignedInspector",
              inspection_result AS "inspectionResult"
       FROM warranty_claims WHERE claim_id = $1${lock ? " FOR UPDATE" : ""}`,
      [claimId]
    );
    return result.rows[0] || null;
  }

  async function withTransaction(handler) {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const result = await handler(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  app.get("/api/health", asyncRoute(async (req, res) => {
    await pool.query("SELECT 1");
    res.json({ status: "ok" });
  }));

  app.post("/api/auth/login", loginLimiter, asyncRoute(async (req, res) => {
    const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
    const password = typeof req.body?.password === "string" ? req.body.password : "";
    if (!email || !password || email.length > 254 || password.length > 256) {
      throw fail(400, "Enter a valid email and password.");
    }
    const result = await pool.query(
      `SELECT user_id AS "userId", email, full_name AS "fullName",
              password_hash AS "passwordHash", role, session_version AS "sessionVersion"
       FROM users WHERE email = $1 AND is_active = TRUE`,
      [email]
    );
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      throw fail(401, "Email or password is incorrect.");
    }
    const token = jwt.sign({ version: user.sessionVersion }, jwtSecret, {
      algorithm: "HS256",
      subject: user.userId,
      expiresIn: SESSION_TTL_SECONDS
    });
    res.cookie(COOKIE_NAME, token, cookieOptions());
    res.json({ user: publicUser(user) });
  }));

  app.post("/api/auth/logout", authenticate, asyncRoute(async (req, res) => {
    await pool.query("UPDATE users SET session_version = session_version + 1 WHERE user_id = $1", [req.user.userId]);
    clearSessionCookie(res);
    res.status(204).end();
  }));

  app.get("/api/auth/me", authenticate, (req, res) => {
    res.json({ user: publicUser(req.user) });
  });

  app.get("/api/claims", authenticate, asyncRoute(async (req, res) => {
    const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
    const limit = Math.min(100, Math.max(1, Number.parseInt(req.query.limit, 10) || 100));
    const values = [];
    const where = [];
    if (req.user.role === "Inspector") {
      values.push(req.user.userId);
      where.push(`c.assigned_inspector = $${values.length}`);
    } else if (req.user.role === "Staff") {
      values.push(req.user.userId);
      where.push(`c.created_by = $${values.length}`);
    }
    const scopeClause = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const scopeValues = [...values];
    if (req.query.status && req.query.status !== "All") {
      if (!STATUSES.includes(req.query.status)) throw fail(400, "Unknown claim status.");
      values.push(req.query.status);
      where.push(`c.status = $${values.length}`);
    }
    if (req.query.q) {
      const query = String(req.query.q).trim().slice(0, 100).replace(/[\\%_]/g, "\\$&");
      if (query) {
        values.push(`%${query}%`);
        where.push(`(c.claim_no ILIKE $${values.length} ESCAPE '\\' OR c.serial_no ILIKE $${values.length} ESCAPE '\\')`);
      }
    }
    const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const countResult = await pool.query(
      `SELECT COUNT(*)::int AS total FROM warranty_claims c ${clause}`,
      values
    );
    const summaryResult = await pool.query(
      `SELECT COUNT(*)::int AS total,
              COUNT(*) FILTER (WHERE c.status = 'New')::int AS "new",
              COUNT(*) FILTER (WHERE c.status = 'Inspection')::int AS inspection,
              COUNT(*) FILTER (WHERE c.status = 'Approved')::int AS approved,
              COUNT(*) FILTER (WHERE c.status = 'Rejected')::int AS rejected
       FROM warranty_claims c ${scopeClause}`,
      scopeValues
    );
    const offset = (page - 1) * limit;
    const listValues = [...values, limit, offset];
    const claimsResult = await pool.query(
      `SELECT c.claim_id AS "claimId", c.claim_no AS "claimNo", c.serial_no AS serial,
              c.battery_model AS model, c.city, c.claim_date::text AS date, c.status,
              c.assigned_inspector AS "assignedInspector", i.full_name AS "inspectorName",
              c.inspection_result AS "inspectionResult"
       FROM warranty_claims c
       LEFT JOIN users i ON i.user_id = c.assigned_inspector
       ${clause}
       ORDER BY c.claim_date DESC, c.claim_no ASC
       LIMIT $${listValues.length - 1} OFFSET $${listValues.length}`,
      listValues
    );
    res.json({
      claims: claimsResult.rows,
      total: countResult.rows[0].total,
      page,
      limit,
      summary: summaryResult.rows[0]
    });
  }));

  app.post("/api/claims", authenticate, requireRole("Admin", "Staff"), asyncRoute(async (req, res) => {
    const { serial, model, city, date } = req.body || {};
    if (typeof serial !== "string" || serial.trim().length < 3 || serial.trim().length > 64 ||
        typeof model !== "string" || model.trim().length < 2 || model.trim().length > 80 ||
        typeof city !== "string" || city.trim().length < 2 || city.trim().length > 100 ||
        !validDate(date)) {
      throw fail(400, "Provide a valid serial number, model, city, and claim date.");
    }
    const claim = await withTransaction(async client => {
      const claimId = randomUUID();
      const inserted = await client.query(
        `WITH next_no AS (SELECT nextval('warranty_claim_no_seq') AS value)
         INSERT INTO warranty_claims
           (claim_id, claim_no, serial_no, battery_model, city, claim_date, status, created_by)
         SELECT $1, 'WC-' || lpad(value::text, 4, '0'), $2, $3, $4, $5, 'New', $6 FROM next_no
         RETURNING claim_id AS "claimId", claim_no AS "claimNo", serial_no AS serial,
                   battery_model AS model, city, claim_date::text AS date, status`,
        [claimId, serial.trim(), model.trim(), city.trim(), date, req.user.userId]
      );
      await client.query(
        `INSERT INTO claim_status_history
          (history_id, claim_id, changed_by, from_status, to_status, event_type, note)
         VALUES ($1, $2, $3, NULL, 'New', 'claim_created', 'Claim registered')`,
        [randomUUID(), claimId, req.user.userId]
      );
      return inserted.rows[0];
    });
    res.status(201).json({ claim });
  }));

  app.patch("/api/claims/:claimId/status", authenticate, asyncRoute(async (req, res) => {
    if (!UUID_PATTERN.test(req.params.claimId)) throw fail(400, "Invalid claim identifier.");
    const nextStatus = req.body?.status;
    const note = typeof req.body?.note === "string" ? req.body.note.trim().slice(0, 2000) : null;
    if (!STATUSES.includes(nextStatus)) throw fail(400, "Choose a valid claim status.");

    const claim = await withTransaction(async client => {
      const current = await getClaimById(client, req.params.claimId, true);
      if (!current) throw fail(404, "Claim not found.");
      if (!canTransitionClaim(req.user, current, nextStatus)) throw fail(403, "This role cannot make that claim transition.");
      const updated = await client.query(
        `UPDATE warranty_claims SET status = $1, updated_at = NOW()
         WHERE claim_id = $2
         RETURNING claim_id AS "claimId", claim_no AS "claimNo", serial_no AS serial,
                   battery_model AS model, city, claim_date::text AS date, status,
                   assigned_inspector AS "assignedInspector"`,
        [nextStatus, current.claimId]
      );
      await client.query(
        `INSERT INTO claim_status_history
          (history_id, claim_id, changed_by, from_status, to_status, event_type, note)
         VALUES ($1, $2, $3, $4, $5, 'status_change', $6)`,
        [randomUUID(), current.claimId, req.user.userId, current.status, nextStatus, note]
      );
      return updated.rows[0];
    });
    res.json({ claim });
  }));

  app.post("/api/claims/:claimId/inspection", authenticate, requireRole("Inspector"), asyncRoute(async (req, res) => {
    if (!UUID_PATTERN.test(req.params.claimId)) throw fail(400, "Invalid claim identifier.");
    const resultText = typeof req.body?.result === "string" ? req.body.result.trim() : "";
    if (resultText.length < 10 || resultText.length > 2000) {
      throw fail(400, "Inspection result must be between 10 and 2,000 characters.");
    }
    const claim = await withTransaction(async client => {
      const current = await getClaimById(client, req.params.claimId, true);
      if (!current) throw fail(404, "Claim not found.");
      if (current.assignedInspector !== req.user.userId || current.status !== "Inspection") {
        throw fail(403, "Only the assigned Inspector can submit results for an Inspection claim.");
      }
      const updated = await client.query(
        `UPDATE warranty_claims SET inspection_result = $1, updated_at = NOW()
         WHERE claim_id = $2
         RETURNING claim_id AS "claimId", claim_no AS "claimNo", serial_no AS serial,
                   battery_model AS model, city, claim_date::text AS date, status,
                   assigned_inspector AS "assignedInspector", inspection_result AS "inspectionResult"`,
        [resultText, current.claimId]
      );
      await client.query(
        `INSERT INTO claim_status_history
          (history_id, claim_id, changed_by, from_status, to_status, event_type, note)
         VALUES ($1, $2, $3, 'Inspection', 'Inspection', 'inspection_result', $4)`,
        [randomUUID(), current.claimId, req.user.userId, resultText]
      );
      return updated.rows[0];
    });
    res.json({ claim });
  }));

  app.patch("/api/claims/:claimId/assignee", authenticate, requireRole("Admin"), asyncRoute(async (req, res) => {
    if (!UUID_PATTERN.test(req.params.claimId)) throw fail(400, "Invalid claim identifier.");
    const inspectorId = req.body?.inspectorId;
    if (inspectorId !== null && !UUID_PATTERN.test(inspectorId)) throw fail(400, "Choose a valid Inspector.");
    const claim = await withTransaction(async client => {
      const current = await getClaimById(client, req.params.claimId, true);
      if (!current) throw fail(404, "Claim not found.");
      if (["Approved", "Rejected"].includes(current.status)) throw fail(409, "Terminal claims cannot be reassigned.");
      if (inspectorId) {
        const inspector = await client.query(
          "SELECT 1 FROM users WHERE user_id = $1 AND role = 'Inspector' AND is_active = TRUE",
          [inspectorId]
        );
        if (!inspector.rowCount) throw fail(400, "The selected Inspector is not active.");
      }
      await client.query(
        "UPDATE warranty_claims SET assigned_inspector = $1, updated_at = NOW() WHERE claim_id = $2",
        [inspectorId, current.claimId]
      );
      await client.query(
        `INSERT INTO claim_status_history
          (history_id, claim_id, changed_by, from_status, to_status, event_type, note)
         VALUES ($1, $2, $3, $4, $4, 'inspector_assigned', $5)`,
        [randomUUID(), current.claimId, req.user.userId, current.status, inspectorId || "Inspector unassigned"]
      );
      return getClaimById(client, current.claimId);
    });
    res.json({ claim });
  }));

  app.get("/api/claims/:claimId/history", authenticate, asyncRoute(async (req, res) => {
    if (!UUID_PATTERN.test(req.params.claimId)) throw fail(400, "Invalid claim identifier.");
    const claim = await getClaimById(pool, req.params.claimId);
    if (!claim) throw fail(404, "Claim not found.");
    if (!canViewClaim(req.user, claim)) throw fail(403, "You cannot view this claim.");
    const history = await pool.query(
      `SELECT h.history_id AS "historyId", h.from_status AS "fromStatus",
              h.to_status AS "toStatus", h.event_type AS "eventType", h.note,
              h.changed_at AS "changedAt", u.full_name AS "changedBy"
       FROM claim_status_history h
       JOIN users u ON u.user_id = h.changed_by
       WHERE h.claim_id = $1 ORDER BY h.changed_at DESC`,
      [req.params.claimId]
    );
    res.json({ history: history.rows });
  }));

  app.get("/api/users", authenticate, requireRole("Admin"), asyncRoute(async (req, res) => {
    const role = req.query.role;
    if (role && !ROLES.includes(role)) throw fail(400, "Unknown user role.");
    const result = await pool.query(
      `SELECT user_id AS "userId", email, full_name AS "fullName", role,
              is_active AS "isActive", created_at AS "createdAt"
       FROM users ${role ? "WHERE role = $1" : ""}
       ORDER BY full_name, email`,
      role ? [role] : []
    );
    res.json({ users: result.rows });
  }));

  app.post("/api/users", authenticate, requireRole("Admin"), asyncRoute(async (req, res) => {
    const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
    const fullName = typeof req.body?.fullName === "string" ? req.body.fullName.trim() : "";
    const password = typeof req.body?.password === "string" ? req.body.password : "";
    const role = req.body?.role;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 ||
        fullName.length < 2 || fullName.length > 120 ||
        password.length < 12 || password.length > 256 || !ROLES.includes(role)) {
      throw fail(400, "Provide a valid name, email, role, and password of at least 12 characters.");
    }
    const passwordHash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      `INSERT INTO users (user_id, email, full_name, password_hash, role)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING user_id AS "userId", email, full_name AS "fullName", role,
                 is_active AS "isActive", created_at AS "createdAt"`,
      [randomUUID(), email, fullName, passwordHash, role]
    );
    res.status(201).json({ user: result.rows[0] });
  }));

  app.patch("/api/users/:userId/active", authenticate, requireRole("Admin"), asyncRoute(async (req, res) => {
    if (!UUID_PATTERN.test(req.params.userId)) throw fail(400, "Invalid user identifier.");
    if (typeof req.body?.isActive !== "boolean") throw fail(400, "isActive must be true or false.");
    if (req.params.userId === req.user.userId && !req.body.isActive) throw fail(409, "You cannot deactivate your own account.");
    const result = await pool.query(
      `UPDATE users SET is_active = $1
       WHERE user_id = $2
       RETURNING user_id AS "userId", email, full_name AS "fullName", role,
                 is_active AS "isActive", created_at AS "createdAt"`,
      [req.body.isActive, req.params.userId]
    );
    if (!result.rowCount) throw fail(404, "User not found.");
    res.json({ user: result.rows[0] });
  }));

  app.get("/", (req, res) => res.sendFile(path.join(__dirname, "index.html")));
  app.get("/index.html", (req, res) => res.sendFile(path.join(__dirname, "index.html")));
  app.use("/api", (req, res) => res.status(404).json({ error: "API endpoint not found." }));
  app.use((req, res) => res.status(404).send("Not found."));
  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    if (error.code === "23505") return res.status(409).json({ error: "A record with that unique value already exists." });
    if (error.code === "23503") return res.status(400).json({ error: "The selected related record does not exist." });
    if (error.type === "entity.parse.failed") return res.status(400).json({ error: "Request body must be valid JSON." });
    const status = Number.isInteger(error.status) ? error.status : 500;
    if (status >= 500) console.error("Request failed:", error.message);
    return res.status(status).json({ error: status >= 500 ? "An unexpected server error occurred." : error.message });
  });
  return app;
}

function createDemoApp() {
  const app = express();
  configureSecurityHeaders(app);
  app.get("/", (req, res) => res.sendFile(path.join(__dirname, "index.html")));
  app.get("/index.html", (req, res) => res.sendFile(path.join(__dirname, "index.html")));
  app.use("/api", (req, res) => res.status(503).json({ error: "The demo server does not connect to the database API." }));
  app.use((req, res) => res.status(404).send("Not found."));
  return app;
}

function start() {
  const port = Number(process.env.PORT) || 3000;
  if (!process.env.DATABASE_URL && !process.env.JWT_SECRET) {
    const server = createDemoApp().listen(port, () => {
      console.log(`Megamp dashboard demo listening on port ${port}.`);
    });
    process.once("SIGINT", () => server.close(() => process.exit(0)));
    process.once("SIGTERM", () => server.close(() => process.exit(0)));
    return server;
  }
  if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required.");
  if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
    throw new Error("Set JWT_SECRET to at least 32 random characters.");
  }
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.PGSSL === "true" ? { rejectUnauthorized: true } : false,
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 5000
  });
  const app = createApp({ pool, jwtSecret: process.env.JWT_SECRET });
  const server = app.listen(port, () => {
    console.log(`Megamp dashboard listening on port ${port}.`);
  });
  const shutdown = () => {
    server.close(() => pool.end().then(() => process.exit(0)));
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

if (require.main === module) {
  try {
    start();
  } catch (error) {
    console.error(`Server startup failed: ${error.message}`);
    process.exitCode = 1;
  }
}

module.exports = { createApp, createDemoApp, validDate };
