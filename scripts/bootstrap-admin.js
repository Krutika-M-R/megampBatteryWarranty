"use strict";

require("dotenv").config();
const { randomUUID } = require("node:crypto");
const bcrypt = require("bcryptjs");
const { Pool } = require("pg");

async function main() {
  const { DATABASE_URL, BOOTSTRAP_ADMIN_EMAIL, BOOTSTRAP_ADMIN_NAME, BOOTSTRAP_ADMIN_PASSWORD } = process.env;
  if (!DATABASE_URL) throw new Error("DATABASE_URL is required.");
  if (!BOOTSTRAP_ADMIN_EMAIL || !BOOTSTRAP_ADMIN_NAME || !BOOTSTRAP_ADMIN_PASSWORD) {
    throw new Error("Set BOOTSTRAP_ADMIN_EMAIL, BOOTSTRAP_ADMIN_NAME, and BOOTSTRAP_ADMIN_PASSWORD.");
  }
  if (BOOTSTRAP_ADMIN_PASSWORD.length < 14) throw new Error("The initial admin password must be at least 14 characters.");

  const pool = new Pool({
    connectionString: DATABASE_URL,
    ssl: process.env.PGSSL === "true" ? { rejectUnauthorized: true } : false
  });
  try {
    const existing = await pool.query("SELECT 1 FROM users WHERE role = 'Admin' LIMIT 1");
    if (existing.rowCount) throw new Error("An Admin already exists; bootstrap is a one-time operation.");
    const passwordHash = await bcrypt.hash(BOOTSTRAP_ADMIN_PASSWORD, 12);
    await pool.query(
      `INSERT INTO users (user_id, email, full_name, password_hash, role)
       VALUES ($1, $2, $3, $4, 'Admin')`,
      [randomUUID(), BOOTSTRAP_ADMIN_EMAIL.trim().toLowerCase(), BOOTSTRAP_ADMIN_NAME.trim(), passwordHash]
    );
    console.log("Initial Admin account created.");
  } finally {
    await pool.end();
  }
}

main().catch(error => {
  console.error(`Admin bootstrap failed: ${error.message}`);
  process.exitCode = 1;
});
