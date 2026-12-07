"use strict";

require("dotenv").config();
const { randomUUID } = require("node:crypto");
const { Pool } = require("pg");

const sampleClaims = [
  ["WC-1001", "MB12-240518-0042", "MB-12V-100Ah", "Mysuru", "2026-11-28", "Inspection"],
  ["WC-1002", "MB12-240601-0187", "MB-12V-75Ah", "Pune", "2026-12-01", "New"],
  ["WC-1003", "MB24-240422-0091", "MB-24V-150Ah", "Coimbatore", "2026-11-26", "Approved"],
  ["WC-1004", "MB12-240307-0314", "MB-12V-150Ah", "Jaipur", "2026-11-24", "Rejected"],
  ["WC-1005", "MB12-240729-0068", "MB-12V-100Ah", "Hyderabad", "2026-12-02", "New"],
  ["WC-1006", "MB06-240215-0246", "MB-6V-180Ah", "Kochi", "2026-11-20", "Inspection"],
  ["WC-1007", "MB12-240512-0113", "MB-12V-75Ah", "Ahmedabad", "2026-11-18", "Approved"],
  ["WC-1008", "MB24-240804-0039", "MB-24V-200Ah", "Nagpur", "2026-12-03", "New"],
  ["WC-1009", "MB12-240118-0275", "MB-12V-100Ah", "Bengaluru", "2026-11-16", "Rejected"],
  ["WC-1010", "MB12-240630-0152", "MB-12V-150Ah", "Lucknow", "2026-11-30", "Inspection"],
  ["WC-1011", "MB06-240525-0084", "MB-6V-150Ah", "Surat", "2026-11-14", "New"],
  ["WC-1012", "MB12-240410-0219", "MB-12V-100Ah", "Chandigarh", "2026-11-12", "Approved"],
  ["WC-1013", "MB24-240713-0057", "MB-24V-150Ah", "Visakhapatnam", "2026-11-29", "Inspection"],
  ["WC-1014", "MB12-240209-0331", "MB-12V-75Ah", "Indore", "2026-11-10", "Rejected"],
  ["WC-1015", "MB12-240821-0026", "MB-12V-100Ah", "Delhi", "2026-12-04", "New"]
];

async function main() {
  if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required.");
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.PGSSL === "true" ? { rejectUnauthorized: true } : false
  });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const admin = await client.query("SELECT user_id FROM users WHERE role = 'Admin' AND is_active = TRUE ORDER BY created_at LIMIT 1");
    if (!admin.rowCount) throw new Error("Create an Admin first with npm run db:bootstrap.");
    const inspector = await client.query("SELECT user_id FROM users WHERE role = 'Inspector' AND is_active = TRUE ORDER BY created_at LIMIT 1");
    for (const [claimNo, serial, model, city, date, status] of sampleClaims) {
      const claimId = randomUUID();
      const insert = await client.query(
        `INSERT INTO warranty_claims
          (claim_id, claim_no, serial_no, battery_model, city, claim_date, status, created_by, assigned_inspector)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
         ON CONFLICT (claim_no) DO NOTHING
         RETURNING claim_id`,
        [claimId, claimNo, serial, model, city, date, status, admin.rows[0].user_id, inspector.rows[0]?.user_id || null]
      );
      if (insert.rowCount) {
        await client.query(
          `INSERT INTO claim_status_history
            (history_id, claim_id, changed_by, from_status, to_status, event_type, note)
           VALUES ($1,$2,$3,NULL,$4,'claim_created','Sample data')`,
          [randomUUID(), claimId, admin.rows[0].user_id, status]
        );
      }
    }
    await client.query("COMMIT");
    console.log("Sample claims seeded (existing claim numbers were left unchanged).");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
    await pool.end();
  }
}

main().catch(error => {
  console.error(`Sample seed failed: ${error.message}`);
  process.exitCode = 1;
});
