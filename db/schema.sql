BEGIN;

CREATE TABLE IF NOT EXISTS users (
  user_id UUID PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('Admin', 'Inspector', 'Staff')),
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  session_version INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (email = LOWER(email))
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 0;

CREATE SEQUENCE IF NOT EXISTS warranty_claim_no_seq START WITH 1016;

CREATE TABLE IF NOT EXISTS warranty_claims (
  claim_id UUID PRIMARY KEY,
  claim_no TEXT NOT NULL UNIQUE,
  serial_no TEXT NOT NULL,
  battery_model TEXT NOT NULL,
  city TEXT NOT NULL,
  claim_date DATE NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('New', 'Inspection', 'Approved', 'Rejected')),
  created_by UUID NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT,
  assigned_inspector UUID REFERENCES users(user_id) ON DELETE SET NULL,
  inspection_result TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS claim_status_history (
  history_id UUID PRIMARY KEY,
  claim_id UUID NOT NULL REFERENCES warranty_claims(claim_id) ON DELETE RESTRICT,
  changed_by UUID NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT,
  from_status TEXT CHECK (from_status IN ('New', 'Inspection', 'Approved', 'Rejected')),
  to_status TEXT NOT NULL CHECK (to_status IN ('New', 'Inspection', 'Approved', 'Rejected')),
  event_type TEXT NOT NULL DEFAULT 'status_change'
    CHECK (event_type IN ('claim_created', 'status_change', 'inspection_result', 'inspector_assigned')),
  note TEXT,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS warranty_claims_status_date_idx
  ON warranty_claims (status, claim_date DESC);
CREATE INDEX IF NOT EXISTS warranty_claims_creator_date_idx
  ON warranty_claims (created_by, claim_date DESC);
CREATE INDEX IF NOT EXISTS warranty_claims_inspector_date_idx
  ON warranty_claims (assigned_inspector, claim_date DESC);
CREATE INDEX IF NOT EXISTS claim_status_history_claim_date_idx
  ON claim_status_history (claim_id, changed_at DESC);

COMMIT;
