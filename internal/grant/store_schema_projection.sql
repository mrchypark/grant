CREATE TABLE IF NOT EXISTS provider_authz_projection (
  partition_id TEXT NOT NULL,
  entry_key TEXT NOT NULL,
  entry_kind TEXT NOT NULL,
  organization_id TEXT,
  subject_type TEXT,
  subject_id TEXT,
  application_id TEXT,
  action_id TEXT,
  resource_type TEXT,
  resource_id TEXT,
  allow INTEGER NOT NULL,
  valid_from TEXT,
  valid_until TEXT,
  payload_json TEXT,
  PRIMARY KEY (partition_id, entry_key)
);
