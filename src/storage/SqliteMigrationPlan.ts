export const WINHOOD_SQLITE_SCHEMA_SQL = `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  category TEXT,
  objective TEXT,
  default_quality_gate_id TEXT,
  payload_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS softwares (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  version TEXT,
  encrypted_source_envelope TEXT,
  encryption_key_id TEXT,
  payload_json TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS benchmark_runs (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  branch_name TEXT DEFAULT 'main',
  commit_sha TEXT,
  status TEXT NOT NULL,
  quality_gate_passed INTEGER NOT NULL DEFAULT 0,
  new_code_gate_passed INTEGER,
  signed_manifest_json TEXT,
  payload_json TEXT,
  started_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES benchmark_runs(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  cwe_id TEXT,
  category TEXT NOT NULL,
  severity TEXT NOT NULL,
  file_path TEXT NOT NULL,
  line_number INTEGER NOT NULL DEFAULT 0,
  is_new_code INTEGER NOT NULL DEFAULT 0,
  triage_status TEXT NOT NULL DEFAULT 'OPEN',
  encrypted_snippet TEXT,
  inherited_from_run_id TEXT,
  payload_json TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS issue_triage_decisions (
  project_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  lifecycle_state TEXT NOT NULL,
  validation_status TEXT NOT NULL,
  rationale TEXT,
  reviewed_by TEXT NOT NULL,
  reviewed_at TEXT NOT NULL,
  expires_at TEXT,
  source_run_id TEXT,
  rule_id TEXT,
  PRIMARY KEY (project_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS security_hotspot_reviews (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('TO_REVIEW', 'ACKNOWLEDGED', 'FIXED', 'SAFE')),
  comment TEXT NOT NULL DEFAULT '',
  reviewer TEXT NOT NULL,
  reviewed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_project_branch ON benchmark_runs(project_id, branch_name, completed_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_project_fp ON findings(project_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_findings_run_sev ON findings(run_id, severity, is_new_code);
CREATE INDEX IF NOT EXISTS idx_triage_project_exp ON issue_triage_decisions(project_id, expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_hotspot_reviews_project_fp ON security_hotspot_reviews(project_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_hotspot_reviews_project_status ON security_hotspot_reviews(project_id, status);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT NOT NULL,
  action TEXT NOT NULL,
  domain TEXT NOT NULL,
  actor_id TEXT,
  target TEXT,
  details TEXT,
  payload_json TEXT
);

CREATE TABLE IF NOT EXISTS workspace_kv_store (
  key TEXT PRIMARY KEY,
  encrypted_envelope TEXT,
  plain_json TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS forensic_dissections (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES benchmark_runs(id) ON DELETE CASCADE,
  software_id TEXT NOT NULL,
  software_name TEXT NOT NULL,
  forensic_report_sha256 TEXT NOT NULL,
  summary_json TEXT NOT NULL,
  report_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_forensic_dissections_run_sw ON forensic_dissections(run_id, software_id);
CREATE INDEX IF NOT EXISTS idx_forensic_dissections_run ON forensic_dissections(run_id);

CREATE TABLE IF NOT EXISTS quality_gate_history (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  project_version TEXT NOT NULL,
  ncd_mode TEXT NOT NULL CHECK (ncd_mode IN ('PREVIOUS_VERSION', 'NUMBER_OF_DAYS', 'SPECIFIC_DATE')),
  gate_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PASSED', 'BLOCKED', 'APPROVED_WITH_RESERVATIONS', 'NOT_COMPUTED')),
  new_issues_count INTEGER NOT NULL DEFAULT 0,
  security_review_rating TEXT NOT NULL,
  coverage_percent REAL,
  duplication_percent REAL,
  ai_code_detected INTEGER NOT NULL DEFAULT 0,
  evaluated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_qg_history_project_eval ON quality_gate_history(project_id, evaluated_at DESC);

CREATE TABLE IF NOT EXISTS ai_conversations (
  id TEXT PRIMARY KEY,
  project_id TEXT,
  software_id TEXT,
  run_id TEXT,
  finding_id TEXT,
  provider TEXT NOT NULL DEFAULT 'ollama',
  model TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT 'Nova Conversa WinHood',
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  summary_text TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_conversations_run ON ai_conversations(run_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_conversations_project ON ai_conversations(project_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS ai_messages (
  id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  provider TEXT,
  model TEXT,
  tool_calls_json TEXT,
  references_json TEXT,
  metadata_json TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (conversation_id) REFERENCES ai_conversations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ai_messages_conv_created ON ai_messages(conversation_id, created_at ASC);
`;


