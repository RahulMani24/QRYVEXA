import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const dataDir = path.resolve(process.cwd(), 'data');
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

const dbPath = path.join(dataDir, 'qryvexa.db');
export const db = new DatabaseSync(dbPath, { enableForeignKeyConstraints: true });

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    created_at TEXT NOT NULL,
    last_login_at TEXT
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    ecosystem TEXT NOT NULL DEFAULT 'mixed',
    source_type TEXT NOT NULL DEFAULT 'upload',
    repository_url TEXT NOT NULL DEFAULT '',
    is_sample_fixture INTEGER NOT NULL DEFAULT 0,
    risk_score REAL NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'NONE',
    last_scan_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    triggered_by TEXT NOT NULL,
    status TEXT NOT NULL,
    source_label TEXT NOT NULL,
    is_sample_fixture INTEGER NOT NULL DEFAULT 0,
    osv_query_mode TEXT NOT NULL DEFAULT 'live',
    total_files INTEGER NOT NULL DEFAULT 0,
    total_components INTEGER NOT NULL DEFAULT 0,
    vuln_count INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    secrets_count INTEGER NOT NULL DEFAULT 0,
    integrity_violations INTEGER NOT NULL DEFAULT 0,
    malicious_indicators INTEGER NOT NULL DEFAULT 0,
    risk_score REAL NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'NONE',
    config_json TEXT NOT NULL DEFAULT '{}',
    engine_timings_json TEXT NOT NULL DEFAULT '{}',
    started_at TEXT NOT NULL,
    completed_at TEXT,
    error_message TEXT,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS components (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    purl TEXT NOT NULL,
    dependency_type TEXT NOT NULL,
    manifest_file TEXT NOT NULL,
    license TEXT NOT NULL DEFAULT 'UNKNOWN',
    sha256 TEXT NOT NULL DEFAULT '',
    provenance_status TEXT NOT NULL DEFAULT 'UNVERIFIED',
    cosign_status TEXT NOT NULL DEFAULT 'NOT_PRESENT',
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS sboms (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'CycloneDX',
    spec_version TEXT NOT NULL DEFAULT '1.5',
    serial_number TEXT NOT NULL,
    component_count INTEGER NOT NULL DEFAULT 0,
    bom_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    engine TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    package_name TEXT NOT NULL DEFAULT '',
    package_version TEXT NOT NULL DEFAULT '',
    ecosystem TEXT NOT NULL DEFAULT '',
    cve_id TEXT NOT NULL DEFAULT '',
    osv_id TEXT NOT NULL DEFAULT '',
    cvss_score REAL NOT NULL DEFAULT 0,
    fixed_version TEXT NOT NULL DEFAULT '',
    file_path TEXT NOT NULL DEFAULT '',
    line_number INTEGER NOT NULL DEFAULT 0,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    corroborated_by TEXT NOT NULL DEFAULT '',
    dedup_group TEXT NOT NULL,
    remediation TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'OPEN',
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS dependency_edges (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    source_node TEXT NOT NULL,
    target_node TEXT NOT NULL,
    relationship TEXT NOT NULL DEFAULT 'depends_on',
    depth INTEGER NOT NULL DEFAULT 1,
    is_vulnerable_path INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS integrity_baselines (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    file_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0,
    cosign_verified INTEGER NOT NULL DEFAULT 0,
    baseline_status TEXT NOT NULL DEFAULT 'VERIFIED',
    previous_sha256 TEXT NOT NULL DEFAULT '',
    recorded_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS risk_assessments (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL,
    overall_score REAL NOT NULL,
    risk_level TEXT NOT NULL,
    raw_finding_count INTEGER NOT NULL,
    deduplicated_finding_count INTEGER NOT NULL,
    breakdown_json TEXT NOT NULL,
    top_factors_json TEXT NOT NULL,
    summary TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    finding_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    assigned_to TEXT NOT NULL DEFAULT '',
    recommended_action TEXT NOT NULL DEFAULT '',
    approved_action TEXT NOT NULL DEFAULT '',
    approval_by TEXT NOT NULL DEFAULT '',
    approval_at TEXT,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    title TEXT NOT NULL,
    report_type TEXT NOT NULL DEFAULT 'executive_security',
    ai_provider TEXT NOT NULL DEFAULT 'deterministic',
    executive_summary TEXT NOT NULL,
    evidence_grounded_analysis TEXT NOT NULL,
    recommendations_json TEXT NOT NULL,
    generated_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL DEFAULT '',
    user_email TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    ip_address TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_projects_owner ON projects(owner_id);
  CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id);
  CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
  CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
  CREATE INDEX IF NOT EXISTS idx_components_scan ON components(scan_id);
  CREATE INDEX IF NOT EXISTS idx_edges_scan ON dependency_edges(scan_id);
  CREATE INDEX IF NOT EXISTS idx_baselines_project ON integrity_baselines(project_id);
  CREATE INDEX IF NOT EXISTS idx_incidents_project ON incidents(project_id);
  CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
`);

export interface AppSettings {
  osvLiveEnabled: boolean;
  maxUploadMb: number;
  maxArchiveFiles: number;
  maxDecompressedMb: number;
  maxCompressionRatio: number;
  ollamaBaseUrl: string;
  ollamaModel: string;
  aiExplanationMode: 'auto' | 'gemini' | 'ollama' | 'deterministic';
  requireApprovalForBaselineUpdate: boolean;
  requireApprovalForIncidentRemediation: boolean;
}

export const DEFAULT_SETTINGS: AppSettings = {
  osvLiveEnabled: true,
  maxUploadMb: 15,
  maxArchiveFiles: 2500,
  maxDecompressedMb: 50,
  maxCompressionRatio: 100,
  ollamaBaseUrl: process.env.OLLAMA_BASE_URL || 'http://127.0.0.1:11434',
  ollamaModel: 'llama3.1:8b',
  aiExplanationMode: 'auto',
  requireApprovalForBaselineUpdate: true,
  requireApprovalForIncidentRemediation: true,
};

export function getAppSettings(): AppSettings {
  const row = db.prepare('SELECT value_json FROM settings WHERE key = ?').get('scanner_config') as
    | { value_json: string }
    | undefined;
  if (!row) {
    return { ...DEFAULT_SETTINGS };
  }
  try {
    return { ...DEFAULT_SETTINGS, ...JSON.parse(row.value_json) };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

export function saveAppSettings(next: Partial<AppSettings>, updatedBy: string): AppSettings {
  const merged = { ...getAppSettings(), ...next };
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO settings (key, value_json, updated_by, updated_at)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_by = excluded.updated_by, updated_at = excluded.updated_at`
  ).run('scanner_config', JSON.stringify(merged), updatedBy, now);
  return merged;
}

export function recordAuditLog(params: {
  userId?: string;
  userEmail?: string;
  action: string;
  resourceType: string;
  resourceId?: string;
  details?: Record<string, unknown>;
  ipAddress?: string;
}) {
  const id = crypto.randomUUID();
  db.prepare(
    `INSERT INTO audit_logs (id, user_id, user_email, action, resource_type, resource_id, details_json, ip_address, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    id,
    params.userId ?? '',
    params.userEmail ?? '',
    params.action,
    params.resourceType,
    params.resourceId ?? '',
    JSON.stringify(params.details ?? {}),
    params.ipAddress ?? '',
    new Date().toISOString()
  );
}
