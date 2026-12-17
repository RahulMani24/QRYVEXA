import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import rateLimit from 'express-rate-limit';
import multer from 'multer';
import {
  type AuthenticatedRequest,
  createSession,
  getUserCount,
  hasEnvAdminPasscode,
  hashPassword,
  isValidEmail,
  requireAuth,
  revokeSession,
  sanitizeEmail,
  verifyEnvAdminPasscode,
  verifyPassword,
} from './server/auth.ts';
import { generateEvidenceGroundedReport } from './server/ai.ts';
import { db, getAppSettings, recordAuditLog, saveAppSettings } from './server/db.ts';
import { executeDeriveraScan } from './server/engines/derivera.ts';
import { getSampleFixtureFiles, SAMPLE_FIXTURE_METADATA } from './server/fixtures/sampleProject.ts';
import { safelyIngestSingleFile, safelyIngestZipBuffer } from './server/security/uploadGuard.ts';

const PORT = 3000;
const app = express();
app.set('trust proxy', 1);

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

app.use(express.json({ limit: '2mb' }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 40,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Please try again later.' },
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 180,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'API rate limit exceeded. Please slow down requests.' },
});

app.use('/api/auth', authLimiter);
app.use('/api', apiLimiter);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 15 * 1024 * 1024,
    files: 1,
  },
});

function getClientIp(req: express.Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string') return fwd.split(',')[0].trim();
  return req.ip || '';
}

function getAuthorizedProject(projectId: string, req: AuthenticatedRequest) {
  const project = db.prepare('SELECT * FROM projects WHERE id = ?').get(projectId) as
    | Record<string, unknown>
    | undefined;
  if (!project) return null;
  if (req.user?.role === 'admin' || project.owner_id === req.user?.id) {
    return project;
  }
  return 'FORBIDDEN';
}

// ==========================================
// 1. AUTHENTICATION & BOOTSTRAP ROUTES
// ==========================================

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'qryvexa-derivera' });
});

app.get('/api/auth/bootstrap-status', (_req, res) => {
  const userCount = getUserCount();
  res.json({
    needsAdminBootstrap: userCount === 0 && !hasEnvAdminPasscode(),
    envPasscodeConfigured: hasEnvAdminPasscode(),
    totalUsers: userCount,
  });
});

app.post('/api/auth/bootstrap-admin', (req, res) => {
  if (hasEnvAdminPasscode()) {
    res.status(409).json({ error: 'Environment admin passcode is active; bootstrap endpoint locked.' });
    return;
  }
  if (getUserCount() > 0) {
    res.status(409).json({ error: 'Admin account already initialized.' });
    return;
  }

  const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
  const email = sanitizeEmail(req.body?.email);
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (name.length < 2 || name.length > 80) {
    res.status(400).json({ error: 'Name must be between 2 and 80 characters.' });
    return;
  }
  if (!isValidEmail(email)) {
    res.status(400).json({ error: 'Please provide a valid email address.' });
    return;
  }
  if (password.length < 8 || password.length > 128) {
    res.status(400).json({ error: 'Password must be between 8 and 128 characters.' });
    return;
  }

  const userId = crypto.randomUUID();
  const now = new Date().toISOString();
  const passwordHash = hashPassword(password);

  db.prepare(
    `INSERT INTO users (id, name, email, password_hash, role, created_at, last_login_at)
     VALUES (?, ?, ?, ?, 'admin', ?, ?)`
  ).run(userId, name, email, passwordHash, now, now);

  const token = createSession(userId);
  recordAuditLog({
    userId,
    userEmail: email,
    action: 'ADMIN_BOOTSTRAPPED',
    resourceType: 'user',
    resourceId: userId,
    ipAddress: getClientIp(req),
  });

  res.status(201).json({
    token,
    user: { id: userId, name, email, role: 'admin', createdAt: now },
  });
});

app.post('/api/auth/register', (req, res) => {
  const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
  const email = sanitizeEmail(req.body?.email);
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (name.length < 2 || name.length > 80) {
    res.status(400).json({ error: 'Name must be between 2 and 80 characters.' });
    return;
  }
  if (!isValidEmail(email)) {
    res.status(400).json({ error: 'Please enter a valid email address.' });
    return;
  }
  if (password.length < 8 || password.length > 128) {
    res.status(400).json({ error: 'Password must be at least 8 characters long.' });
    return;
  }

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }

  const role = getUserCount() === 0 ? 'admin' : 'analyst';
  const userId = crypto.randomUUID();
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO users (id, name, email, password_hash, role, created_at, last_login_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(userId, name, email, hashPassword(password), role, now, now);

  const token = createSession(userId);
  recordAuditLog({
    userId,
    userEmail: email,
    action: 'USER_REGISTERED',
    resourceType: 'user',
    resourceId: userId,
    details: { role },
    ipAddress: getClientIp(req),
  });

  res.status(201).json({
    token,
    user: { id: userId, name, email, role, createdAt: now },
  });
});

app.post('/api/auth/login', (req, res) => {
  const email = sanitizeEmail(req.body?.email);
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!email || !password) {
    res.status(400).json({ error: 'Email and password are required.' });
    return;
  }

  // Optional environment admin passcode override
  if (hasEnvAdminPasscode() && verifyEnvAdminPasscode(password)) {
    let admin = db.prepare(`SELECT * FROM users WHERE email = ?`).get(email) as
      | { id: string; name: string; email: string; role: 'admin' | 'analyst'; created_at: string }
      | undefined;

    if (!admin) {
      const userId = crypto.randomUUID();
      const now = new Date().toISOString();
      db.prepare(
        `INSERT INTO users (id, name, email, password_hash, role, created_at, last_login_at)
         VALUES (?, ?, ?, ?, 'admin', ?, ?)`
      ).run(userId, 'Security Administrator', email, hashPassword(password), now, now);
      admin = { id: userId, name: 'Security Administrator', email, role: 'admin', created_at: now };
    }
    const token = createSession(admin.id);
    recordAuditLog({
      userId: admin.id,
      userEmail: admin.email,
      action: 'AUTH_LOGIN',
      resourceType: 'session',
      ipAddress: getClientIp(req),
    });
    res.json({
      token,
      user: {
        id: admin.id,
        name: admin.name,
        email: admin.email,
        role: admin.role,
        createdAt: admin.created_at,
      },
    });
    return;
  }

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email) as
    | {
        id: string;
        name: string;
        email: string;
        password_hash: string;
        role: 'admin' | 'analyst';
        created_at: string;
      }
    | undefined;

  if (!user || !verifyPassword(password, user.password_hash)) {
    recordAuditLog({
      userEmail: email,
      action: 'AUTH_LOGIN_FAILED',
      resourceType: 'session',
      ipAddress: getClientIp(req),
    });
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  const now = new Date().toISOString();
  db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(now, user.id);
  const token = createSession(user.id);

  recordAuditLog({
    userId: user.id,
    userEmail: user.email,
    action: 'AUTH_LOGIN',
    resourceType: 'session',
    ipAddress: getClientIp(req),
  });

  res.json({
    token,
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      createdAt: user.created_at,
    },
  });
});

app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
  res.json({ user: req.user });
});

app.post('/api/auth/logout', requireAuth, (req: AuthenticatedRequest, res) => {
  if (req.authTokenHash) {
    revokeSession(req.authTokenHash, req.user, getClientIp(req));
  }
  res.json({ ok: true });
});

app.post('/api/auth/change-password', requireAuth, (req: AuthenticatedRequest, res) => {
  const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
  const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';

  if (newPassword.length < 8 || newPassword.length > 128) {
    res.status(400).json({ error: 'New password must be between 8 and 128 characters.' });
    return;
  }

  const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user!.id) as
    | { password_hash: string }
    | undefined;
  if (!row || !verifyPassword(currentPassword, row.password_hash)) {
    res.status(401).json({ error: 'Current password is incorrect.' });
    return;
  }

  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(newPassword), req.user!.id);
  recordAuditLog({
    userId: req.user!.id,
    userEmail: req.user!.email,
    action: 'PASSWORD_CHANGED',
    resourceType: 'user',
    resourceId: req.user!.id,
    ipAddress: getClientIp(req),
  });

  res.json({ ok: true });
});

// ==========================================
// 2. DASHBOARD & OVERVIEW
// ==========================================

app.get('/api/dashboard', requireAuth, (req: AuthenticatedRequest, res) => {
  const isAdmin = req.user!.role === 'admin';
  const projects = isAdmin
    ? db.prepare('SELECT * FROM projects ORDER BY updated_at DESC').all()
    : db.prepare('SELECT * FROM projects WHERE owner_id = ? ORDER BY updated_at DESC').all(req.user!.id);

  const recentScans = isAdmin
    ? db
        .prepare(
          `SELECT s.*, p.name AS project_name FROM scans s JOIN projects p ON p.id = s.project_id ORDER BY s.started_at DESC LIMIT 12`
        )
        .all()
    : db
        .prepare(
          `SELECT s.*, p.name AS project_name FROM scans s JOIN projects p ON p.id = s.project_id WHERE p.owner_id = ? ORDER BY s.started_at DESC LIMIT 12`
        )
        .all(req.user!.id);

  const latestFindings = isAdmin
    ? db
        .prepare(
          `SELECT f.*, p.name AS project_name FROM findings f JOIN projects p ON p.id = f.project_id ORDER BY f.created_at DESC LIMIT 200`
        )
        .all()
    : db
        .prepare(
          `SELECT f.*, p.name AS project_name FROM findings f JOIN projects p ON p.id = f.project_id WHERE p.owner_id = ? ORDER BY f.created_at DESC LIMIT 200`
        )
        .all(req.user!.id);

  const openIncidents = isAdmin
    ? db
        .prepare(
          `SELECT i.*, p.name AS project_name FROM incidents i JOIN projects p ON p.id = i.project_id WHERE i.status != 'RESOLVED' ORDER BY i.created_at DESC LIMIT 10`
        )
        .all()
    : db
        .prepare(
          `SELECT i.*, p.name AS project_name FROM incidents i JOIN projects p ON p.id = i.project_id WHERE p.owner_id = ? AND i.status != 'RESOLVED' ORDER BY i.created_at DESC LIMIT 10`
        )
        .all(req.user!.id);

  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const engineCounts: Record<string, number> = { D3: 0, D4: 0, D5: 0, D6: 0 };
  for (const f of latestFindings as Array<{ severity: keyof typeof severityCounts; engine: string }>) {
    if (f.severity in severityCounts) severityCounts[f.severity]++;
    engineCounts[f.engine] = (engineCounts[f.engine] || 0) + 1;
  }

  const totalComponentsRow = isAdmin
    ? (db.prepare(`SELECT COALESCE(SUM(total_components), 0) AS total FROM scans WHERE id IN (SELECT last_scan_id FROM projects WHERE last_scan_id IS NOT NULL)`).get() as { total: number })
    : (db.prepare(`SELECT COALESCE(SUM(total_components), 0) AS total FROM scans WHERE id IN (SELECT last_scan_id FROM projects WHERE owner_id = ? AND last_scan_id IS NOT NULL)`).get(req.user!.id) as { total: number });

  res.json({
    summary: {
      totalProjects: projects.length,
      totalScans: recentScans.length,
      totalComponents: Number(totalComponentsRow?.total || 0),
      openIncidentsCount: openIncidents.length,
      severityCounts,
      engineCounts,
    },
    projects,
    recentScans,
    openIncidents,
  });
});

// ==========================================
// 3. PROJECT MANAGEMENT & UPLOADS
// ==========================================

app.get('/api/projects', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows =
    req.user!.role === 'admin'
      ? db.prepare('SELECT * FROM projects ORDER BY updated_at DESC').all()
      : db.prepare('SELECT * FROM projects WHERE owner_id = ? ORDER BY updated_at DESC').all(req.user!.id);
  res.json({ projects: rows });
});

app.post('/api/projects', requireAuth, (req: AuthenticatedRequest, res) => {
  const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
  const description = typeof req.body?.description === 'string' ? req.body.description.trim() : '';
  const ecosystem = typeof req.body?.ecosystem === 'string' ? req.body.ecosystem.trim() : 'mixed';
  const repositoryUrl = typeof req.body?.repositoryUrl === 'string' ? req.body.repositoryUrl.trim() : '';

  if (name.length < 2 || name.length > 100) {
    res.status(400).json({ error: 'Project name must be between 2 and 100 characters.' });
    return;
  }

  const id = crypto.randomUUID();
  const slug = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 64);
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO projects (id, owner_id, name, slug, description, ecosystem, source_type, repository_url, is_sample_fixture, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, 'upload', ?, 0, ?, ?)`
  ).run(id, req.user!.id, name, slug || 'project', description, ecosystem, repositoryUrl, now, now);

  recordAuditLog({
    userId: req.user!.id,
    userEmail: req.user!.email,
    action: 'PROJECT_CREATED',
    resourceType: 'project',
    resourceId: id,
    details: { name, ecosystem },
    ipAddress: getClientIp(req),
  });

  const project = db.prepare('SELECT * FROM projects WHERE id = ?').get(id);
  res.status(201).json({ project });
});

app.get('/api/projects/:projectId', requireAuth, (req: AuthenticatedRequest, res) => {
  const project = getAuthorizedProject(String(req.params.projectId), req);
  if (project === null) {
    res.status(404).json({ error: 'Project not found.' });
    return;
  }
  if (project === 'FORBIDDEN') {
    res.status(403).json({ error: 'Access denied to this project.' });
    return;
  }

  const scans = db
    .prepare('SELECT * FROM scans WHERE project_id = ? ORDER BY started_at DESC LIMIT 20')
    .all(String(req.params.projectId));

  const latestScanId = (project as { last_scan_id?: string }).last_scan_id;
  const riskAssessment = latestScanId
    ? db.prepare('SELECT * FROM risk_assessments WHERE scan_id = ?').get(latestScanId)
    : null;

  res.json({ project, scans, riskAssessment });
});

app.delete('/api/projects/:projectId', requireAuth, (req: AuthenticatedRequest, res) => {
  const projectId = String(req.params.projectId);
  const project = getAuthorizedProject(projectId, req);
  if (project === null) {
    res.status(404).json({ error: 'Project not found.' });
    return;
  }
  if (project === 'FORBIDDEN') {
    res.status(403).json({ error: 'Access denied to delete this project.' });
    return;
  }

  db.prepare('DELETE FROM projects WHERE id = ?').run(projectId);
  recordAuditLog({
    userId: req.user!.id,
    userEmail: req.user!.email,
    action: 'PROJECT_DELETED',
    resourceType: 'project',
    resourceId: projectId,
    ipAddress: getClientIp(req),
  });
  res.json({ ok: true });
});

// Upload ZIP or Manifest and execute DERIVERA scan
app.post('/api/projects/:projectId/scan-upload', requireAuth, upload.single('archive'), async (req: AuthenticatedRequest, res) => {
  const projectId = String(req.params.projectId);
  const project = getAuthorizedProject(projectId, req);
  if (project === null) {
    res.status(404).json({ error: 'Project not found.' });
    return;
  }
  if (project === 'FORBIDDEN') {
    res.status(403).json({ error: 'Access denied to this project.' });
    return;
  }

  if (!req.file) {
    res.status(400).json({ error: 'Please select a .zip archive or manifest file (package.json, package-lock.json, requirements.txt, go.mod, Cargo.toml, pom.xml, Dockerfile).' });
    return;
  }

  const settings = getAppSettings();
  const limits = {
    maxUploadBytes: settings.maxUploadMb * 1024 * 1024,
    maxArchiveFiles: settings.maxArchiveFiles,
    maxDecompressedBytes: settings.maxDecompressedMb * 1024 * 1024,
    maxSingleFileBytes: 5 * 1024 * 1024,
    maxCompressionRatio: settings.maxCompressionRatio,
  };

  try {
    const isZip =
      req.file.originalname.toLowerCase().endsWith('.zip') ||
      req.file.mimetype === 'application/zip' ||
      req.file.mimetype === 'application/x-zip-compressed';

    const ingestion = isZip
      ? await safelyIngestZipBuffer(req.file.buffer, limits)
      : safelyIngestSingleFile(req.file.originalname, req.file.buffer, limits);

    if (ingestion.files.length === 0) {
      res.status(400).json({ error: 'No inspectable files or manifests were found in the uploaded payload.' });
      return;
    }

    const osvLiveFlag = req.body?.osvLiveEnabled !== undefined ? req.body.osvLiveEnabled === 'true' : settings.osvLiveEnabled;

    const result = await executeDeriveraScan({
      projectId,
      triggeredByUserId: req.user!.id,
      triggeredByEmail: req.user!.email,
      sourceLabel: req.file.originalname,
      isSampleFixture: false,
      files: ingestion.files,
      osvLiveEnabled: osvLiveFlag,
      ipAddress: getClientIp(req),
    });

    res.status(201).json({
      scan: result,
      ingestionSummary: {
        totalEntriesChecked: ingestion.totalEntriesChecked,
        filesIngested: ingestion.files.length,
        skippedBinaryOrOversized: ingestion.skippedBinaryOrOversized,
        warnings: ingestion.warnings,
      },
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Upload inspection failed.';
    recordAuditLog({
      userId: req.user!.id,
      userEmail: req.user!.email,
      action: 'UPLOAD_REJECTED',
      resourceType: 'project',
      resourceId: projectId,
      details: { reason: message, filename: req.file.originalname },
      ipAddress: getClientIp(req),
    });
    res.status(400).json({ error: message });
  }
});

// Run clearly labeled Sample Dataset Fixture through the REAL DERIVERA pipeline
app.post('/api/projects/sample-fixture/scan', requireAuth, async (req: AuthenticatedRequest, res) => {
  try {
    let fixtureProject = db
      .prepare('SELECT * FROM projects WHERE owner_id = ? AND is_sample_fixture = 1 LIMIT 1')
      .get(req.user!.id) as { id: string } | undefined;

    const now = new Date().toISOString();
    if (!fixtureProject) {
      const id = crypto.randomUUID();
      db.prepare(
        `INSERT INTO projects (id, owner_id, name, slug, description, ecosystem, source_type, is_sample_fixture, created_at, updated_at)
         VALUES (?, ?, ?, 'sample-supply-chain-fixture', ?, ?, 'sample_fixture', 1, ?, ?)`
      ).run(
        id,
        req.user!.id,
        SAMPLE_FIXTURE_METADATA.projectName,
        SAMPLE_FIXTURE_METADATA.description,
        SAMPLE_FIXTURE_METADATA.ecosystem,
        now,
        now
      );
      fixtureProject = { id };
    }

    const files = getSampleFixtureFiles();
    const osvLiveEnabled =
      typeof req.body?.osvLiveEnabled === 'boolean' ? req.body.osvLiveEnabled : getAppSettings().osvLiveEnabled;

    const result = await executeDeriveraScan({
      projectId: fixtureProject.id,
      triggeredByUserId: req.user!.id,
      triggeredByEmail: req.user!.email,
      sourceLabel: 'sample-supply-chain-fixture (Labeled Demo Dataset)',
      isSampleFixture: true,
      files,
      osvLiveEnabled,
      ipAddress: getClientIp(req),
    });

    res.status(201).json({ projectId: fixtureProject.id, scan: result });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to scan sample fixture.' });
  }
});

// ==========================================
// 4. SCANS, FINDINGS, SBOM, GRAPH, INTEGRITY, RISK
// ==========================================

app.get('/api/scans', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows =
    req.user!.role === 'admin'
      ? db
          .prepare(`SELECT s.*, p.name AS project_name FROM scans s JOIN projects p ON p.id = s.project_id ORDER BY s.started_at DESC LIMIT 50`)
          .all()
      : db
          .prepare(
            `SELECT s.*, p.name AS project_name FROM scans s JOIN projects p ON p.id = s.project_id WHERE p.owner_id = ? ORDER BY s.started_at DESC LIMIT 50`
          )
          .all(req.user!.id);
  res.json({ scans: rows });
});

app.get('/api/scans/:scanId', requireAuth, (req: AuthenticatedRequest, res) => {
  const scan = db
    .prepare(`SELECT s.*, p.name AS project_name, p.owner_id FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = ?`)
    .get(String(req.params.scanId)) as (Record<string, unknown> & { owner_id: string }) | undefined;

  if (!scan) {
    res.status(404).json({ error: 'Scan not found.' });
    return;
  }
  if (req.user!.role !== 'admin' && scan.owner_id !== req.user!.id) {
    res.status(403).json({ error: 'Access denied.' });
    return;
  }

  const findings = db.prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY cvss_score DESC').all(String(req.params.scanId));
  const components = db.prepare('SELECT * FROM components WHERE scan_id = ?').all(String(req.params.scanId));
  const riskAssessment = db.prepare('SELECT * FROM risk_assessments WHERE scan_id = ?').get(String(req.params.scanId));

  res.json({ scan, findings, components, riskAssessment });
});

app.get('/api/findings', requireAuth, (req: AuthenticatedRequest, res) => {
  const category = typeof req.query.category === 'string' ? req.query.category : '';
  const severity = typeof req.query.severity === 'string' ? req.query.severity : '';
  const projectId = typeof req.query.projectId === 'string' ? req.query.projectId : '';

  let sql = `SELECT f.*, p.name AS project_name, s.is_sample_fixture
             FROM findings f
             JOIN projects p ON p.id = f.project_id
             JOIN scans s ON s.id = f.scan_id
             WHERE 1=1`;
  const params: string[] = [];

  if (req.user!.role !== 'admin') {
    sql += ` AND p.owner_id = ?`;
    params.push(req.user!.id);
  }
  if (category) {
    sql += ` AND f.category = ?`;
    params.push(category);
  }
  if (severity) {
    sql += ` AND f.severity = ?`;
    params.push(severity);
  }
  if (projectId) {
    sql += ` AND f.project_id = ?`;
    params.push(projectId);
  }

  sql += ` ORDER BY f.created_at DESC LIMIT 300`;
  const rows = db.prepare(sql).all(...params);
  res.json({ findings: rows });
});

app.get('/api/sboms', requireAuth, (req: AuthenticatedRequest, res) => {
  const projectId = typeof req.query.projectId === 'string' ? req.query.projectId : '';
  const sboms =
    req.user!.role === 'admin'
      ? db
          .prepare(
            `SELECT sb.id, sb.scan_id, sb.project_id, sb.format, sb.spec_version, sb.serial_number, sb.component_count, sb.created_at, p.name AS project_name, p.is_sample_fixture
             FROM sboms sb JOIN projects p ON p.id = sb.project_id
             ORDER BY sb.created_at DESC LIMIT 30`
          )
          .all()
      : db
          .prepare(
            `SELECT sb.id, sb.scan_id, sb.project_id, sb.format, sb.spec_version, sb.serial_number, sb.component_count, sb.created_at, p.name AS project_name, p.is_sample_fixture
             FROM sboms sb JOIN projects p ON p.id = sb.project_id
             WHERE p.owner_id = ?
             ORDER BY sb.created_at DESC LIMIT 30`
          )
          .all(req.user!.id);

  const targetSbom = (projectId
    ? (sboms as Array<{ project_id: string; scan_id: string }>).find((s) => s.project_id === projectId)
    : (sboms as Array<{ scan_id: string }>)[0]) as { scan_id: string } | undefined;

  const components = targetSbom
    ? db.prepare('SELECT * FROM components WHERE scan_id = ? ORDER BY dependency_type ASC, name ASC').all(targetSbom.scan_id)
    : [];

  res.json({ sboms, activeScanId: targetSbom?.scan_id || null, components });
});

app.get('/api/sboms/:scanId/export', requireAuth, (req: AuthenticatedRequest, res) => {
  const row = db
    .prepare(
      `SELECT sb.bom_json, p.owner_id, p.slug FROM sboms sb JOIN projects p ON p.id = sb.project_id WHERE sb.scan_id = ?`
    )
    .get(String(req.params.scanId)) as { bom_json: string; owner_id: string; slug: string } | undefined;

  if (!row) {
    res.status(404).json({ error: 'SBOM not found.' });
    return;
  }
  if (req.user!.role !== 'admin' && row.owner_id !== req.user!.id) {
    res.status(403).json({ error: 'Access denied.' });
    return;
  }

  recordAuditLog({
    userId: req.user!.id,
    userEmail: req.user!.email,
    action: 'SBOM_EXPORTED',
    resourceType: 'sbom',
    resourceId: String(req.params.scanId),
    ipAddress: getClientIp(req),
  });

  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="${row.slug}-cyclonedx-1.5.json"`);
  res.send(row.bom_json);
});

app.get('/api/dependency-graph', requireAuth, (req: AuthenticatedRequest, res) => {
  const projectId = typeof req.query.projectId === 'string' ? req.query.projectId : '';
  const projects =
    req.user!.role === 'admin'
      ? db.prepare('SELECT id, name, last_scan_id, is_sample_fixture FROM projects WHERE last_scan_id IS NOT NULL ORDER BY updated_at DESC').all()
      : db
          .prepare('SELECT id, name, last_scan_id, is_sample_fixture FROM projects WHERE owner_id = ? AND last_scan_id IS NOT NULL ORDER BY updated_at DESC')
          .all(req.user!.id);

  const selected = (projectId
    ? (projects as Array<{ id: string; last_scan_id: string }>).find((p) => p.id === projectId)
    : (projects as Array<{ id: string; last_scan_id: string }>)[0]) as { id: string; last_scan_id: string } | undefined;

  if (!selected) {
    res.json({ projects: [], edges: [], components: [], findings: [] });
    return;
  }

  const edges = db.prepare('SELECT * FROM dependency_edges WHERE scan_id = ?').all(selected.last_scan_id);
  const components = db.prepare('SELECT * FROM components WHERE scan_id = ?').all(selected.last_scan_id);
  const findings = db.prepare('SELECT package_name, package_version, ecosystem, severity, cve_id, osv_id FROM findings WHERE scan_id = ?').all(selected.last_scan_id);

  res.json({ projects, activeProjectId: selected.id, edges, components, findings });
});

app.get('/api/integrity', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows =
    req.user!.role === 'admin'
      ? db
          .prepare(
            `SELECT ib.*, p.name AS project_name, p.is_sample_fixture
             FROM integrity_baselines ib
             JOIN projects p ON p.id = ib.project_id
             WHERE ib.scan_id = p.last_scan_id
             ORDER BY ib.baseline_status DESC, ib.file_path ASC`
          )
          .all()
      : db
          .prepare(
            `SELECT ib.*, p.name AS project_name, p.is_sample_fixture
             FROM integrity_baselines ib
             JOIN projects p ON p.id = ib.project_id
             WHERE p.owner_id = ? AND ib.scan_id = p.last_scan_id
             ORDER BY ib.baseline_status DESC, ib.file_path ASC`
          )
          .all(req.user!.id);

  res.json({ baselines: rows });
});

app.post('/api/integrity/:baselineId/approve', requireAuth, (req: AuthenticatedRequest, res) => {
  const baselineId = String(req.params.baselineId);
  const row = db
    .prepare(`SELECT ib.*, p.owner_id FROM integrity_baselines ib JOIN projects p ON p.id = ib.project_id WHERE ib.id = ?`)
    .get(baselineId) as { id: string; owner_id: string; file_path: string; sha256: string } | undefined;

  if (!row) {
    res.status(404).json({ error: 'Baseline record not found.' });
    return;
  }
  if (req.user!.role !== 'admin' && row.owner_id !== req.user!.id) {
    res.status(403).json({ error: 'Access denied.' });
    return;
  }

  db.prepare(`UPDATE integrity_baselines SET baseline_status = 'VERIFIED' WHERE id = ?`).run(baselineId);
  recordAuditLog({
    userId: req.user!.id,
    userEmail: req.user!.email,
    action: 'INTEGRITY_BASELINE_APPROVED',
    resourceType: 'integrity_baseline',
    resourceId: baselineId,
    details: { filePath: row.file_path, sha256: row.sha256 },
    ipAddress: getClientIp(req),
  });

  res.json({ ok: true });
});

app.get('/api/derivera', requireAuth, (req: AuthenticatedRequest, res) => {
  const assessments =
    req.user!.role === 'admin'
      ? db
          .prepare(
            `SELECT ra.*, p.name AS project_name, p.is_sample_fixture, s.osv_query_mode, s.engine_timings_json
             FROM risk_assessments ra
             JOIN projects p ON p.id = ra.project_id
             JOIN scans s ON s.id = ra.scan_id
             ORDER BY ra.created_at DESC LIMIT 25`
          )
          .all()
      : db
          .prepare(
            `SELECT ra.*, p.name AS project_name, p.is_sample_fixture, s.osv_query_mode, s.engine_timings_json
             FROM risk_assessments ra
             JOIN projects p ON p.id = ra.project_id
             JOIN scans s ON s.id = ra.scan_id
             WHERE p.owner_id = ?
             ORDER BY ra.created_at DESC LIMIT 25`
          )
          .all(req.user!.id);

  res.json({ assessments });
});

// ==========================================
// 5. INCIDENTS, REPORTS, AUDIT LOGS, SETTINGS
// ==========================================

app.get('/api/incidents', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows =
    req.user!.role === 'admin'
      ? db
          .prepare(`SELECT i.*, p.name AS project_name FROM incidents i JOIN projects p ON p.id = i.project_id ORDER BY i.created_at DESC`)
          .all()
      : db
          .prepare(
            `SELECT i.*, p.name AS project_name FROM incidents i JOIN projects p ON p.id = i.project_id WHERE p.owner_id = ? ORDER BY i.created_at DESC`
          )
          .all(req.user!.id);
  res.json({ incidents: rows });
});

app.patch('/api/incidents/:incidentId', requireAuth, (req: AuthenticatedRequest, res) => {
  const incidentId = String(req.params.incidentId);
  const existing = db
    .prepare(`SELECT i.*, p.owner_id FROM incidents i JOIN projects p ON p.id = i.project_id WHERE i.id = ?`)
    .get(incidentId) as { id: string; owner_id: string; status: string } | undefined;

  if (!existing) {
    res.status(404).json({ error: 'Incident not found.' });
    return;
  }
  if (req.user!.role !== 'admin' && existing.owner_id !== req.user!.id) {
    res.status(403).json({ error: 'Access denied.' });
    return;
  }

  const allowedStatuses = new Set(['OPEN', 'INVESTIGATING', 'MITIGATED', 'RESOLVED']);
  const nextStatus = typeof req.body?.status === 'string' && allowedStatuses.has(req.body.status) ? req.body.status : existing.status;
  const approvedAction = typeof req.body?.approvedAction === 'string' ? req.body.approvedAction.trim() : '';
  const notes = typeof req.body?.notes === 'string' ? req.body.notes.trim() : '';

  const settings = getAppSettings();
  if (
    settings.requireApprovalForIncidentRemediation &&
    (nextStatus === 'MITIGATED' || nextStatus === 'RESOLVED') &&
    !approvedAction
  ) {
    res.status(400).json({ error: 'Explicit user approval action summary is required before marking an incident mitigated or resolved.' });
    return;
  }

  const now = new Date().toISOString();
  db.prepare(
    `UPDATE incidents SET
      status = ?,
      approved_action = CASE WHEN ? != '' THEN ? ELSE approved_action END,
      approval_by = CASE WHEN ? != '' THEN ? ELSE approval_by END,
      approval_at = CASE WHEN ? != '' THEN ? ELSE approval_at END,
      notes = CASE WHEN ? != '' THEN ? ELSE notes END,
      updated_at = ?
     WHERE id = ?`
  ).run(
    nextStatus,
    approvedAction,
    approvedAction,
    approvedAction,
    req.user!.email,
    approvedAction,
    now,
    notes,
    notes,
    now,
    incidentId
  );

  recordAuditLog({
    userId: req.user!.id,
    userEmail: req.user!.email,
    action: 'INCIDENT_UPDATED',
    resourceType: 'incident',
    resourceId: incidentId,
    details: { status: nextStatus, approvedAction },
    ipAddress: getClientIp(req),
  });

  const updated = db.prepare('SELECT * FROM incidents WHERE id = ?').get(incidentId);
  res.json({ incident: updated });
});

app.get('/api/reports', requireAuth, (req: AuthenticatedRequest, res) => {
  const reports =
    req.user!.role === 'admin'
      ? db
          .prepare(`SELECT r.*, p.name AS project_name FROM reports r JOIN projects p ON p.id = r.project_id ORDER BY r.created_at DESC`)
          .all()
      : db
          .prepare(
            `SELECT r.*, p.name AS project_name FROM reports r JOIN projects p ON p.id = r.project_id WHERE p.owner_id = ? ORDER BY r.created_at DESC`
          )
          .all(req.user!.id);
  res.json({ reports });
});

app.post('/api/reports/generate', requireAuth, async (req: AuthenticatedRequest, res) => {
  const scanId = typeof req.body?.scanId === 'string' ? req.body.scanId : '';
  if (!scanId) {
    res.status(400).json({ error: 'scanId is required to generate an evidence-grounded report.' });
    return;
  }

  const scan = db
    .prepare(
      `SELECT s.*, p.name AS project_name, p.owner_id, p.is_sample_fixture
       FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = ?`
    )
    .get(scanId) as
    | {
        id: string;
        project_id: string;
        project_name: string;
        owner_id: string;
        is_sample_fixture: number;
        osv_query_mode: string;
        risk_score: number;
        risk_level: string;
        total_components: number;
      }
    | undefined;

  if (!scan) {
    res.status(404).json({ error: 'Scan not found.' });
    return;
  }
  if (req.user!.role !== 'admin' && scan.owner_id !== req.user!.id) {
    res.status(403).json({ error: 'Access denied.' });
    return;
  }

  const riskRow = db.prepare('SELECT breakdown_json FROM risk_assessments WHERE scan_id = ?').get(scanId) as
    | { breakdown_json: string }
    | undefined;
  const findings = db.prepare('SELECT * FROM findings WHERE scan_id = ?').all(scanId) as Array<{
    id: string;
    engine: string;
    category: string;
    severity: string;
    title: string;
    cve_id: string;
    osv_id: string;
    package_name: string;
    package_version: string;
    fixed_version: string;
    file_path: string;
    remediation: string;
  }>;

  const breakdown = riskRow ? JSON.parse(riskRow.breakdown_json) : [];
  const generated = await generateEvidenceGroundedReport({
    projectName: scan.project_name,
    isSampleFixture: Boolean(scan.is_sample_fixture),
    scanId: scan.id,
    osvQueryMode: scan.osv_query_mode,
    riskScore: scan.risk_score,
    riskLevel: scan.risk_level,
    totalComponents: scan.total_components,
    breakdown,
    findings,
  });

  const reportId = crypto.randomUUID();
  const now = new Date().toISOString();
  const title = `DERIVERA Security Assessment — ${scan.project_name}`;

  db.prepare(
    `INSERT INTO reports (id, project_id, scan_id, title, report_type, ai_provider, executive_summary, evidence_grounded_analysis, recommendations_json, generated_by, created_at)
     VALUES (?, ?, ?, ?, 'executive_security', ?, ?, ?, ?, ?, ?)`
  ).run(
    reportId,
    scan.project_id,
    scan.id,
    title,
    generated.aiProvider,
    generated.executiveSummary,
    generated.evidenceGroundedAnalysis,
    JSON.stringify(generated.recommendations),
    req.user!.email,
    now
  );

  recordAuditLog({
    userId: req.user!.id,
    userEmail: req.user!.email,
    action: 'REPORT_GENERATED',
    resourceType: 'report',
    resourceId: reportId,
    details: { scanId, aiProvider: generated.aiProvider },
    ipAddress: getClientIp(req),
  });

  const report = db
    .prepare(`SELECT r.*, p.name AS project_name FROM reports r JOIN projects p ON p.id = r.project_id WHERE r.id = ?`)
    .get(reportId);
  res.status(201).json({ report });
});

app.get('/api/audit-logs', requireAuth, (req: AuthenticatedRequest, res) => {
  const logs =
    req.user!.role === 'admin'
      ? db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 150').all()
      : db.prepare('SELECT * FROM audit_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT 150').all(req.user!.id);
  res.json({ logs });
});

app.get('/api/settings', requireAuth, (_req: AuthenticatedRequest, res) => {
  res.json({
    settings: getAppSettings(),
    capabilities: {
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY),
      databaseEngine: 'SQLite (WAL) / Portable Schema',
    },
  });
});

app.put('/api/settings', requireAuth, (req: AuthenticatedRequest, res) => {
  if (req.user!.role !== 'admin') {
    res.status(403).json({ error: 'Administrator privileges required to modify scanner settings.' });
    return;
  }

  const body = req.body || {};
  const next = saveAppSettings(
    {
      osvLiveEnabled: typeof body.osvLiveEnabled === 'boolean' ? body.osvLiveEnabled : undefined,
      maxUploadMb: typeof body.maxUploadMb === 'number' && body.maxUploadMb >= 1 && body.maxUploadMb <= 50 ? body.maxUploadMb : undefined,
      maxArchiveFiles: typeof body.maxArchiveFiles === 'number' && body.maxArchiveFiles >= 50 && body.maxArchiveFiles <= 5000 ? body.maxArchiveFiles : undefined,
      maxDecompressedMb: typeof body.maxDecompressedMb === 'number' && body.maxDecompressedMb >= 5 && body.maxDecompressedMb <= 200 ? body.maxDecompressedMb : undefined,
      ollamaBaseUrl: typeof body.ollamaBaseUrl === 'string' ? body.ollamaBaseUrl.trim() : undefined,
      ollamaModel: typeof body.ollamaModel === 'string' ? body.ollamaModel.trim() : undefined,
      aiExplanationMode:
        body.aiExplanationMode === 'auto' ||
        body.aiExplanationMode === 'gemini' ||
        body.aiExplanationMode === 'ollama' ||
        body.aiExplanationMode === 'deterministic'
          ? body.aiExplanationMode
          : undefined,
      requireApprovalForBaselineUpdate:
        typeof body.requireApprovalForBaselineUpdate === 'boolean' ? body.requireApprovalForBaselineUpdate : undefined,
      requireApprovalForIncidentRemediation:
        typeof body.requireApprovalForIncidentRemediation === 'boolean' ? body.requireApprovalForIncidentRemediation : undefined,
    },
    req.user!.email
  );

  recordAuditLog({
    userId: req.user!.id,
    userEmail: req.user!.email,
    action: 'SETTINGS_UPDATED',
    resourceType: 'settings',
    details: next as unknown as Record<string, unknown>,
    ipAddress: getClientIp(req),
  });

  res.json({ settings: next });
});

// ==========================================
// 6. VITE DEV MIDDLEWARE / PRODUCTION STATIC
// ==========================================

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`QRYVEXA server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start QRYVEXA server:', err);
  process.exit(1);
});
