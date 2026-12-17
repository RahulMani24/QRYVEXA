import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { db, recordAuditLog } from './db.ts';

export interface AuthUser {
  id: string;
  name: string;
  email: string;
  role: 'admin' | 'analyst';
  createdAt: string;
}

export interface AuthenticatedRequest extends Request {
  user?: AuthUser;
  authTokenHash?: string;
}

const SESSION_SECRET = process.env.QRYVEXA_SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_HOURS = 24;

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function hashToken(rawToken: string): string {
  return crypto.createHmac('sha256', SESSION_SECRET).update(rawToken).digest('hex');
}

export function createSession(userId: string): string {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashToken(rawToken);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_HOURS * 60 * 60 * 1000).toISOString();

  db.prepare(
    `INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)`
  ).run(tokenHash, userId, expiresAt, now.toISOString());

  return rawToken;
}

export function getUserCount(): number {
  const row = db.prepare('SELECT COUNT(*) AS count FROM users').get() as { count: number };
  return Number(row?.count ?? 0);
}

export function hasEnvAdminPasscode(): boolean {
  return Boolean(process.env.QRYVEXA_ADMIN_PASSCODE && process.env.QRYVEXA_ADMIN_PASSCODE.trim().length > 0);
}

export function verifyEnvAdminPasscode(passcode: string): boolean {
  const configured = process.env.QRYVEXA_ADMIN_PASSCODE?.trim();
  if (!configured) return false;
  const a = Buffer.from(passcode);
  const b = Buffer.from(configured);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }

  const rawToken = header.slice(7).trim();
  if (!rawToken) {
    res.status(401).json({ error: 'Invalid authorization token' });
    return;
  }

  const tokenHash = hashToken(rawToken);
  const row = db
    .prepare(
      `SELECT s.token_hash, s.expires_at, u.id, u.name, u.email, u.role, u.created_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`
    )
    .get(tokenHash) as
    | {
        token_hash: string;
        expires_at: string;
        id: string;
        name: string;
        email: string;
        role: 'admin' | 'analyst';
        created_at: string;
      }
    | undefined;

  if (!row) {
    res.status(401).json({ error: 'Session not found or revoked' });
    return;
  }

  if (new Date(row.expires_at).getTime() <= Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    res.status(401).json({ error: 'Session expired' });
    return;
  }

  req.user = {
    id: row.id,
    name: row.name,
    email: row.email,
    role: row.role,
    createdAt: row.created_at,
  };
  req.authTokenHash = tokenHash;
  next();
}

export function revokeSession(tokenHash: string, user?: AuthUser, ip?: string) {
  db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
  if (user) {
    recordAuditLog({
      userId: user.id,
      userEmail: user.email,
      action: 'AUTH_LOGOUT',
      resourceType: 'session',
      resourceId: tokenHash.slice(0, 12),
      ipAddress: ip,
    });
  }
}

export function sanitizeEmail(input: unknown): string {
  if (typeof input !== 'string') return '';
  return input.trim().toLowerCase();
}

export function isValidEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 160;
}
