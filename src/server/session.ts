import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import type { Request } from 'express';

export const SESSION_COOKIE_NAME = 'cg_session';
export const DEFAULT_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

export interface AuthenticatedSession {
  ownerId: string;
  ownerKind: 'guest';
  createdAt: string;
  expiresAt: string;
}

export function hashSessionToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;

  for (const part of cookieHeader.split(';')) {
    const eqIndex = part.indexOf('=');
    if (eqIndex <= 0) continue;
    const name = part.slice(0, eqIndex).trim();
    const rawValue = part.slice(eqIndex + 1).trim();
    if (!name) continue;
    try {
      result[name] = decodeURIComponent(rawValue);
    } catch {
      result[name] = rawValue;
    }
  }
  return result;
}

export function isHttpsOrProductionRequest(req: Request): boolean {
  if (process.env.NODE_ENV?.trim().toLowerCase() === 'production') {
    return true;
  }
  if (req.secure) {
    return true;
  }
  const forwardedProto = req.get('x-forwarded-proto')?.split(',')[0]?.trim().toLowerCase();
  return forwardedProto === 'https';
}

export function buildSessionCookieHeader(
  rawToken: string,
  req: Request,
  ttlMs = DEFAULT_SESSION_TTL_MS
): string {
  const maxAge = Math.max(60, Math.floor(ttlMs / 1000));
  const useSecure = isHttpsOrProductionRequest(req);
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}`,
    'Path=/',
    `Max-Age=${maxAge}`,
    'HttpOnly',
  ];

  if (useSecure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  return parts.join('; ');
}

export function buildClearSessionCookieHeader(req: Request): string {
  const useSecure = isHttpsOrProductionRequest(req);
  const parts = [`${SESSION_COOKIE_NAME}=`, 'Path=/', 'Max-Age=0', 'HttpOnly'];
  if (useSecure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  return parts.join('; ');
}

export function verifyOriginForCookieMutation(req: Request): boolean {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return true;
  }

  const origin = req.get('origin');
  const forwardedHost = req.get('x-forwarded-host')?.split(',')[0]?.trim();
  const expectedHost = (forwardedHost || req.get('host') || '').trim().toLowerCase();

  if (origin) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      if (!expectedHost || originHost !== expectedHost) {
        return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  const referer = req.get('referer');
  if (referer) {
    try {
      const refererHost = new URL(referer).host.toLowerCase();
      if (!expectedHost || refererHost !== expectedHost) {
        return false;
      }
    } catch {
      return false;
    }
  }

  return true;
}

export function verifyAdminBearerToken(req: Request): {
  configured: boolean;
  authorized: boolean;
  headerPresent: boolean;
} {
  const expectedToken = process.env.ADMIN_API_TOKEN?.trim() ?? '';
  const authHeader = req.get('authorization')?.trim() ?? '';
  const headerPresent = Boolean(authHeader);

  if (!expectedToken) {
    return { configured: false, authorized: false, headerPresent };
  }

  if (!authHeader.startsWith('Bearer ')) {
    return { configured: true, authorized: false, headerPresent };
  }

  const providedToken = authHeader.slice('Bearer '.length).trim();
  if (!providedToken) {
    return { configured: true, authorized: false, headerPresent };
  }

  const expectedHash = crypto.createHash('sha256').update(expectedToken).digest();
  const providedHash = crypto.createHash('sha256').update(providedToken).digest();
  const authorized = crypto.timingSafeEqual(expectedHash, providedHash);

  return { configured: true, authorized, headerPresent };
}

export class SessionStore {
  private readonly db: Database.Database;
  private readonly ttlMs: number;

  constructor(db: Database.Database, ttlMs = DEFAULT_SESSION_TTL_MS) {
    this.db = db;
    this.ttlMs = ttlMs;
  }

  pruneExpiredSessions(nowIso = new Date().toISOString()): number {
    const res = this.db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(nowIso);
    return res.changes;
  }

  createGuestSession(): { rawToken: string; session: AuthenticatedSession } {
    this.pruneExpiredSessions();

    const now = Date.now();
    const createdAt = new Date(now).toISOString();
    const expiresAt = new Date(now + this.ttlMs).toISOString();
    const ownerId = `usr_${crypto.randomUUID()}`;
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = hashSessionToken(rawToken);

    this.db
      .prepare(
        `INSERT INTO sessions (id, token_hash, kind, created_at, last_seen_at, expires_at)
         VALUES (?, ?, 'guest', ?, ?, ?)`
      )
      .run(ownerId, tokenHash, createdAt, createdAt, expiresAt);

    return {
      rawToken,
      session: {
        ownerId,
        ownerKind: 'guest',
        createdAt,
        expiresAt,
      },
    };
  }

  resolveSessionFromToken(rawToken: string | undefined): AuthenticatedSession | null {
    if (!rawToken || rawToken.length < 16 || rawToken.length > 512) {
      return null;
    }
    const tokenHash = hashSessionToken(rawToken);
    const row = this.db
      .prepare(
        `SELECT id, kind, created_at, expires_at
         FROM sessions
         WHERE token_hash = ?`
      )
      .get(tokenHash) as
      | { id: string; kind: string; created_at: string; expires_at: string }
      | undefined;

    if (!row) {
      return null;
    }

    const nowIso = new Date().toISOString();
    if (row.expires_at <= nowIso) {
      this.db.prepare('DELETE FROM sessions WHERE id = ?').run(row.id);
      return null;
    }

    this.db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id = ?').run(nowIso, row.id);

    return {
      ownerId: row.id,
      ownerKind: 'guest',
      createdAt: row.created_at,
      expiresAt: row.expires_at,
    };
  }

  resolveSessionFromRequest(req: Request): AuthenticatedSession | null {
    const cookies = parseCookies(req.headers.cookie);
    const rawToken = cookies[SESSION_COOKIE_NAME];
    return this.resolveSessionFromToken(rawToken);
  }

  revokeSessionFromRequest(req: Request): boolean {
    const cookies = parseCookies(req.headers.cookie);
    const rawToken = cookies[SESSION_COOKIE_NAME];
    if (!rawToken) return false;
    const tokenHash = hashSessionToken(rawToken);
    const res = this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    return res.changes > 0;
  }
}
