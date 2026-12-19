'use strict';

const crypto = require('node:crypto');

const SESSION_COOKIE = 'lx_session';
const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const RATE_WINDOW_MS = 15 * 60 * 1000;      // 15 minutes
const MAX_LOGIN_ATTEMPTS = 8;

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPassword(password, stored) {
  if (!stored || typeof stored !== 'string') return false;
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hex] = parts;
  const derived = crypto.scryptSync(String(password), salt, 64, { N: 16384, r: 8, p: 1 });
  const expected = Buffer.from(hex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function sha256(str) {
  return crypto.createHash('sha256').update(String(str)).digest('hex');
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of String(cookieHeader).split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

class AuthManager {
  constructor(db) {
    this.db = db;
    this.attempts = new Map(); // ip -> { count, resetAt }
  }

  checkRateLimit(ip) {
    const now = Date.now();
    const key = String(ip || 'unknown');
    const rec = this.attempts.get(key);
    if (!rec || rec.resetAt <= now) {
      return { allowed: true, remaining: MAX_LOGIN_ATTEMPTS };
    }
    if (rec.count >= MAX_LOGIN_ATTEMPTS) {
      const waitSec = Math.ceil((rec.resetAt - now) / 1000);
      return { allowed: false, waitSec };
    }
    return { allowed: true, remaining: MAX_LOGIN_ATTEMPTS - rec.count };
  }

  recordLoginFailure(ip) {
    const now = Date.now();
    const key = String(ip || 'unknown');
    const rec = this.attempts.get(key);
    if (!rec || rec.resetAt <= now) {
      this.attempts.set(key, { count: 1, resetAt: now + RATE_WINDOW_MS });
    } else {
      rec.count += 1;
    }
  }

  clearLoginFailures(ip) {
    this.attempts.delete(String(ip || 'unknown'));
  }

  setCredentials(username, password) {
    const user = String(username || '').trim();
    const pass = String(password || '');
    if (user.length < 3 || user.length > 64) {
      throw new Error('نام کاربری باید بین ۳ تا ۶۴ کاراکتر باشد.');
    }
    if (pass.length < 6) {
      throw new Error('رمز عبور باید حداقل ۶ کاراکتر باشد.');
    }
    this.db.setSetting('admin_username', user);
    this.db.setSetting('admin_password_hash', hashPassword(pass));
    this.db.deleteAllSessions();
  }

  authenticate(username, password, ip) {
    const rl = this.checkRateLimit(ip);
    if (!rl.allowed) {
      return { ok: false, status: 429, error: `تلاش ناموفق زیاد بود. لطفاً ${rl.waitSec} ثانیه دیگر امتحان کنید.` };
    }
    const expectedUser = this.db.getSetting('admin_username', '');
    const storedHash = this.db.getSetting('admin_password_hash', '');
    const userBuf = Buffer.from(String(username || '').trim());
    const expBuf = Buffer.from(expectedUser);
    const userMatch = userBuf.length === expBuf.length && userBuf.length > 0 && crypto.timingSafeEqual(userBuf, expBuf);
    const passMatch = verifyPassword(password, storedHash);

    if (!userMatch || !passMatch) {
      this.recordLoginFailure(ip);
      return { ok: false, status: 401, error: 'نام کاربری یا رمز عبور اشتباه است.' };
    }

    this.clearLoginFailures(ip);
    this.db.pruneSessions();

    const rawToken = crypto.randomBytes(32).toString('base64url');
    const csrfToken = crypto.randomBytes(24).toString('base64url');
    const expiresAt = Date.now() + SESSION_TTL_MS;
    this.db.createSession(sha256(rawToken), expectedUser, csrfToken, expiresAt, String(ip || ''));

    return { ok: true, token: rawToken, csrfToken, username: expectedUser, expiresAt };
  }

  extractToken(req) {
    const authHdr = String(req.headers.authorization || '').trim();
    if (/^Bearer\s+/i.test(authHdr)) {
      const tok = authHdr.slice(7).trim();
      if (tok.length >= 24) return tok;
    }
    const cookies = parseCookies(req.headers.cookie);
    return cookies[SESSION_COOKIE] || null;
  }

  verifyRequest(req) {
    const raw = this.extractToken(req);
    if (!raw) return null;
    return this.db.getSession(sha256(raw));
  }

  verifyCsrf(req, session) {
    if (!session) return false;
    const header = String(req.headers['x-csrf-token'] || '');
    if (!header || header.length !== session.csrf_token.length) return false;
    return crypto.timingSafeEqual(Buffer.from(header), Buffer.from(session.csrf_token));
  }

  logout(req) {
    const raw = this.extractToken(req);
    if (raw) this.db.deleteSession(sha256(raw));
  }

  buildSessionCookie(token, { secure = false, pathPrefix = '/' } = {}) {
    const maxAge = Math.floor(SESSION_TTL_MS / 1000);
    const parts = [
      `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
      `Path=${pathPrefix}`,
      `Max-Age=${maxAge}`,
      'HttpOnly',
      'SameSite=Lax',
    ];
    if (secure) parts.push('Secure');
    return parts.join('; ');
  }

  buildClearCookie({ secure = false, pathPrefix = '/' } = {}) {
    const parts = [
      `${SESSION_COOKIE}=`,
      `Path=${pathPrefix}`,
      'Max-Age=0',
      'HttpOnly',
      'SameSite=Lax',
    ];
    if (secure) parts.push('Secure');
    return parts.join('; ');
  }
}

module.exports = {
  AuthManager,
  hashPassword,
  verifyPassword,
  parseCookies,
  SESSION_COOKIE,
};
