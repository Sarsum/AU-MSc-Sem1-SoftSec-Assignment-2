'use strict';

const crypto = require('node:crypto');
const { promisify } = require('node:util');
const config = require('./config');
const { db } = require('./db');
const { renderError } = require('./helpers');

const scryptAsync = promisify(crypto.scrypt);

// ---------- password hashing ----------

// Current scrypt cost (OWASP: N=2^15, r=8, p=3, about 32 MiB of memory per hash).
const SCRYPT_PARAMS = Object.freeze({ N: 2 ** 15, r: 8, p: 3 });
// Cost used by hashes stored in the old "scrypt$<salt>$<hash>" format (Node's scrypt defaults).
const LEGACY_SCRYPT_PARAMS = Object.freeze({ N: 2 ** 14, r: 8, p: 1 });
const SCRYPT_KEYLEN = 64;
const SALT_BYTES = 16;
// Longer inputs are rejected without hashing so huge "passwords" cannot be used to waste CPU.
const MAX_PASSWORD_INPUT_LENGTH = 1024;

function scryptOptions({ N, r, p }) {
  return { N, r, p, maxmem: 256 * N * r };
}

// Hashing runs on libuv's thread pool (async), so it does not block the event loop for other users.
async function hashPassword(password) {
  const salt = crypto.randomBytes(SALT_BYTES);
  const { N, r, p } = SCRYPT_PARAMS;
  const hash = await scryptAsync(password, salt, SCRYPT_KEYLEN, scryptOptions(SCRYPT_PARAMS));
  return `scrypt$N=${N},r=${r},p=${p}$${salt.toString('hex')}$${hash.toString('hex')}`;
}

function isPowerOfTwo(n) {
  return Number.isInteger(n) && n > 1 && (n & (n - 1)) === 0;
}

// Supports "scrypt$N=..,r=..,p=..$<salt>$<hash>" and the legacy "scrypt$<salt>$<hash>".
function parseHash(stored) {
  const parts = String(stored || '').split('$');
  if (parts[0] !== 'scrypt') return null;

  let params;
  let saltHex;
  let hashHex;
  if (parts.length === 3) {
    params = LEGACY_SCRYPT_PARAMS;
    [, saltHex, hashHex] = parts;
  } else if (parts.length === 4) {
    const match = /^N=(\d+),r=(\d+),p=(\d+)$/.exec(parts[1]);
    if (!match) return null;
    params = { N: Number(match[1]), r: Number(match[2]), p: Number(match[3]) };
    // Bounds protect against absurd (tampered) cost values.
    if (!isPowerOfTwo(params.N) || params.N < 2 ** 14 || params.N > 2 ** 17) return null;
    if (params.r < 1 || params.r > 16 || params.p < 1 || params.p > 16) return null;
    [, , saltHex, hashHex] = parts;
  } else {
    return null;
  }

  if (!/^(?:[0-9a-f]{2})+$/i.test(saltHex) || !/^(?:[0-9a-f]{2})+$/i.test(hashHex)) return null;
  const salt = Buffer.from(saltHex, 'hex');
  const expected = Buffer.from(hashHex, 'hex');
  if (salt.length < 8 || expected.length < 16 || expected.length > 128) return null;
  return { params, salt, expected };
}

async function verifyPassword(password, stored) {
  if (typeof password !== 'string' || password.length > MAX_PASSWORD_INPUT_LENGTH) return false;
  const parsed = parseHash(stored);
  if (!parsed) return false;
  const actual = await scryptAsync(password, parsed.salt, parsed.expected.length, scryptOptions(parsed.params));
  return crypto.timingSafeEqual(actual, parsed.expected);
}

// True when a stored hash uses weaker parameters than the current ones and should be upgraded.
function needsRehash(stored) {
  const parsed = parseHash(stored);
  if (!parsed) return true;
  return (
    parsed.params.N !== SCRYPT_PARAMS.N ||
    parsed.params.r !== SCRYPT_PARAMS.r ||
    parsed.params.p !== SCRYPT_PARAMS.p ||
    parsed.expected.length !== SCRYPT_KEYLEN ||
    parsed.salt.length < SALT_BYTES
  );
}

// Used to keep login timing similar whether or not the username exists.
let dummyHashPromise = null;
function getDummyPasswordHash() {
  if (!dummyHashPromise) dummyHashPromise = hashPassword(crypto.randomBytes(16).toString('hex'));
  return dummyHashPromise;
}

// ---------- HTTP security headers ----------

const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy':
    "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; " +
    "frame-ancestors 'none'; base-uri 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'same-origin',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Origin-Agent-Cluster': '?1',
  'X-Permitted-Cross-Domain-Policies': 'none',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()',
});

function securityHeaders(req, res, next) {
  res.set(SECURITY_HEADERS);
  if (config.COOKIE_SECURE) {
    res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
}

// Pages are personal (grades, submissions, student lists): never store them in browser or proxy caches.
function noStore(req, res, next) {
  res.set('Cache-Control', 'no-store');
  next();
}

// ---------- sessions and users ----------

// Anonymous sessions only carry a CSRF token / flash message, so they get a short lifetime.
function limitAnonymousSession(req) {
  if (req.session && !req.session.userId) {
    req.session.cookie.maxAge = config.ANONYMOUS_SESSION_MAX_AGE_MS;
  }
}

function loadUser(req, res, next) {
  req.user = null;
  res.locals.currentUser = null;
  if (req.session && req.session.userId) {
    const row = db
      .prepare('SELECT id, full_name, email, username, role, must_change_password FROM users WHERE id = ?')
      .get(req.session.userId);
    if (row) {
      const user = {
        id: row.id,
        full_name: row.full_name,
        email: row.email,
        username: row.username,
        role: row.role,
        must_change_password: Boolean(row.must_change_password),
      };
      req.user = user;
      res.locals.currentUser = user;
    } else {
      delete req.session.userId;
    }
  }
  next();
}

const PASSWORD_CHANGE_PATH = '/account/password';

function requireLogin(req, res, next) {
  if (!req.user) {
    if (req.session) {
      limitAnonymousSession(req);
      req.session.flash = { type: 'info', message: 'Please log in to continue.' };
    }
    return res.redirect('/login');
  }
  // Accounts with a password chosen by someone else (generated admin password, teacher accounts
  // created by the administrator) must set their own password before using the portal.
  if (req.user.must_change_password && req.path !== PASSWORD_CHANGE_PATH) {
    if (req.method === 'GET' || req.method === 'HEAD') {
      req.flash('info', 'Please choose a new password before continuing.');
      return res.redirect(PASSWORD_CHANGE_PATH);
    }
    return renderError(res, 403, 'You must change your password before you can continue.');
  }
  return next();
}

function requireRole(...roles) {
  return [
    requireLogin,
    (req, res, next) => {
      if (!roles.includes(req.user.role)) {
        return renderError(res, 403, 'You do not have permission to access this page.');
      }
      return next();
    },
  ];
}

// ---------- CSRF protection ----------

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
// Pages with forms that anonymous visitors can submit.
const ANONYMOUS_FORM_PAGES = new Set(['/login', '/register']);

// Creates the per-session CSRF token. To avoid creating a database session for every anonymous
// request (which could be abused to flood the sessions table), anonymous visitors only get a
// session when they open the login or registration form.
function ensureCsrfToken(req, res, next) {
  if (!req.session.csrfToken) {
    const needsToken = req.user || (SAFE_METHODS.has(req.method) && ANONYMOUS_FORM_PAGES.has(req.path));
    if (needsToken) {
      req.session.csrfToken = crypto.randomBytes(32).toString('hex');
      limitAnonymousSession(req);
    }
  }
  res.locals.csrfToken = req.session.csrfToken || '';
  next();
}

function isValidCsrf(req) {
  const sent = req.body && typeof req.body._csrf === 'string' ? req.body._csrf : '';
  const expected = (req.session && req.session.csrfToken) || '';
  if (!sent || !expected || sent.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(sent), Buffer.from(expected));
}

// Defence in depth on top of the token: reject state-changing requests that the browser marks
// as coming from another site (Fetch Metadata) or whose Origin is not this host.
function isCrossSiteRequest(req) {
  const fetchSite = req.get('sec-fetch-site');
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') return true;
  const origin = req.get('origin');
  if (origin) {
    if (origin === 'null') return true;
    try {
      return new URL(origin).hostname !== req.hostname;
    } catch {
      return true;
    }
  }
  return false;
}

// Multipart forms are parsed by multer inside the upload routes, which then check the token themselves.
const MULTIPART_ROUTES = /^\/courses\/\d+\/(materials|submissions)$/;

function csrfProtection(req, res, next) {
  if (SAFE_METHODS.has(req.method)) return next();
  if (isCrossSiteRequest(req)) {
    return renderError(res, 403, 'Cross-site form submissions are not allowed.');
  }
  if (req.is('multipart/form-data')) {
    if (req.method === 'POST' && MULTIPART_ROUTES.test(req.path)) return next();
    return renderError(res, 400, 'File uploads are not accepted here.');
  }
  if (!isValidCsrf(req)) {
    return renderError(res, 403, 'Your form has expired or is invalid. Please go back, reload the page and try again.');
  }
  return next();
}

module.exports = {
  MAX_PASSWORD_INPUT_LENGTH,
  hashPassword,
  verifyPassword,
  needsRehash,
  getDummyPasswordHash,
  securityHeaders,
  noStore,
  limitAnonymousSession,
  loadUser,
  requireLogin,
  requireRole,
  ensureCsrfToken,
  isValidCsrf,
  csrfProtection,
};
