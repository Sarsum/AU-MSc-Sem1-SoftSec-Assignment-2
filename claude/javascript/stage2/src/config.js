'use strict';

const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const DATA_DIR = path.join(ROOT, 'data');
const UPLOAD_DIR = path.join(ROOT, 'uploads');

function parsePort(value) {
  const port = Number(value);
  return Number.isInteger(port) && port > 0 && port < 65536 ? port : 3000;
}

// Express "trust proxy" setting. Only enable it when the app runs behind a reverse proxy you control,
// otherwise clients could spoof their IP address through X-Forwarded-For and bypass rate limiting.
function parseTrustProxy(value) {
  if (value === undefined || value === '' || value === 'false') return false;
  if (value === 'true') return true;
  if (/^\d+$/.test(value)) return Number(value);
  return value
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);
}

const COOKIE_SECURE = process.env.COOKIE_SECURE === 'true';

module.exports = {
  ROOT,
  PORT: parsePort(process.env.PORT),
  TRUST_PROXY: parseTrustProxy(process.env.TRUST_PROXY),
  DATA_DIR,
  DB_FILE: path.join(DATA_DIR, 'portal.db'),
  SESSION_SECRET_FILE: path.join(DATA_DIR, 'session-secret'),
  INITIAL_ADMIN_CREDENTIALS_FILE: path.join(DATA_DIR, 'initial-admin-credentials.txt'),
  UPLOAD_DIR,
  MATERIALS_DIR: path.join(UPLOAD_DIR, 'materials'),
  SUBMISSIONS_DIR: path.join(UPLOAD_DIR, 'submissions'),
  MAX_UPLOAD_BYTES: 25 * 1024 * 1024,
  COOKIE_SECURE,
  // The __Host- prefix makes browsers refuse the cookie unless it is Secure, host-only and Path=/.
  SESSION_COOKIE_NAME: COOKIE_SECURE ? '__Host-portal.sid' : 'portal.sid',
  SESSION_MAX_AGE_MS: 8 * 60 * 60 * 1000,
  // Sessions of visitors who are not logged in (CSRF token for the login/registration forms) are short-lived.
  ANONYMOUS_SESSION_MAX_AGE_MS: 60 * 60 * 1000,
  MIN_SESSION_SECRET_LENGTH: 32,
};
