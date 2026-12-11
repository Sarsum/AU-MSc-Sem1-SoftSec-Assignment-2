const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT_DIR = path.resolve(__dirname, '..');
const DATA_DIR = path.join(ROOT_DIR, 'data');
const UPLOADS_DIR = path.join(ROOT_DIR, 'uploads');

function parseTrustProxy(value) {
  if (!value) return false;
  if (value === 'true') return true;
  if (value === 'false') return false;
  const num = Number.parseInt(value, 10);
  if (Number.isInteger(num) && num >= 0) return num;
  return value;
}

function getSessionSecret(dataDir = DATA_DIR) {
  const envSecret = typeof process.env.SESSION_SECRET === 'string'
    ? process.env.SESSION_SECRET.trim()
    : '';

  if (envSecret.length >= 32) {
    return envSecret;
  }

  if (envSecret.length > 0 && envSecret.length < 32) {
    console.warn(
      '[SECURITY WARNING] SESSION_SECRET is shorter than 32 characters; generating or loading a stronger persisted secret instead.'
    );
  }

  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const secretPath = path.join(dataDir, '.session_secret');
  if (fs.existsSync(secretPath)) {
    try {
      fs.chmodSync(secretPath, 0o600);
    } catch (_err) {
      // Best-effort permission tightening
    }
    const existing = fs.readFileSync(secretPath, 'utf8').trim();
    if (existing.length >= 64) {
      return existing;
    }
  }

  const generated = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(secretPath, generated, { mode: 0o600 });
  return generated;
}

const usingDefaultAdminPassword = !process.env.ADMIN_PASSWORD;

module.exports = {
  ROOT_DIR,
  DATA_DIR,
  DB_PATH: process.env.DB_PATH || path.join(DATA_DIR, 'portal.db'),
  UPLOADS_DIR,
  MATERIALS_DIR: path.join(UPLOADS_DIR, 'materials'),
  SUBMISSIONS_DIR: path.join(UPLOADS_DIR, 'submissions'),
  PORT: Number.parseInt(process.env.PORT, 10) || 3000,
  MAX_FILE_SIZE_BYTES: 25 * 1024 * 1024, // 25 MB
  MAX_SEARCH_QUERY_LENGTH: 200,
  BCRYPT_ROUNDS: 12,
  SESSION_IDLE_MS: 24 * 60 * 60 * 1000, // 24 hours
  SESSION_ABSOLUTE_MS: 7 * 24 * 60 * 60 * 1000, // 7 days
  TRUST_PROXY: parseTrustProxy(process.env.TRUST_PROXY),
  COOKIE_SECURE: process.env.COOKIE_SECURE === 'true',
  USING_DEFAULT_ADMIN_PASSWORD: usingDefaultAdminPassword,
  DEFAULT_ADMIN: {
    fullName: process.env.ADMIN_FULL_NAME || 'Portal Administrator',
    email: process.env.ADMIN_EMAIL || 'admin@university.edu',
    username: process.env.ADMIN_USERNAME || 'admin',
    password: process.env.ADMIN_PASSWORD || 'admin123'
  },
  getSessionSecret
};
