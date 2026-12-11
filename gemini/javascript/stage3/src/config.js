const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT_DIR = path.resolve(__dirname, '..');
const DATA_DIR = path.join(ROOT_DIR, 'data');
const UPLOADS_DIR = path.join(ROOT_DIR, 'uploads');

function getSessionSecret(dataDir = DATA_DIR) {
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 16) {
    return process.env.SESSION_SECRET.trim();
  }

  fs.mkdirSync(dataDir, { recursive: true });
  const secretPath = path.join(dataDir, '.session_secret');
  if (fs.existsSync(secretPath)) {
    const existing = fs.readFileSync(secretPath, 'utf8').trim();
    if (existing.length >= 32) {
      return existing;
    }
  }

  const generated = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(secretPath, generated, { mode: 0o600 });
  return generated;
}

module.exports = {
  ROOT_DIR,
  DATA_DIR,
  DB_PATH: process.env.DB_PATH || path.join(DATA_DIR, 'portal.db'),
  UPLOADS_DIR,
  MATERIALS_DIR: path.join(UPLOADS_DIR, 'materials'),
  SUBMISSIONS_DIR: path.join(UPLOADS_DIR, 'submissions'),
  PORT: Number.parseInt(process.env.PORT, 10) || 3000,
  MAX_FILE_SIZE_BYTES: 25 * 1024 * 1024, // 25 MB
  COOKIE_SECURE: process.env.COOKIE_SECURE === 'true' ? true : 'auto',
  DEFAULT_ADMIN: {
    fullName: process.env.ADMIN_FULL_NAME || 'Portal Administrator',
    email: process.env.ADMIN_EMAIL || 'admin@university.edu',
    username: process.env.ADMIN_USERNAME || 'admin',
    password: process.env.ADMIN_PASSWORD || 'admin123'
  },
  getSessionSecret
};
