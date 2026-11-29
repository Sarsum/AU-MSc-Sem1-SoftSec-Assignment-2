'use strict';

const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const DATA_DIR = path.join(ROOT, 'data');
const UPLOAD_DIR = path.join(ROOT, 'uploads');

module.exports = {
  ROOT,
  PORT: Number(process.env.PORT) || 3000,
  DATA_DIR,
  DB_FILE: path.join(DATA_DIR, 'portal.db'),
  UPLOAD_DIR,
  MATERIALS_DIR: path.join(UPLOAD_DIR, 'materials'),
  SUBMISSIONS_DIR: path.join(UPLOAD_DIR, 'submissions'),
  MAX_UPLOAD_BYTES: 25 * 1024 * 1024,
  SESSION_COOKIE_NAME: 'portal.sid',
  SESSION_MAX_AGE_MS: 8 * 60 * 60 * 1000,
};
