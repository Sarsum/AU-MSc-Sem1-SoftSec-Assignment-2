'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const config = require('./config');
const { db } = require('./db');
const { hashPassword } = require('./security');

function getSessionSecret() {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  const file = path.join(config.DATA_DIR, 'session-secret');
  if (fs.existsSync(file)) {
    const existing = fs.readFileSync(file, 'utf8').trim();
    if (existing) return existing;
  }
  const secret = crypto.randomBytes(48).toString('hex');
  fs.writeFileSync(file, secret, { mode: 0o600 });
  return secret;
}

// Creates the initial administrator the first time the application starts (when no admin exists).
function ensureAdminAccount() {
  const existing = db.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").get();
  if (existing) return;

  const username = process.env.ADMIN_USERNAME || 'admin';
  const email = process.env.ADMIN_EMAIL || 'admin@university.local';
  const providedPassword = process.env.ADMIN_PASSWORD;

  if (providedPassword !== undefined && providedPassword.length < 8) {
    console.error('ADMIN_PASSWORD must be at least 8 characters long. The administrator account was not created.');
    process.exit(1);
  }

  const password = providedPassword || crypto.randomBytes(12).toString('base64url');

  db.prepare('INSERT INTO users (full_name, email, username, password_hash, role) VALUES (?, ?, ?, ?, ?)')
    .run('Administrator', email, username, hashPassword(password), 'admin');

  // Credentials are never written to the console/logs; a generated password only goes to a file readable by the owner.
  const lines = ['', '============================================================', ' Initial administrator account created'];

  if (providedPassword) {
    lines.push('   Username: the value of ADMIN_USERNAME (default "admin")');
    lines.push('   Password: the value of the ADMIN_PASSWORD environment variable');
  } else {
    const credentialsFile = path.join(config.DATA_DIR, 'initial-admin-credentials.txt');
    fs.writeFileSync(
      credentialsFile,
      `Student University Portal - initial administrator account\nUsername: ${username}\nPassword: ${password}\n\n` +
        'Log in, change the password via "Change password", then delete this file.\n',
      { mode: 0o600 }
    );
    lines.push('   Username and generated password were saved to:');
    lines.push(`   ${credentialsFile}`);
  }

  lines.push(' Change this password after your first login.');
  lines.push('============================================================');
  lines.push('');
  console.log(lines.join('\n'));
}

module.exports = { getSessionSecret, ensureAdminAccount };
