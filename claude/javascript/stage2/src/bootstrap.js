'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const config = require('./config');
const { db, restrictPermissions } = require('./db');
const { createUser } = require('./users');
const { passwordError, isValidEmail, isValidUsername } = require('./validation');

function fail(message) {
  console.error(message);
  process.exit(1);
}

function getSessionSecret() {
  const fromEnv = process.env.SESSION_SECRET;
  if (fromEnv !== undefined && fromEnv !== '') {
    if (fromEnv.length < config.MIN_SESSION_SECRET_LENGTH) {
      fail(
        `SESSION_SECRET must be at least ${config.MIN_SESSION_SECRET_LENGTH} characters long ` +
          '(use a long random value, e.g. from "openssl rand -hex 32").'
      );
    }
    return fromEnv;
  }

  const file = config.SESSION_SECRET_FILE;
  if (fs.existsSync(file)) {
    restrictPermissions(file, 0o600);
    const existing = fs.readFileSync(file, 'utf8').trim();
    if (existing.length >= config.MIN_SESSION_SECRET_LENGTH) return existing;
  }
  const secret = crypto.randomBytes(48).toString('hex');
  fs.writeFileSync(file, secret, { mode: 0o600 });
  restrictPermissions(file, 0o600);
  return secret;
}

// Creates the initial administrator the first time the application starts (when no admin exists).
async function ensureAdminAccount() {
  const existing = db.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").get();
  if (existing) {
    restrictPermissions(config.INITIAL_ADMIN_CREDENTIALS_FILE, 0o600);
    return;
  }

  const username = (process.env.ADMIN_USERNAME || 'admin').trim();
  const email = (process.env.ADMIN_EMAIL || 'admin@university.local').trim().toLowerCase();
  const providedPassword = process.env.ADMIN_PASSWORD;

  if (!isValidUsername(username)) {
    fail('ADMIN_USERNAME must be 3-30 characters (letters, digits, dots, underscores and hyphens). The administrator account was not created.');
  }
  if (!isValidEmail(email)) {
    fail('ADMIN_EMAIL is not a valid email address. The administrator account was not created.');
  }
  if (providedPassword !== undefined) {
    const pwError = passwordError(providedPassword, { username, email });
    if (pwError) fail(`ADMIN_PASSWORD is not acceptable: ${pwError} The administrator account was not created.`);
  }

  const generated = !providedPassword;
  const password = providedPassword || crypto.randomBytes(18).toString('base64url');

  const result = await createUser({
    fullName: 'Administrator',
    email,
    username,
    password,
    role: 'admin',
    // A generated password ends up in the terminal and in a file, so it must be replaced at first login.
    mustChangePassword: generated,
  });
  if (result.errors) {
    fail(`The administrator account could not be created: ${result.errors.join(' ')}`);
  }

  const lines = [
    '',
    '============================================================',
    ' Initial administrator account created',
    `   Username: ${username}`,
  ];

  if (generated) {
    const credentialsFile = config.INITIAL_ADMIN_CREDENTIALS_FILE;
    fs.writeFileSync(
      credentialsFile,
      `Student University Portal - initial administrator account\nUsername: ${username}\nPassword: ${password}\n\n` +
        'You will be asked to choose a new password at your first login; this file is deleted automatically then.\n',
      { mode: 0o600 }
    );
    restrictPermissions(credentialsFile, 0o600);
    lines.push(`   Password: ${password}`);
    lines.push(`   (also saved to ${credentialsFile})`);
    lines.push(' You must choose a new password at your first login.');
  } else {
    lines.push('   Password: (the value of the ADMIN_PASSWORD environment variable)');
    lines.push(' Remove ADMIN_PASSWORD from your environment/scripts now that the account exists.');
  }

  lines.push('============================================================');
  lines.push('');
  console.log(lines.join('\n'));
}

// Removes the file with the generated initial admin password (once it is no longer valid).
function removeInitialAdminCredentialsFile() {
  fs.rm(config.INITIAL_ADMIN_CREDENTIALS_FILE, { force: true }, (err) => {
    if (err) console.error('Failed to remove the initial administrator credentials file:', err);
  });
}

module.exports = { getSessionSecret, ensureAdminAccount, removeInitialAdminCredentialsFile };
