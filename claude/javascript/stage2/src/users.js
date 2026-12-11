'use strict';

const { db, isUniqueViolation } = require('./db');
const { hashPassword } = require('./security');

// Shown on the public registration page instead of the specific reasons, so the page cannot be
// used to find out whether a given email address has an account.
const GENERIC_CONFLICT_MESSAGE = 'That username or email address is already in use.';

function findConflicts(email, username) {
  const errors = [];
  if (db.prepare('SELECT 1 AS found FROM users WHERE username = ?').get(username)) {
    errors.push('That username is already taken.');
  }
  if (db.prepare('SELECT 1 AS found FROM users WHERE email = ?').get(email)) {
    errors.push('An account with that email address already exists.');
  }
  return errors;
}

// Creates a user and returns { id }, or { errors, conflict: true } if the username or email is taken.
async function createUser({ fullName, email, username, password, role, mustChangePassword = false }) {
  const conflicts = findConflicts(email, username);
  if (conflicts.length) return { errors: conflicts, conflict: true };
  const passwordHash = await hashPassword(password);
  try {
    const result = db
      .prepare(
        `INSERT INTO users (full_name, email, username, password_hash, role, must_change_password)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(fullName, email, username, passwordHash, role, mustChangePassword ? 1 : 0);
    return { id: Number(result.lastInsertRowid) };
  } catch (err) {
    if (isUniqueViolation(err)) return { errors: [GENERIC_CONFLICT_MESSAGE], conflict: true };
    throw err;
  }
}

module.exports = { createUser, GENERIC_CONFLICT_MESSAGE };
