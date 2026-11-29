'use strict';

const { db, isUniqueViolation } = require('./db');
const { hashPassword } = require('./security');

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

// Creates a user and returns { id } or { errors } if the username or email is taken.
function createUser({ fullName, email, username, password, role }) {
  const conflicts = findConflicts(email, username);
  if (conflicts.length) return { errors: conflicts };
  try {
    const result = db
      .prepare('INSERT INTO users (full_name, email, username, password_hash, role) VALUES (?, ?, ?, ?, ?)')
      .run(fullName, email, username, hashPassword(password), role);
    return { id: Number(result.lastInsertRowid) };
  } catch (err) {
    if (isUniqueViolation(err)) return { errors: ['That username or email address is already in use.'] };
    throw err;
  }
}

module.exports = { createUser };
