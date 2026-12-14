'use strict';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const USERNAME_RE = /^[A-Za-z0-9_.-]{3,30}$/;

// Returns the named form field as a string ('' when missing or not a single value).
function field(body, name) {
  const value = body ? body[name] : undefined;
  return typeof value === 'string' ? value : '';
}

function passwordError(password) {
  if (password.length < 8) return 'Password must be at least 8 characters long.';
  if (password.length > 200) return 'Password must be at most 200 characters long.';
  return null;
}

// Validates the fields shared by student registration and teacher creation.
function validateNewAccount(body) {
  const values = {
    fullName: field(body, 'fullName').trim(),
    email: field(body, 'email').trim().toLowerCase(),
    username: field(body, 'username').trim(),
  };
  const password = field(body, 'password');
  const confirmPassword = field(body, 'confirmPassword');
  const errors = [];

  if (!values.fullName || values.fullName.length > 100) {
    errors.push('Full name is required (maximum 100 characters).');
  }
  if (values.email.length > 254 || !EMAIL_RE.test(values.email)) {
    errors.push('Please enter a valid email address.');
  }
  if (!USERNAME_RE.test(values.username)) {
    errors.push('Username must be 3-30 characters and may contain only letters, digits, dots, underscores and hyphens.');
  }
  const pwError = passwordError(password);
  if (pwError) errors.push(pwError);
  if (password !== confirmPassword) errors.push('The two passwords do not match.');

  return { values, password, errors };
}

module.exports = { field, passwordError, validateNewAccount };
