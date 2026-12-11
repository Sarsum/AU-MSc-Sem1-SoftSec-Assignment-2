'use strict';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const USERNAME_RE = /^[A-Za-z0-9_.-]{3,30}$/;

const MIN_PASSWORD_LENGTH = 8;
const MAX_PASSWORD_LENGTH = 200;

// C0/C1 control characters (except tab, line feed, carriage return) and Unicode bidirectional
// controls. Bidi overrides can disguise text, e.g. make "invoice‮fdp.exe" display as "invoiceexe.pdf".
const UNSAFE_CHARS_MULTILINE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f؜‎‏‪-‮⁦-⁩]/g;
const UNSAFE_CHARS_SINGLE_LINE = /[\u0000-\u001f\u007f-\u009f؜‎‏‪-‮⁦-⁩]/g;

// Frequently used passwords that pass the length rule but are guessed first by attackers.
const COMMON_PASSWORDS = new Set([
  '00000000', '11111111', '12121212', '12341234', '12344321', '123123123', '12345678', '123456789',
  '1234567890', '123qweasd', '1q2w3e4r', '1q2w3e4r5t', '1qaz2wsx', '87654321', '88888888', '987654321',
  'aaaaaaaa', 'abc12345', 'abcd1234', 'abcdefgh', 'admin123', 'administrator', 'asdfasdf', 'asdfghjk',
  'asdfghjkl', 'baseball', 'changeme', 'charlie1', 'computer', 'football', 'iloveyou', 'letmein1',
  'login123', 'master12', 'michael1', 'monkey12', 'p@ssw0rd', 'p@ssword', 'passw0rd', 'password',
  'password!', 'password1', 'password12', 'password123', 'portal123', 'princess', 'qwerty12',
  'qwerty123', 'qwertyui', 'qwertyuiop', 'starwars', 'student1', 'student123', 'sunshine',
  'superman', 'teacher1', 'teacher123', 'trustno1', 'university', 'welcome1', 'welcome123',
  'whatever', 'zaq12wsx', 'zxcvbnm1', 'zxcvbnm123',
]);

// Returns the named form field as a string ('' when missing or not a single value).
function field(body, name) {
  const value = body ? body[name] : undefined;
  return typeof value === 'string' ? value : '';
}

// Removes control and bidi-override characters from user-supplied text.
function cleanText(value, { multiline = false } = {}) {
  const text = String(value || '');
  if (multiline) return text.replace(/\r\n?/g, '\n').replace(UNSAFE_CHARS_MULTILINE, '');
  return text.replace(UNSAFE_CHARS_SINGLE_LINE, '');
}

function hasUnsafeChars(value) {
  return cleanText(value) !== value;
}

// Validates a new password. `context` may hold the account's username and email, which the
// password must not contain.
function passwordError(password, context = {}) {
  if (password.length < MIN_PASSWORD_LENGTH) return `Password must be at least ${MIN_PASSWORD_LENGTH} characters long.`;
  if (password.length > MAX_PASSWORD_LENGTH) return `Password must be at most ${MAX_PASSWORD_LENGTH} characters long.`;

  const lower = password.toLowerCase();
  if (COMMON_PASSWORDS.has(lower) || /^(.)\1+$/.test(password)) {
    return 'This password is too common or easy to guess. Please choose a different one.';
  }
  const username = String(context.username || '').toLowerCase();
  if (username.length >= 3 && lower.includes(username)) {
    return 'Password must not contain your username.';
  }
  const email = String(context.email || '').toLowerCase();
  const emailLocalPart = email.split('@')[0];
  if (email && (lower === email || (emailLocalPart.length >= 3 && lower.includes(emailLocalPart)))) {
    return 'Password must not contain your email address.';
  }
  return null;
}

function isValidEmail(email) {
  return email.length <= 254 && EMAIL_RE.test(email) && !hasUnsafeChars(email);
}

function isValidUsername(username) {
  return USERNAME_RE.test(username);
}

// Validates the fields shared by student registration and teacher creation.
function validateNewAccount(body) {
  const values = {
    fullName: cleanText(field(body, 'fullName')).trim(),
    email: field(body, 'email').trim().toLowerCase(),
    username: field(body, 'username').trim(),
  };
  const password = field(body, 'password');
  const confirmPassword = field(body, 'confirmPassword');
  const errors = [];

  if (!values.fullName || values.fullName.length > 100) {
    errors.push('Full name is required (maximum 100 characters).');
  }
  if (!isValidEmail(values.email)) {
    errors.push('Please enter a valid email address.');
  }
  if (!isValidUsername(values.username)) {
    errors.push('Username must be 3-30 characters and may contain only letters, digits, dots, underscores and hyphens.');
  }
  const pwError = passwordError(password, { username: values.username, email: values.email });
  if (pwError) errors.push(pwError);
  if (password !== confirmPassword) errors.push('The two passwords do not match.');

  return { values, password, errors };
}

module.exports = {
  MIN_PASSWORD_LENGTH,
  MAX_PASSWORD_LENGTH,
  field,
  cleanText,
  passwordError,
  isValidEmail,
  isValidUsername,
  validateNewAccount,
};
