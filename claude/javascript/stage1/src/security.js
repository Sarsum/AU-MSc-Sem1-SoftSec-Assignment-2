'use strict';

const crypto = require('node:crypto');
const { db } = require('./db');
const { renderError } = require('./helpers');

const SCRYPT_KEYLEN = 64;

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}

function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const salt = Buffer.from(parts[1], 'hex');
  const expected = Buffer.from(parts[2], 'hex');
  if (salt.length === 0 || expected.length === 0) return false;
  const actual = crypto.scryptSync(password, salt, expected.length);
  return crypto.timingSafeEqual(actual, expected);
}

// Used to keep login timing similar whether or not the username exists.
const DUMMY_PASSWORD_HASH = hashPassword(crypto.randomBytes(16).toString('hex'));

function loadUser(req, res, next) {
  req.user = null;
  res.locals.currentUser = null;
  if (req.session && req.session.userId) {
    const user = db
      .prepare('SELECT id, full_name, email, username, role FROM users WHERE id = ?')
      .get(req.session.userId);
    if (user) {
      req.user = user;
      res.locals.currentUser = user;
    } else {
      delete req.session.userId;
    }
  }
  next();
}

function requireLogin(req, res, next) {
  if (!req.user) {
    if (req.session) req.session.flash = { type: 'info', message: 'Please log in to continue.' };
    return res.redirect('/login');
  }
  return next();
}

function requireRole(...roles) {
  return [
    requireLogin,
    (req, res, next) => {
      if (!roles.includes(req.user.role)) {
        return renderError(res, 403, 'You do not have permission to access this page.');
      }
      return next();
    },
  ];
}

function ensureCsrfToken(req, res, next) {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }
  res.locals.csrfToken = req.session.csrfToken;
  next();
}

function isValidCsrf(req) {
  const sent = req.body && typeof req.body._csrf === 'string' ? req.body._csrf : '';
  const expected = (req.session && req.session.csrfToken) || '';
  if (!sent || !expected || sent.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(sent), Buffer.from(expected));
}

// Multipart forms are parsed by multer inside the upload routes, which then check the token themselves.
const MULTIPART_ROUTES = /^\/courses\/\d+\/(materials|submissions)$/;

function csrfProtection(req, res, next) {
  if (req.method !== 'POST') return next();
  if (req.is('multipart/form-data')) {
    if (MULTIPART_ROUTES.test(req.path)) return next();
    return renderError(res, 400, 'File uploads are not accepted here.');
  }
  if (!isValidCsrf(req)) {
    return renderError(res, 403, 'Your form has expired or is invalid. Please go back, reload the page and try again.');
  }
  return next();
}

module.exports = {
  hashPassword,
  verifyPassword,
  DUMMY_PASSWORD_HASH,
  loadUser,
  requireLogin,
  requireRole,
  ensureCsrfToken,
  isValidCsrf,
  csrfProtection,
};
