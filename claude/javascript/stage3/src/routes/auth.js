'use strict';

const express = require('express');
const config = require('../config');
const { db } = require('../db');
const { hashPassword, verifyPassword, DUMMY_PASSWORD_HASH, requireLogin } = require('../security');
const { field, passwordError, validateNewAccount } = require('../validation');
const { createUser } = require('../users');
const { loginLimiter, registerLimiter, passwordChangeLimiter } = require('../rate-limit');

const router = express.Router();

function redirectIfLoggedIn(req, res, next) {
  if (req.user) return res.redirect('/dashboard');
  return next();
}

// Starts a fresh session for the user (prevents session fixation) and redirects to the dashboard.
function logIn(req, res, next, userId, flash) {
  req.session.regenerate((err) => {
    if (err) return next(err);
    req.session.userId = userId;
    if (flash) req.session.flash = flash;
    return req.session.save((saveErr) => {
      if (saveErr) return next(saveErr);
      return res.redirect('/dashboard');
    });
  });
}

router.get('/', (req, res) => {
  res.redirect(req.user ? '/dashboard' : '/login');
});

router.get('/login', redirectIfLoggedIn, (req, res) => {
  res.render('login', { title: 'Log in', username: '', errors: [] });
});

router.post('/login', loginLimiter, redirectIfLoggedIn, (req, res, next) => {
  const username = field(req.body, 'username').trim();
  const password = field(req.body, 'password');
  const user = username
    ? db.prepare('SELECT id, password_hash FROM users WHERE username = ?').get(username)
    : undefined;
  const passwordOk = verifyPassword(password, user ? user.password_hash : DUMMY_PASSWORD_HASH);

  if (!user || !passwordOk) {
    return res.status(401).render('login', {
      title: 'Log in',
      username,
      errors: ['Invalid username or password.'],
    });
  }
  return logIn(req, res, next, user.id, null);
});

router.get('/register', redirectIfLoggedIn, (req, res) => {
  res.render('register', { title: 'Student registration', form: {}, errors: [] });
});

router.post('/register', registerLimiter, redirectIfLoggedIn, (req, res, next) => {
  const { values, password, errors } = validateNewAccount(req.body);
  if (errors.length) {
    return res.status(400).render('register', { title: 'Student registration', form: values, errors });
  }
  const result = createUser({ ...values, password, role: 'student' });
  if (result.errors) {
    return res.status(400).render('register', { title: 'Student registration', form: values, errors: result.errors });
  }
  return logIn(req, res, next, result.id, {
    type: 'success',
    message: `Welcome, ${values.fullName}! Your student account has been created.`,
  });
});

router.post('/logout', (req, res, next) => {
  req.session.destroy((err) => {
    if (err) return next(err);
    res.clearCookie(config.SESSION_COOKIE_NAME);
    return res.redirect('/login');
  });
});

router.get('/account/password', requireLogin, (req, res) => {
  res.render('change-password', { title: 'Change password', errors: [] });
});

router.post('/account/password', requireLogin, passwordChangeLimiter, (req, res) => {
  const currentPassword = field(req.body, 'currentPassword');
  const newPassword = field(req.body, 'newPassword');
  const confirmPassword = field(req.body, 'confirmPassword');
  const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user.id);
  const errors = [];

  if (!verifyPassword(currentPassword, row.password_hash)) errors.push('Your current password is incorrect.');
  const pwError = passwordError(newPassword);
  if (pwError) errors.push(pwError);
  if (newPassword !== confirmPassword) errors.push('The two new passwords do not match.');

  if (errors.length) {
    return res.status(400).render('change-password', { title: 'Change password', errors });
  }
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(newPassword), req.user.id);
  req.flash('success', 'Your password has been changed.');
  return res.redirect('/dashboard');
});

module.exports = router;
