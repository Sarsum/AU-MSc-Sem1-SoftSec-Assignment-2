'use strict';

const express = require('express');
const config = require('../config');
const { db } = require('../db');
const {
  hashPassword,
  verifyPassword,
  needsRehash,
  getDummyPasswordHash,
  requireLogin,
} = require('../security');
const { field, passwordError, validateNewAccount } = require('../validation');
const { createUser, GENERIC_CONFLICT_MESSAGE } = require('../users');
const { destroyUserSessions } = require('../session-store');
const { removeInitialAdminCredentialsFile } = require('../bootstrap');
const { limiters, clientKey } = require('../rate-limit');
const { asyncHandler } = require('../helpers');

const router = express.Router();

const TOO_MANY_LOGINS = 'Too many failed login attempts. Please wait a few minutes and try again.';
const TOO_MANY_REGISTRATIONS = 'Too many accounts were created from your network. Please try again later.';
const TOO_MANY_PASSWORD_ATTEMPTS = 'Too many wrong password attempts. Please wait a few minutes and try again.';

function redirectIfLoggedIn(req, res, next) {
  if (req.user) return res.redirect('/dashboard');
  return next();
}

// Replaces the current session with a fresh one for the user (prevents session fixation).
function startUserSession(req, userId, flash, callback) {
  req.session.regenerate((err) => {
    if (err) return callback(err);
    req.session.userId = userId;
    if (flash) req.session.flash = flash;
    return req.session.save(callback);
  });
}

function logIn(req, res, next, userId, flash) {
  startUserSession(req, userId, flash, (err) => {
    if (err) return next(err);
    return res.redirect('/dashboard');
  });
}

function setRetryAfter(res, seconds) {
  if (seconds > 0) res.set('Retry-After', String(seconds));
}

router.get('/', (req, res) => {
  res.redirect(req.user ? '/dashboard' : '/login');
});

router.get('/login', redirectIfLoggedIn, (req, res) => {
  res.render('login', { title: 'Log in', username: '', errors: [] });
});

router.post(
  '/login',
  redirectIfLoggedIn,
  asyncHandler(async (req, res, next) => {
    const username = field(req.body, 'username').trim().slice(0, 254);
    const password = field(req.body, 'password');
    const ipKey = clientKey(req);
    const userKey = username.toLowerCase();

    if (limiters.loginByIp.isLimited(ipKey) || (userKey && limiters.loginByUser.isLimited(userKey))) {
      setRetryAfter(
        res,
        Math.max(limiters.loginByIp.retryAfterSeconds(ipKey), userKey ? limiters.loginByUser.retryAfterSeconds(userKey) : 0)
      );
      return res.status(429).render('login', { title: 'Log in', username, errors: [TOO_MANY_LOGINS] });
    }

    const user = username
      ? db.prepare('SELECT id, password_hash FROM users WHERE username = ?').get(username)
      : undefined;
    const storedHash = user ? user.password_hash : await getDummyPasswordHash();
    const passwordOk = await verifyPassword(password, storedHash);

    if (!user || !passwordOk) {
      limiters.loginByIp.hit(ipKey);
      if (userKey) limiters.loginByUser.hit(userKey);
      return res.status(401).render('login', {
        title: 'Log in',
        username,
        errors: ['Invalid username or password.'],
      });
    }

    limiters.loginByUser.reset(userKey);

    // Transparently upgrade hashes created with older (weaker) scrypt parameters.
    if (needsRehash(user.password_hash)) {
      const upgraded = await hashPassword(password);
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?').run(
        upgraded,
        user.id,
        user.password_hash
      );
    }

    return logIn(req, res, next, user.id, null);
  })
);

router.get('/register', redirectIfLoggedIn, (req, res) => {
  res.render('register', { title: 'Student registration', form: {}, errors: [] });
});

router.post(
  '/register',
  redirectIfLoggedIn,
  asyncHandler(async (req, res, next) => {
    const ipKey = clientKey(req);
    const { values, password, errors } = validateNewAccount(req.body);

    if (limiters.registration.isLimited(ipKey)) {
      setRetryAfter(res, limiters.registration.retryAfterSeconds(ipKey));
      return res.status(429).render('register', {
        title: 'Student registration',
        form: values,
        errors: [TOO_MANY_REGISTRATIONS],
      });
    }
    if (errors.length) {
      return res.status(400).render('register', { title: 'Student registration', form: values, errors });
    }

    limiters.registration.hit(ipKey);
    const result = await createUser({ ...values, password, role: 'student' });
    if (result.errors) {
      return res.status(400).render('register', {
        title: 'Student registration',
        form: values,
        errors: result.conflict ? [GENERIC_CONFLICT_MESSAGE] : result.errors,
      });
    }
    return logIn(req, res, next, result.id, {
      type: 'success',
      message: `Welcome, ${values.fullName}! Your student account has been created.`,
    });
  })
);

router.post('/logout', (req, res, next) => {
  req.session.destroy((err) => {
    if (err) return next(err);
    res.clearCookie(config.SESSION_COOKIE_NAME, {
      path: '/',
      httpOnly: true,
      sameSite: 'lax',
      secure: config.COOKIE_SECURE,
    });
    return res.redirect('/login');
  });
});

router.get('/account/password', requireLogin, (req, res) => {
  res.render('change-password', { title: 'Change password', errors: [] });
});

router.post(
  '/account/password',
  requireLogin,
  asyncHandler(async (req, res, next) => {
    const limiterKey = `user:${req.user.id}`;
    if (limiters.passwordChange.isLimited(limiterKey)) {
      setRetryAfter(res, limiters.passwordChange.retryAfterSeconds(limiterKey));
      return res.status(429).render('change-password', {
        title: 'Change password',
        errors: [TOO_MANY_PASSWORD_ATTEMPTS],
      });
    }

    const currentPassword = field(req.body, 'currentPassword');
    const newPassword = field(req.body, 'newPassword');
    const confirmPassword = field(req.body, 'confirmPassword');
    const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user.id);
    const errors = [];

    if (!(await verifyPassword(currentPassword, row.password_hash))) {
      limiters.passwordChange.hit(limiterKey);
      errors.push('Your current password is incorrect.');
    }
    const pwError = passwordError(newPassword, { username: req.user.username, email: req.user.email });
    if (pwError) errors.push(pwError);
    if (!pwError && newPassword === currentPassword) {
      errors.push('The new password must be different from your current password.');
    }
    if (newPassword !== confirmPassword) errors.push('The two new passwords do not match.');

    if (errors.length) {
      return res.status(400).render('change-password', { title: 'Change password', errors });
    }

    const userId = req.user.id;
    const newHash = await hashPassword(newPassword);
    db.prepare('UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?').run(newHash, userId);
    limiters.passwordChange.reset(limiterKey);
    if (req.user.role === 'admin') removeInitialAdminCredentialsFile();

    // Issue a new session id and sign the account out everywhere else, so anyone who knew the old
    // password (or holds a stolen session cookie) loses access.
    return startUserSession(
      req,
      userId,
      { type: 'success', message: 'Your password has been changed. You have been logged out on all other devices.' },
      (err) => {
        if (err) return next(err);
        destroyUserSessions(db, userId, req.sessionID);
        return res.redirect('/dashboard');
      }
    );
  })
);

module.exports = router;
