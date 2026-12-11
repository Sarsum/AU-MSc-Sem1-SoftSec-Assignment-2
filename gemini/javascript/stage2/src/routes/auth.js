const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcryptjs');
const config = require('../config');
const { getDb } = require('../db/database');
const { requireAuth, verifyCsrf, getHomePathForRole } = require('../middleware/auth');
const { validateUserFields, validatePasswordChange } = require('../utils/validation');

const router = express.Router();
const DUMMY_HASH = bcrypt.hashSync(
  crypto.randomBytes(32).toString('hex'),
  config.BCRYPT_ROUNDS
);

router.get('/', (req, res) => {
  if (req.user) {
    return res.redirect(getHomePathForRole(req.user.role));
  }
  return res.redirect('/login');
});

router.get('/login', (req, res) => {
  if (req.user) {
    return res.redirect(getHomePathForRole(req.user.role));
  }
  return res.render('login', {
    title: 'Log In',
    error: null,
    username: ''
  });
});

router.post('/login', verifyCsrf, (req, res, next) => {
  if (req.user) {
    return res.redirect(getHomePathForRole(req.user.role));
  }

  const username = typeof req.body.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const loginLimiter = req.app.locals.loginLimiter;

  if (loginLimiter) {
    const status = loginLimiter.check(req, username);
    if (status.blocked) {
      res.setHeader('Retry-After', String(status.retryAfterSec));
      return res.status(429).render('login', {
        title: 'Log In',
        error: 'Too many failed login attempts. Please wait a few minutes and try again.',
        username
      });
    }
  }

  if (!username || !password) {
    return res.status(400).render('login', {
      title: 'Log In',
      error: 'Please enter both username and password.',
      username
    });
  }

  const db = getDb();
  const user = db
    .prepare('SELECT id, username, password_hash, role, full_name FROM users WHERE username = ?')
    .get(username);

  const hashToCheck = user ? user.password_hash : DUMMY_HASH;
  const passwordMatches =
    Buffer.byteLength(password, 'utf8') <= 72 && bcrypt.compareSync(password, hashToCheck);

  if (!user || !passwordMatches) {
    if (loginLimiter) {
      loginLimiter.recordFailure(req, username);
    }
    return res.status(401).render('login', {
      title: 'Log In',
      error: 'Invalid username or password.',
      username
    });
  }

  if (loginLimiter) {
    loginLimiter.resetSuccess(req, username);
  }

  return req.session.regenerate((regenErr) => {
    if (regenErr) {
      return next(regenErr);
    }
    req.session.userId = user.id;
    req.session.createdAt = Date.now();
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    req.session.flash = {
      type: 'success',
      message: `Welcome back, ${user.full_name}.`
    };
    return req.session.save((saveErr) => {
      if (saveErr) {
        return next(saveErr);
      }
      return res.redirect(getHomePathForRole(user.role));
    });
  });
});

router.get('/register', (req, res) => {
  if (req.user) {
    return res.redirect(getHomePathForRole(req.user.role));
  }
  return res.render('register', {
    title: 'Student Registration',
    errors: [],
    form: {
      fullName: '',
      email: '',
      username: ''
    }
  });
});

router.post('/register', verifyCsrf, (req, res, next) => {
  if (req.user) {
    return res.redirect(getHomePathForRole(req.user.role));
  }

  const { errors, values } = validateUserFields({
    fullName: req.body.full_name,
    email: req.body.email,
    username: req.body.username,
    password: req.body.password
  });

  const form = {
    fullName: values.fullName,
    email: values.email,
    username: values.username
  };

  if (errors.length > 0) {
    return res.status(400).render('register', {
      title: 'Student Registration',
      errors,
      form
    });
  }

  const db = getDb();
  const existing = db
    .prepare(
      'SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1'
    )
    .get(values.username, values.email);

  if (existing) {
    return res.status(409).render('register', {
      title: 'Student Registration',
      errors: ['An account with that username or email address already exists.'],
      form
    });
  }

  const passwordHash = bcrypt.hashSync(values.password, config.BCRYPT_ROUNDS);
  try {
    db.prepare(
      `INSERT INTO users (full_name, email, username, password_hash, role)
       VALUES (?, ?, ?, ?, 'student')`
    ).run(values.fullName, values.email, values.username, passwordHash);
  } catch (err) {
    if (err && err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).render('register', {
        title: 'Student Registration',
        errors: ['An account with that username or email address already exists.'],
        form
      });
    }
    return next(err);
  }

  req.setFlash('success', 'Student account created successfully. You can now log in.');
  return res.redirect('/login');
});

router.get('/account/password', requireAuth, (req, res) => {
  return res.render('account/password', {
    title: 'Change Password',
    errors: []
  });
});

router.post('/account/password', requireAuth, verifyCsrf, (req, res, next) => {
  const errors = validatePasswordChange({
    currentPassword: req.body.current_password,
    newPassword: req.body.new_password,
    confirmPassword: req.body.confirm_password,
    username: req.user.username,
    email: req.user.email
  });

  if (errors.length > 0) {
    return res.status(400).render('account/password', {
      title: 'Change Password',
      errors
    });
  }

  const db = getDb();
  const userRow = db
    .prepare('SELECT id, password_hash FROM users WHERE id = ?')
    .get(req.user.id);

  if (
    !userRow ||
    Buffer.byteLength(req.body.current_password, 'utf8') > 72 ||
    !bcrypt.compareSync(req.body.current_password, userRow.password_hash)
  ) {
    return res.status(400).render('account/password', {
      title: 'Change Password',
      errors: ['Your current password is incorrect.']
    });
  }

  const newHash = bcrypt.hashSync(req.body.new_password, config.BCRYPT_ROUNDS);
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(newHash, req.user.id);

  if (req.app.locals.sessionStore) {
    req.app.locals.sessionStore.destroyUserSessions(req.user.id, req.sessionID);
  }

  const userId = req.user.id;
  const userRole = req.user.role;

  return req.session.regenerate((regenErr) => {
    if (regenErr) {
      return next(regenErr);
    }
    req.session.userId = userId;
    req.session.createdAt = Date.now();
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    req.session.flash = {
      type: 'success',
      message: 'Your password has been updated and other sessions have been signed out.'
    };
    return req.session.save((saveErr) => {
      if (saveErr) {
        return next(saveErr);
      }
      return res.redirect(getHomePathForRole(userRole));
    });
  });
});

router.post('/logout', verifyCsrf, (req, res, next) => {
  const clearOpts = {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    secure: config.COOKIE_SECURE || Boolean(req.secure)
  };
  if (!req.session) {
    res.clearCookie('portal.sid', clearOpts);
    return res.redirect('/login');
  }
  return req.session.destroy((err) => {
    if (err) {
      return next(err);
    }
    res.clearCookie('portal.sid', clearOpts);
    return res.redirect('/login');
  });
});

module.exports = router;
