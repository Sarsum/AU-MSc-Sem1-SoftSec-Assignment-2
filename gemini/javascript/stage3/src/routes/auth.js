const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcryptjs');
const { getDb } = require('../db/database');
const { verifyCsrf, getHomePathForRole } = require('../middleware/auth');
const { createAuthLimiter } = require('../middleware/rateLimit');
const { validateUserFields } = require('../utils/validation');

const router = express.Router();
const DUMMY_HASH = '$2b$10$CwTycUXWue0Thq9StjUM0uJ8hN8C5xW0d7W7gYx3dD8r9eQ0mY2aO';
const loginLimiter = createAuthLimiter();
const registerLimiter = createAuthLimiter();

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

router.post('/login', loginLimiter, verifyCsrf, (req, res, next) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';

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
  const passwordMatches = bcrypt.compareSync(password, hashToCheck);

  if (!user || !passwordMatches) {
    return res.status(401).render('login', {
      title: 'Log In',
      error: 'Invalid username or password.',
      username
    });
  }

  return req.session.regenerate((regenErr) => {
    if (regenErr) {
      return next(regenErr);
    }
    req.session.userId = user.id;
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

router.post('/register', registerLimiter, verifyCsrf, (req, res) => {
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
    .prepare('SELECT id, username, email FROM users WHERE username = ? OR email = ? LIMIT 1')
    .get(values.username, values.email);

  if (existing) {
    const conflictMessage =
      existing.username === values.username
        ? 'That username is already taken.'
        : 'An account with that email address already exists.';
    return res.status(409).render('register', {
      title: 'Student Registration',
      errors: [conflictMessage],
      form
    });
  }

  const passwordHash = bcrypt.hashSync(values.password, 10);
  db.prepare(
    `INSERT INTO users (full_name, email, username, password_hash, role)
     VALUES (?, ?, ?, ?, 'student')`
  ).run(values.fullName, values.email, values.username, passwordHash);

  req.setFlash('success', 'Student account created successfully. You can now log in.');
  return res.redirect('/login');
});

router.post('/logout', verifyCsrf, (req, res, next) => {
  if (!req.session) {
    return res.redirect('/login');
  }
  return req.session.destroy((err) => {
    if (err) {
      return next(err);
    }
    res.clearCookie('portal.sid', { path: '/', httpOnly: true, sameSite: 'lax' });
    return res.redirect('/login');
  });
});

module.exports = router;
