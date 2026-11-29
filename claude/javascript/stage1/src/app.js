'use strict';

const path = require('node:path');
const express = require('express');
const session = require('express-session');
const config = require('./config');
const { db } = require('./db');
const { SqliteSessionStore } = require('./session-store');
const { getSessionSecret, ensureAdminAccount } = require('./bootstrap');
const security = require('./security');
const { renderError, formatBytes, formatDate } = require('./helpers');

const app = express();

app.set('view engine', 'ejs');
app.set('views', path.join(config.ROOT, 'views'));
app.disable('x-powered-by');

// Defaults so every template (including error pages) can rely on these variables.
app.use((req, res, next) => {
  res.locals.currentUser = null;
  res.locals.flash = null;
  res.locals.csrfToken = '';
  res.locals.formatBytes = formatBytes;
  res.locals.formatDate = formatDate;
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
    'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'",
  });
  next();
});

app.use(express.static(path.join(config.ROOT, 'public')));
app.use(express.urlencoded({ extended: false, limit: '100kb' }));

app.use(
  session({
    name: config.SESSION_COOKIE_NAME,
    secret: getSessionSecret(),
    store: new SqliteSessionStore(db),
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.COOKIE_SECURE === 'true',
      maxAge: config.SESSION_MAX_AGE_MS,
    },
  })
);

// One-time flash messages shown on the next page.
app.use((req, res, next) => {
  if (req.session.flash) {
    res.locals.flash = req.session.flash;
    delete req.session.flash;
  }
  req.flash = (type, message) => {
    req.session.flash = { type, message };
  };
  next();
});

app.use(security.loadUser);
app.use(security.ensureCsrfToken);
app.use(security.csrfProtection);

app.use(require('./routes/auth'));
app.use(require('./routes/admin'));
app.use(require('./routes/courses'));

app.use((req, res) => {
  renderError(res, 404, 'The page you are looking for does not exist.');
});

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error(err);
  if (res.headersSent) return undefined;
  if (err.type === 'entity.too.large') return renderError(res, 413, 'The submitted form is too large.');
  return renderError(res, 500, 'Something went wrong on our side. Please try again.');
});

ensureAdminAccount();

app.listen(config.PORT, () => {
  console.log(`Student University Portal is running at http://localhost:${config.PORT}`);
});
