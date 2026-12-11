'use strict';

// Files created by the app (database, session secret, uploads) are readable by the app's user only.
process.umask(0o077);

const path = require('node:path');
const express = require('express');
const session = require('express-session');
const config = require('./config');
const { db } = require('./db');
const { SqliteSessionStore } = require('./session-store');
const { getSessionSecret, ensureAdminAccount } = require('./bootstrap');
const security = require('./security');
const { limiters, limitRequests, clientKey } = require('./rate-limit');
const { renderError, formatBytes, formatDate } = require('./helpers');

const app = express();

app.set('view engine', 'ejs');
app.set('views', path.join(config.ROOT, 'views'));
app.disable('x-powered-by');
app.set('trust proxy', config.TRUST_PROXY);
// Parse query strings with Node's querystring module (flat key/value pairs only) instead of "qs",
// so no nested objects/arrays can be injected through the URL.
app.set('query parser', 'simple');

// Defaults so every template (including error pages) can rely on these variables.
app.use((req, res, next) => {
  res.locals.currentUser = null;
  res.locals.flash = null;
  res.locals.csrfToken = '';
  res.locals.formatBytes = formatBytes;
  res.locals.formatDate = formatDate;
  next();
});

app.use(security.securityHeaders);
app.use(
  limitRequests(limiters.global, clientKey, 'You are sending too many requests. Please slow down and try again shortly.')
);

app.use(express.static(path.join(config.ROOT, 'public'), { dotfiles: 'ignore', index: false, redirect: false }));

// Everything below is dynamic and personal: never cache it.
app.use(security.noStore);
app.use(express.urlencoded({ extended: false, limit: '100kb', parameterLimit: 50 }));

app.use(
  session({
    name: config.SESSION_COOKIE_NAME,
    secret: getSessionSecret(),
    store: new SqliteSessionStore(db),
    resave: false,
    saveUninitialized: false,
    cookie: {
      path: '/',
      httpOnly: true,
      sameSite: 'lax',
      secure: config.COOKIE_SECURE,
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
    if (!req.session.userId) security.limitAnonymousSession(req);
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
  const status = Number(err && (err.status || err.statusCode));
  if (res.headersSent) {
    console.error(err);
    return undefined;
  }
  if (status === 413 || (err && err.type === 'entity.too.large')) {
    return renderError(res, 413, 'The submitted form is too large.');
  }
  // Client errors (malformed URL encoding, bad request bodies, ...) are not logged as server failures
  // and never expose internal details.
  if (status >= 400 && status < 500) {
    return renderError(res, status, 'The request could not be processed.');
  }
  console.error(err);
  return renderError(res, 500, 'Something went wrong on our side. Please try again.');
});

async function start() {
  await ensureAdminAccount();
  // Pre-compute the dummy hash used for unknown usernames so the first failed login is not faster.
  await security.getDummyPasswordHash();

  const server = app.listen(config.PORT, () => {
    console.log(`Student University Portal is running at http://localhost:${config.PORT}`);
    if (!config.COOKIE_SECURE) {
      console.log('Note: COOKIE_SECURE is not enabled. Serve the portal over HTTPS and set COOKIE_SECURE=true in production.');
    }
  });
  // Limit how long slow clients may hold connections open (slowloris-style attacks).
  server.headersTimeout = 20 * 1000;
  server.requestTimeout = 5 * 60 * 1000;
  server.keepAliveTimeout = 5 * 1000;
  server.maxHeadersCount = 100;
}

start().catch((err) => {
  console.error('Failed to start the Student University Portal:', err);
  process.exit(1);
});
