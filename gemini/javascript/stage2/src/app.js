const path = require('path');
const express = require('express');
const session = require('express-session');
const multer = require('multer');
const config = require('./config');
const { initDatabase } = require('./db/database');
const SQLiteSessionStore = require('./db/sessionStore');
const { attachUser, flashMiddleware, ensureCsrf } = require('./middleware/auth');
const { createRateLimiter, createLoginBruteForceLimiter } = require('./middleware/rateLimit');

const authRoutes = require('./routes/auth');
const adminRoutes = require('./routes/admin');
const teacherRoutes = require('./routes/teacher');
const studentRoutes = require('./routes/student');
const coursesRoutes = require('./routes/courses');
const filesRoutes = require('./routes/files');

function createApp(options = {}) {
  const db = initDatabase(options.dbPath || config.DB_PATH);
  const app = express();
  const sessionStore = new SQLiteSessionStore(db);

  app.locals.sessionStore = sessionStore;
  app.locals.loginLimiter = createLoginBruteForceLimiter();

  app.disable('x-powered-by');
  if (config.TRUST_PROXY !== false) {
    app.set('trust proxy', config.TRUST_PROXY);
  }
  app.set('view engine', 'ejs');
  app.set('views', path.join(config.ROOT_DIR, 'views'));

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'same-origin');
    res.setHeader('X-DNS-Prefetch-Control', 'off');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader(
      'Permissions-Policy',
      'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
    );
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    );
    if (req.secure) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
  });

  app.use(
    express.static(path.join(config.ROOT_DIR, 'public'), {
      dotfiles: 'ignore',
      index: false
    })
  );

  app.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    next();
  });

  app.use(
    express.urlencoded({
      extended: false,
      limit: '64kb',
      parameterLimit: 100
    })
  );

  app.use(
    session({
      name: 'portal.sid',
      secret: options.sessionSecret || config.getSessionSecret(),
      store: sessionStore,
      resave: false,
      saveUninitialized: false,
      cookie: {
        httpOnly: true,
        sameSite: 'lax',
        path: '/',
        secure: config.COOKIE_SECURE ? true : 'auto',
        maxAge: config.SESSION_IDLE_MS
      }
    })
  );

  app.use(attachUser);
  app.use(flashMiddleware);
  app.use(ensureCsrf);

  const registerLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 20,
    message: 'Too many registration attempts. Please try again later.'
  });
  const uploadLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 30,
    keyGenerator: (req) => (req.user ? `user:${req.user.id}` : req.ip || 'unknown'),
    message: 'Too many file uploads. Please wait a few minutes before uploading again.'
  });
  const passwordChangeLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 10,
    keyGenerator: (req) => (req.user ? `user:${req.user.id}` : req.ip || 'unknown'),
    message: 'Too many password change attempts. Please try again later.'
  });

  app.post('/register', registerLimiter);
  app.post('/account/password', passwordChangeLimiter);
  app.post('/courses/:id/materials', uploadLimiter);
  app.post('/courses/:id/submissions', uploadLimiter);

  app.use(authRoutes);
  app.use(adminRoutes);
  app.use(teacherRoutes);
  app.use(studentRoutes);
  app.use(coursesRoutes);
  app.use(filesRoutes);

  app.use((_req, res) => {
    res.status(404).render('error', {
      title: 'Page Not Found',
      statusCode: 404,
      message: 'The page you requested could not be found.'
    });
  });

  app.use((err, _req, res, _next) => {
    if (err && (err.name === 'CsrfError' || err.code === 'EBADCSRFTOKEN')) {
      return res.status(403).render('error', {
        title: 'Forbidden',
        statusCode: 403,
        message: 'Invalid or missing security token. Please refresh the page and try again.'
      });
    }

    if (err && err.type === 'entity.too.large') {
      return res.status(413).render('error', {
        title: 'Payload Too Large',
        statusCode: 413,
        message: 'The submitted form data exceeds the allowed size limit.'
      });
    }

    if (err instanceof multer.MulterError) {
      let message = 'The file upload could not be processed.';
      if (err.code === 'LIMIT_FILE_SIZE') {
        message = 'The uploaded file exceeds the 25 MB size limit.';
      } else if (err.code === 'LIMIT_FILE_COUNT' || err.code === 'LIMIT_UNEXPECTED_FILE') {
        message = 'Only one file may be uploaded per submission using the expected form field.';
      } else if (err.code === 'LIMIT_FIELD_COUNT' || err.code === 'LIMIT_PART_COUNT' || err.code === 'LIMIT_FIELD_VALUE') {
        message = 'The upload request exceeded allowed form field limits.';
      }
      return res.status(400).render('error', {
        title: 'Upload Error',
        statusCode: 400,
        message
      });
    }

    console.error('Unhandled application error:', err);
    return res.status(500).render('error', {
      title: 'Server Error',
      statusCode: 500,
      message: 'An unexpected error occurred. Please try again.'
    });
  });

  return app;
}

module.exports = { createApp };
