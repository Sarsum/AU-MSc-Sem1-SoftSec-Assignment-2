const path = require('path');
const express = require('express');
const session = require('express-session');
const multer = require('multer');
const config = require('./config');
const { initDatabase } = require('./db/database');
const SQLiteSessionStore = require('./db/sessionStore');
const { attachUser, flashMiddleware, ensureCsrf } = require('./middleware/auth');
const { createGeneralLimiter } = require('./middleware/rateLimit');

const authRoutes = require('./routes/auth');
const adminRoutes = require('./routes/admin');
const teacherRoutes = require('./routes/teacher');
const studentRoutes = require('./routes/student');
const coursesRoutes = require('./routes/courses');
const filesRoutes = require('./routes/files');

function createApp(options = {}) {
  const db = initDatabase(options.dbPath || config.DB_PATH);
  const app = express();

  app.disable('x-powered-by');
  app.set('view engine', 'ejs');
  app.set('views', path.join(config.ROOT_DIR, 'views'));

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'same-origin');
    next();
  });

  app.use(express.static(path.join(config.ROOT_DIR, 'public')));
  app.use(express.urlencoded({ extended: false }));
  app.use(createGeneralLimiter());

  app.use(
    session({
      name: 'portal.sid',
      secret: options.sessionSecret || config.getSessionSecret(),
      store: new SQLiteSessionStore(db),
      resave: false,
      saveUninitialized: false,
      cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: config.COOKIE_SECURE,
        path: '/',
        maxAge: 24 * 60 * 60 * 1000
      }
    })
  );

  app.use(attachUser);
  app.use(flashMiddleware);
  app.use(ensureCsrf);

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
    if (err instanceof multer.MulterError) {
      const message =
        err.code === 'LIMIT_FILE_SIZE'
          ? 'The uploaded file exceeds the 25 MB size limit.'
          : `File upload error: ${err.message}`;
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
