const crypto = require('crypto');
const { getDb } = require('../db/database');

function attachUser(req, res, next) {
  res.locals.currentUser = null;
  req.user = null;

  if (req.session && req.session.userId) {
    const db = getDb();
    const user = db
      .prepare('SELECT id, full_name, email, username, role, created_at FROM users WHERE id = ?')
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

function flashMiddleware(req, res, next) {
  res.locals.flash = req.session && req.session.flash ? req.session.flash : null;
  if (req.session && req.session.flash) {
    delete req.session.flash;
  }

  req.setFlash = (type, message) => {
    if (req.session) {
      req.session.flash = { type, message };
    }
  };

  next();
}

function ensureCsrf(req, res, next) {
  if (req.session) {
    if (!req.session.csrfToken) {
      req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    }
    res.locals.csrfToken = req.session.csrfToken;
  } else {
    res.locals.csrfToken = '';
  }
  next();
}

function isValidCsrfToken(req) {
  const sessionToken = req.session && req.session.csrfToken;
  const submittedToken = req.body && typeof req.body._csrf === 'string' ? req.body._csrf : '';

  if (!sessionToken || !submittedToken) {
    return false;
  }

  const a = Buffer.from(sessionToken, 'utf8');
  const b = Buffer.from(submittedToken, 'utf8');
  if (a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

function verifyCsrf(req, res, next) {
  if (isValidCsrfToken(req)) {
    return next();
  }
  return res.status(403).render('error', {
    title: 'Forbidden',
    statusCode: 403,
    message: 'Invalid or missing security token. Please refresh the page and try again.'
  });
}

function requireAuth(req, res, next) {
  if (!req.user) {
    req.setFlash('error', 'Please log in to continue.');
    return res.redirect('/login');
  }
  return next();
}

function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      req.setFlash('error', 'Please log in to continue.');
      return res.redirect('/login');
    }
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).render('error', {
        title: 'Access Denied',
        statusCode: 403,
        message: 'You do not have permission to access this page.'
      });
    }
    return next();
  };
}

function getHomePathForRole(role) {
  switch (role) {
    case 'administrator':
      return '/admin';
    case 'teacher':
      return '/teacher';
    case 'student':
      return '/student';
    default:
      return '/login';
  }
}

module.exports = {
  attachUser,
  flashMiddleware,
  ensureCsrf,
  isValidCsrfToken,
  verifyCsrf,
  requireAuth,
  requireRole,
  getHomePathForRole
};
