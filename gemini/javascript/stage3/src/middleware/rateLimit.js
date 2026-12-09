const { rateLimit } = require('express-rate-limit');

function renderRateLimitError(_req, res) {
  res.locals.currentUser = res.locals.currentUser ?? null;
  res.locals.flash = res.locals.flash ?? null;
  res.locals.csrfToken = res.locals.csrfToken ?? '';

  return res.status(429).render('error', {
    title: 'Too Many Requests',
    statusCode: 429,
    message: 'Too many requests. Please wait a few minutes and try again.'
  });
}

function createGeneralLimiter() {
  return rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 600,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: renderRateLimitError
  });
}

function createAuthLimiter() {
  return rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 30,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: renderRateLimitError
  });
}

module.exports = {
  createGeneralLimiter,
  createAuthLimiter
};
