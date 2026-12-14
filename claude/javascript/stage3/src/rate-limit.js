'use strict';

const { rateLimit } = require('express-rate-limit');
const { renderError } = require('./helpers');

const FIFTEEN_MINUTES_MS = 15 * 60 * 1000;
const ONE_HOUR_MS = 60 * 60 * 1000;

function limitedResponse(message) {
  return (req, res) => renderError(res, 429, message);
}

// Failed login attempts per client IP. Successful logins (redirects) are not counted.
const loginLimiter = rateLimit({
  windowMs: FIFTEEN_MINUTES_MS,
  limit: 10,
  skipSuccessfulRequests: true,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  handler: limitedResponse('Too many failed login attempts. Please wait 15 minutes and try again.'),
});

// Registration attempts per client IP.
const registerLimiter = rateLimit({
  windowMs: ONE_HOUR_MS,
  limit: 20,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  handler: limitedResponse('Too many registration attempts. Please wait an hour and try again.'),
});

// Failed password-change attempts per logged-in user (must run after requireLogin).
const passwordChangeLimiter = rateLimit({
  windowMs: FIFTEEN_MINUTES_MS,
  limit: 10,
  skipSuccessfulRequests: true,
  keyGenerator: (req) => `user:${req.user.id}`,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  handler: limitedResponse('Too many failed password change attempts. Please wait 15 minutes and try again.'),
});

module.exports = { loginLimiter, registerLimiter, passwordChangeLimiter };
