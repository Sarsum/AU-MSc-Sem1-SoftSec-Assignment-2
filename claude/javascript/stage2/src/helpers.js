'use strict';

const STATUS_TITLES = {
  400: 'Bad request',
  403: 'Access denied',
  404: 'Not found',
  413: 'Request too large',
  429: 'Too many requests',
};

function renderError(res, status, message) {
  return res.status(status).render('error', {
    title: STATUS_TITLES[status] || 'Error',
    status,
    message,
  });
}

// Wraps an async route handler so rejected promises reach Express's error handler.
function asyncHandler(fn) {
  return (req, res, next) => {
    Promise.resolve()
      .then(() => fn(req, res, next))
      .catch(next);
  };
}

function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

// SQLite datetime('now') values are stored in UTC as "YYYY-MM-DD HH:MM:SS".
function formatDate(value) {
  return value ? `${String(value).slice(0, 16)} UTC` : '';
}

module.exports = { renderError, asyncHandler, formatBytes, formatDate };
