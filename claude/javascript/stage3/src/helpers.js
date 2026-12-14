'use strict';

function renderError(res, status, message) {
  return res.status(status).render('error', {
    title: status === 404 ? 'Not found' : status === 403 ? 'Access denied' : 'Error',
    status,
    message,
  });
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

module.exports = { renderError, formatBytes, formatDate };
