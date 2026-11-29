'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const multer = require('multer');
const config = require('./config');
const { isValidCsrf } = require('./security');
const { renderError, formatBytes } = require('./helpers');

fs.mkdirSync(config.MATERIALS_DIR, { recursive: true });
fs.mkdirSync(config.SUBMISSIONS_DIR, { recursive: true });

// Files are stored under random names without extensions; the original name lives in the database.
function createUploader(destination) {
  const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, destination),
    filename: (req, file, cb) => cb(null, crypto.randomUUID()),
  });
  return multer({
    storage,
    limits: { fileSize: config.MAX_UPLOAD_BYTES, files: 1, fields: 5, fieldSize: 10 * 1024 },
  });
}

const materialUploader = createUploader(config.MATERIALS_DIR);
const submissionUploader = createUploader(config.SUBMISSIONS_DIR);

function removeFile(filePath) {
  fs.unlink(filePath, (err) => {
    if (err && err.code !== 'ENOENT') console.error('Failed to remove file', filePath, err);
  });
}

function cleanOriginalName(name) {
  const base = String(name || '')
    .split(/[\\/]/)
    .pop()
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .trim();
  return (base || 'file').slice(0, 255);
}

function uploadErrorMessage(err) {
  switch (err.code) {
    case 'LIMIT_FILE_SIZE':
      return `The file is too large. The maximum size is ${formatBytes(config.MAX_UPLOAD_BYTES)}.`;
    case 'LIMIT_FILE_COUNT':
    case 'LIMIT_UNEXPECTED_FILE':
      return 'Please upload exactly one file using the form.';
    default:
      return 'The file could not be uploaded. Please try again.';
  }
}

// Parses a single-file multipart upload, verifies the CSRF token, and validates that a non-empty file was sent.
// Must run after loadCourse so req.course is available for redirects.
function acceptSingleFile(uploader, fieldName) {
  const parse = uploader.single(fieldName);
  return (req, res, next) => {
    const back = `/courses/${req.course.id}`;
    parse(req, res, (err) => {
      if (err) {
        if (!(err instanceof multer.MulterError)) return next(err);
        req.flash('error', uploadErrorMessage(err));
        return res.redirect(back);
      }
      if (!isValidCsrf(req)) {
        if (req.file) removeFile(req.file.path);
        return renderError(res, 403, 'Your form has expired or is invalid. Please go back, reload the page and try again.');
      }
      if (!req.file) {
        req.flash('error', 'Please choose a file to upload.');
        return res.redirect(back);
      }
      if (req.file.size === 0) {
        removeFile(req.file.path);
        req.flash('error', 'The selected file is empty.');
        return res.redirect(back);
      }
      return next();
    });
  };
}

// Streams a stored file to the client as an attachment with its original name.
function sendStoredFile(res, directory, storedName, downloadName) {
  const filePath = path.join(directory, path.basename(storedName));
  res.download(
    filePath,
    downloadName,
    { headers: { 'Content-Type': 'application/octet-stream' } },
    (err) => {
      if (err && !res.headersSent) {
        renderError(res, 404, 'This file is no longer available on the server.');
      }
    }
  );
}

module.exports = {
  materialUploader,
  submissionUploader,
  acceptSingleFile,
  cleanOriginalName,
  removeFile,
  sendStoredFile,
};
