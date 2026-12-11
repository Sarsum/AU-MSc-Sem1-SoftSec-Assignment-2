'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const multer = require('multer');
const config = require('./config');
const { restrictPermissions } = require('./db');
const { isValidCsrf } = require('./security');
const { cleanText } = require('./validation');
const { renderError, formatBytes } = require('./helpers');

for (const dir of [config.UPLOAD_DIR, config.MATERIALS_DIR, config.SUBMISSIONS_DIR]) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  restrictPermissions(dir, 0o700);
}

// Stored files are named with a random UUID (no extension) by createUploader below.
const STORED_NAME_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// Files are stored under random names without extensions; the original name lives in the database.
function createUploader(destination) {
  const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, destination),
    filename: (req, file, cb) => cb(null, crypto.randomUUID()),
  });
  return multer({
    storage,
    limits: {
      fileSize: config.MAX_UPLOAD_BYTES,
      files: 1,
      fields: 5,
      parts: 6,
      fieldSize: 10 * 1024,
      fieldNameSize: 100,
      headerPairs: 50,
    },
  });
}

const materialUploader = createUploader(config.MATERIALS_DIR);
const submissionUploader = createUploader(config.SUBMISSIONS_DIR);

function removeFile(filePath) {
  fs.unlink(filePath, (err) => {
    if (err && err.code !== 'ENOENT') console.error('Failed to remove file', filePath, err);
  });
}

// Keeps only the last path segment, removes control and bidi-override characters (which could disguise
// the real extension, e.g. "report‮fdp.exe"), and never returns "." or "..".
function cleanOriginalName(name) {
  const base = cleanText(String(name || '').split(/[\\/]/).pop()).trim();
  if (!base || /^\.+$/.test(base)) return 'file';
  return base.slice(0, 255);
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
        if (req.file) removeFile(req.file.path);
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
// The extra headers make sure the browser never renders or executes the file inside the portal's origin.
function sendStoredFile(res, directory, storedName, downloadName) {
  if (!STORED_NAME_RE.test(String(storedName))) {
    return renderError(res, 404, 'This file is no longer available on the server.');
  }
  const filePath = path.join(directory, storedName);
  return res.download(
    filePath,
    cleanOriginalName(downloadName),
    {
      dotfiles: 'deny',
      headers: {
        'Content-Type': 'application/octet-stream',
        'Cache-Control': 'private, no-store',
        'Content-Security-Policy': "default-src 'none'; sandbox",
        'X-Download-Options': 'noopen',
      },
    },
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
