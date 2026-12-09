const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');
const config = require('../config');

const MAX_ORIGINAL_FILENAME_LENGTH = 200;

function sanitizeOriginalFilename(filename) {
  if (typeof filename !== 'string' || !filename.trim()) {
    return 'file';
  }

  const lastSegment = filename.split(/[/\\]/).pop() || '';
  let cleaned = lastSegment
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, '')
    .replace(/[<>:"/\\|?*]+/g, '_')
    .trim()
    .replace(/^\.+/, '')
    .trim();

  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return 'file';
  }

  if (cleaned.length > MAX_ORIGINAL_FILENAME_LENGTH) {
    const ext = path.extname(cleaned).slice(0, 20);
    const stem = cleaned.slice(0, MAX_ORIGINAL_FILENAME_LENGTH - ext.length);
    cleaned = `${stem}${ext}` || 'file';
  }

  return cleaned;
}

function createUploader(destinationDir, { isTokenInvalidIfPresent } = {}) {
  fs.mkdirSync(destinationDir, { recursive: true, mode: 0o750 });

  const storage = multer.diskStorage({
    destination: (_req, _file, cb) => {
      cb(null, destinationDir);
    },
    filename: (_req, _file, cb) => {
      // Store files without user-controlled extensions so static/server MIME sniffing cannot occur
      cb(null, crypto.randomUUID());
    }
  });

  return multer({
    storage,
    limits: {
      fileSize: config.MAX_FILE_SIZE_BYTES,
      files: 1,
      fields: 10,
      fieldSize: 16 * 1024,
      fieldNameSize: 100,
      parts: 15,
      headerPairs: 50
    },
    fileFilter: (req, _file, cb) => {
      if (isTokenInvalidIfPresent && isTokenInvalidIfPresent(req)) {
        const err = new Error('Invalid security token.');
        err.name = 'CsrfError';
        err.code = 'EBADCSRFTOKEN';
        return cb(err);
      }
      return cb(null, true);
    }
  });
}

function resolveSafeUploadPath(baseDir, storedName) {
  if (
    typeof storedName !== 'string' ||
    !storedName ||
    storedName === '.' ||
    storedName === '..' ||
    path.basename(storedName) !== storedName
  ) {
    return null;
  }
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(resolvedBase, storedName);
  if (!resolvedTarget.startsWith(resolvedBase + path.sep)) {
    return null;
  }
  return resolvedTarget;
}

function sendSafeAttachment(res, filePath, originalName) {
  let stat;
  try {
    stat = fs.lstatSync(filePath);
  } catch (_err) {
    return false;
  }

  if (!stat.isFile()) {
    return false;
  }

  const safeDownloadName = sanitizeOriginalFilename(originalName);

  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('Content-Length', String(stat.size));
  res.attachment(safeDownloadName);

  const stream = fs.createReadStream(filePath);
  res.on('close', () => {
    if (!stream.destroyed) {
      stream.destroy();
    }
  });
  stream.on('error', () => {
    if (!res.headersSent) {
      res.status(500).render('error', {
        title: 'Server Error',
        statusCode: 500,
        message: 'Could not read the requested file.'
      });
    } else if (!res.writableEnded) {
      res.destroy();
    }
  });
  stream.pipe(res);
  return true;
}

function removeFileSafe(filePath) {
  if (!filePath) return;
  try {
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
  } catch (_err) {
    // Best-effort cleanup
  }
}

function formatFileSize(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

module.exports = {
  sanitizeOriginalFilename,
  createUploader,
  resolveSafeUploadPath,
  sendSafeAttachment,
  removeFileSafe,
  formatFileSize
};
