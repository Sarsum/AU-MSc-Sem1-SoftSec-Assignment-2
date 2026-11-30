const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');
const config = require('../config');

function sanitizeOriginalFilename(filename) {
  if (typeof filename !== 'string' || !filename.trim()) {
    return 'file';
  }
  const base = path.basename(filename).replace(/[\x00-\x1f\x7f<>:"/\\|?*]+/g, '_').trim();
  return base || 'file';
}

function createUploader(destinationDir) {
  fs.mkdirSync(destinationDir, { recursive: true });

  const storage = multer.diskStorage({
    destination: (_req, _file, cb) => {
      cb(null, destinationDir);
    },
    filename: (_req, file, cb) => {
      const ext = path.extname(file.originalname || '').replace(/[^a-zA-Z0-9.]/g, '').slice(0, 16);
      const storedName = `${crypto.randomUUID()}${ext}`;
      cb(null, storedName);
    }
  });

  return multer({
    storage,
    limits: {
      fileSize: config.MAX_FILE_SIZE_BYTES
    }
  });
}

function resolveSafeUploadPath(baseDir, storedName) {
  if (typeof storedName !== 'string' || !storedName || path.basename(storedName) !== storedName) {
    return null;
  }
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(resolvedBase, storedName);
  if (!resolvedTarget.startsWith(resolvedBase + path.sep)) {
    return null;
  }
  return resolvedTarget;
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
  removeFileSafe,
  formatFileSize
};
