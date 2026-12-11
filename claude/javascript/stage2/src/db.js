'use strict';

const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');
const config = require('./config');

fs.mkdirSync(config.DATA_DIR, { recursive: true, mode: 0o700 });

// Tighten permissions of folders/files created by earlier versions (best effort, e.g. not on Windows).
function restrictPermissions(target, mode) {
  try {
    if (fs.existsSync(target)) fs.chmodSync(target, mode);
  } catch (err) {
    console.warn(`Could not restrict permissions of ${target}: ${err.message}`);
  }
}

restrictPermissions(config.DATA_DIR, 0o700);

const db = new DatabaseSync(config.DB_FILE);

for (const suffix of ['', '-wal', '-shm']) restrictPermissions(`${config.DB_FILE}${suffix}`, 0o600);

db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');
// Overwrite deleted content (old password hashes, expired sessions) instead of leaving it in free pages.
db.exec('PRAGMA secure_delete = ON;');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name            TEXT    NOT NULL,
    email                TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    username             TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash        TEXT    NOT NULL,
    role                 TEXT    NOT NULL CHECK (role IN ('admin', 'teacher', 'student')),
    created_at           TEXT    NOT NULL DEFAULT (datetime('now')),
    must_change_password INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS courses (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    title       TEXT    NOT NULL,
    description TEXT    NOT NULL,
    teacher_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS enrollments (
    student_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    course_id   INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    enrolled_at TEXT    NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (student_id, course_id)
  );

  CREATE TABLE IF NOT EXISTS materials (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    course_id     INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    original_name TEXT    NOT NULL,
    stored_name   TEXT    NOT NULL UNIQUE,
    mime_type     TEXT    NOT NULL,
    size_bytes    INTEGER NOT NULL,
    uploaded_at   TEXT    NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS submissions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    course_id     INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    student_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    original_name TEXT    NOT NULL,
    stored_name   TEXT    NOT NULL UNIQUE,
    mime_type     TEXT    NOT NULL,
    size_bytes    INTEGER NOT NULL,
    submitted_at  TEXT    NOT NULL DEFAULT (datetime('now')),
    grade         INTEGER CHECK (grade IS NULL OR (grade BETWEEN 0 AND 100)),
    feedback      TEXT,
    graded_at     TEXT
  );

  CREATE TABLE IF NOT EXISTS sessions (
    sid        TEXT    PRIMARY KEY,
    data       TEXT    NOT NULL,
    expires_at INTEGER NOT NULL,
    user_id    INTEGER
  );

  CREATE INDEX IF NOT EXISTS idx_courses_teacher       ON courses(teacher_id);
  CREATE INDEX IF NOT EXISTS idx_enrollments_course    ON enrollments(course_id);
  CREATE INDEX IF NOT EXISTS idx_materials_course      ON materials(course_id);
  CREATE INDEX IF NOT EXISTS idx_submissions_course    ON submissions(course_id);
  CREATE INDEX IF NOT EXISTS idx_submissions_student   ON submissions(student_id);
  CREATE INDEX IF NOT EXISTS idx_sessions_expires      ON sessions(expires_at);
`);

// ---------- migrations for databases created by earlier versions ----------

function columnExists(table, column) {
  return db
    .prepare(`PRAGMA table_info(${table})`)
    .all()
    .some((col) => col.name === column);
}

if (!columnExists('users', 'must_change_password')) {
  db.exec('ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;');
}

if (!columnExists('sessions', 'user_id')) {
  db.exec('ALTER TABLE sessions ADD COLUMN user_id INTEGER;');
  db.exec(
    "UPDATE sessions SET user_id = json_extract(data, '$.userId') WHERE user_id IS NULL AND json_valid(data);"
  );
}

db.exec('CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);');

function isUniqueViolation(err) {
  return Boolean(err && typeof err.message === 'string' && err.message.includes('UNIQUE constraint failed'));
}

module.exports = { db, isUniqueViolation, restrictPermissions };
