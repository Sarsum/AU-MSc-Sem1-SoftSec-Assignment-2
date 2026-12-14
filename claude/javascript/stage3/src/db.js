'use strict';

const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');
const config = require('./config');

fs.mkdirSync(config.DATA_DIR, { recursive: true });

const db = new DatabaseSync(config.DB_FILE);

db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name     TEXT    NOT NULL,
    email         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('admin', 'teacher', 'student')),
    created_at    TEXT    NOT NULL DEFAULT (datetime('now'))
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
    expires_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_courses_teacher       ON courses(teacher_id);
  CREATE INDEX IF NOT EXISTS idx_enrollments_course    ON enrollments(course_id);
  CREATE INDEX IF NOT EXISTS idx_materials_course      ON materials(course_id);
  CREATE INDEX IF NOT EXISTS idx_submissions_course    ON submissions(course_id);
  CREATE INDEX IF NOT EXISTS idx_submissions_student   ON submissions(student_id);
  CREATE INDEX IF NOT EXISTS idx_sessions_expires      ON sessions(expires_at);
`);

function isUniqueViolation(err) {
  return Boolean(err && typeof err.message === 'string' && err.message.includes('UNIQUE constraint failed'));
}

module.exports = { db, isUniqueViolation };
