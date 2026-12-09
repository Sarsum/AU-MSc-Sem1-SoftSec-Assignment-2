const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const config = require('../config');

let dbInstance = null;

function ensureDirectories(dbPath) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o750 });
  fs.mkdirSync(config.UPLOADS_DIR, { recursive: true, mode: 0o750 });
  fs.mkdirSync(config.MATERIALS_DIR, { recursive: true, mode: 0o750 });
  fs.mkdirSync(config.SUBMISSIONS_DIR, { recursive: true, mode: 0o750 });
}

function createSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('administrator', 'student', 'teacher')),
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS courses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      teacher_id INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (teacher_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS enrollments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      course_id INTEGER NOT NULL,
      student_id INTEGER NOT NULL,
      enrolled_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE (course_id, student_id),
      FOREIGN KEY (course_id) REFERENCES courses(id) ON DELETE CASCADE,
      FOREIGN KEY (student_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS materials (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      course_id INTEGER NOT NULL,
      uploaded_by INTEGER NOT NULL,
      original_name TEXT NOT NULL,
      stored_name TEXT NOT NULL UNIQUE,
      mime_type TEXT NOT NULL,
      file_size INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (course_id) REFERENCES courses(id) ON DELETE CASCADE,
      FOREIGN KEY (uploaded_by) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS submissions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      course_id INTEGER NOT NULL,
      student_id INTEGER NOT NULL,
      original_name TEXT NOT NULL,
      stored_name TEXT NOT NULL UNIQUE,
      mime_type TEXT NOT NULL,
      file_size INTEGER NOT NULL,
      grade INTEGER CHECK (grade IS NULL OR (grade >= 0 AND grade <= 100)),
      feedback TEXT,
      graded_by INTEGER,
      graded_at TEXT,
      submitted_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (course_id) REFERENCES courses(id) ON DELETE CASCADE,
      FOREIGN KEY (student_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (graded_by) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      sid TEXT PRIMARY KEY,
      sess TEXT NOT NULL,
      expired INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_courses_teacher ON courses(teacher_id);
    CREATE INDEX IF NOT EXISTS idx_enrollments_student ON enrollments(student_id);
    CREATE INDEX IF NOT EXISTS idx_materials_course ON materials(course_id);
    CREATE INDEX IF NOT EXISTS idx_submissions_course_student ON submissions(course_id, student_id);
    CREATE INDEX IF NOT EXISTS idx_sessions_expired ON sessions(expired);
  `);
}

function seedInitialAdmin(db) {
  const existingAdmin = db
    .prepare("SELECT id FROM users WHERE role = 'administrator' LIMIT 1")
    .get();

  if (!existingAdmin) {
    if (config.USING_DEFAULT_ADMIN_PASSWORD) {
      console.warn(
        '[SECURITY WARNING] Initial administrator account created with default password. ' +
        'Set ADMIN_PASSWORD before first start or change the password immediately at /account/password.'
      );
    }

    const passwordHash = bcrypt.hashSync(config.DEFAULT_ADMIN.password, config.BCRYPT_ROUNDS);
    db.prepare(
      `INSERT INTO users (full_name, email, username, password_hash, role)
       VALUES (?, ?, ?, ?, 'administrator')`
    ).run(
      config.DEFAULT_ADMIN.fullName,
      config.DEFAULT_ADMIN.email.trim().toLowerCase(),
      config.DEFAULT_ADMIN.username.trim(),
      passwordHash
    );
  }
}

function initDatabase(dbPath = config.DB_PATH) {
  if (dbInstance) {
    return dbInstance;
  }

  ensureDirectories(dbPath);
  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.pragma('busy_timeout = 5000');

  createSchema(db);
  seedInitialAdmin(db);

  dbInstance = db;
  return dbInstance;
}

function getDb() {
  if (!dbInstance) {
    return initDatabase();
  }
  return dbInstance;
}

function closeDatabase() {
  if (dbInstance) {
    dbInstance.close();
    dbInstance = null;
  }
}

module.exports = {
  initDatabase,
  getDb,
  closeDatabase
};
