import os
import secrets
import sqlite3
import sys
from flask import current_app, g
from werkzeug.security import generate_password_hash


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('administrator', 'student', 'teacher')),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS courses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    teacher_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS enrollments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    enrolled_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (student_id, course_id)
);

CREATE TABLE IF NOT EXISTS materials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    uploaded_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL UNIQUE,
    file_size INTEGER NOT NULL,
    uploaded_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS submissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL UNIQUE,
    file_size INTEGER NOT NULL,
    grade INTEGER CHECK (grade IS NULL OR (grade >= 0 AND grade <= 100)),
    feedback TEXT NOT NULL DEFAULT '',
    graded_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    submitted_at TEXT NOT NULL DEFAULT (datetime('now')),
    graded_at TEXT
);

CREATE TABLE IF NOT EXISTS user_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    last_active_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id
    ON user_sessions(user_id);

CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at
    ON user_sessions(expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    attempted_at INTEGER NOT NULL,
    success INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_login_attempts_user_time
    ON login_attempts(username, attempted_at);

CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_time
    ON login_attempts(ip_address, attempted_at);
"""


def _write_restricted_file(path, content):
    """Create or overwrite a file with 0600 permissions."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.chmod(path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def get_db():
    """Return a per-request SQLite connection with Row factory enabled."""
    if "db" not in g:
        db_path = current_app.config["DATABASE"]
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        g.db = conn
    return g.db


def close_db(exception=None):
    """Close the per-request SQLite connection if it was opened."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db(app):
    """Create database tables and seed the initial administrator account."""
    db_path = app.config["DATABASE"]
    db_dir = os.path.dirname(db_path)
    if db_dir:
        os.makedirs(db_dir, mode=0o700, exist_ok=True)
        os.chmod(db_dir, 0o700)

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        if db_path != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
        conn.executescript(SCHEMA_SQL)

        existing_admin = conn.execute(
            "SELECT id FROM users WHERE role = 'administrator' LIMIT 1"
        ).fetchone()

        if existing_admin is None:
            admin_username = app.config["DEFAULT_ADMIN_USERNAME"]
            admin_password = app.config.get("DEFAULT_ADMIN_PASSWORD")
            admin_email = app.config["DEFAULT_ADMIN_EMAIL"].strip().lower()
            admin_full_name = app.config["DEFAULT_ADMIN_FULL_NAME"]

            if not admin_password:
                admin_password = secrets.token_urlsafe(16)
                if db_dir:
                    pw_path = os.path.join(db_dir, ".initial_admin_password")
                    _write_restricted_file(
                        pw_path,
                        f"username={admin_username}\npassword={admin_password}\n",
                    )
                    print(
                        f"[SECURITY] Initial administrator '{admin_username}' created. "
                        f"Generated credentials saved to {pw_path} (mode 0600).",
                        file=sys.stderr,
                    )
                else:
                    print(
                        f"[SECURITY] Initial administrator '{admin_username}' created "
                        f"with a randomly generated password.",
                        file=sys.stderr,
                    )

            conn.execute(
                """
                INSERT INTO users (full_name, email, username, password_hash, role)
                VALUES (?, ?, ?, ?, 'administrator')
                """,
                (
                    admin_full_name,
                    admin_email,
                    admin_username,
                    generate_password_hash(admin_password, method="scrypt"),
                ),
            )
        conn.commit()
    finally:
        conn.close()

    if db_path != ":memory:" and os.path.exists(db_path):
        os.chmod(db_path, 0o600)
