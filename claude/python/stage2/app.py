"""Student University Portal - a small Flask + SQLite web application.

Run with:  python app.py
"""

import logging
import os
import re
import secrets
import sqlite3
import sys
import time
import uuid
from datetime import timedelta
from functools import wraps
from urllib.parse import urlsplit

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------------------
# Environment helpers
# ---------------------------------------------------------------------------


def env_int(name, default, minimum=0):
    """Read a whole number from the environment, refusing to start on bad values."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise SystemExit(f"Configuration error: {name} must be a whole number.")
    if value < minimum:
        raise SystemExit(f"Configuration error: {name} must be at least {minimum}.")
    return value


def env_flag(name, default=False):
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------
# Paths and configuration
# ---------------------------------------------------------------------------

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DATABASE_PATH = os.environ.get("PORTAL_DATABASE", os.path.join(INSTANCE_DIR, "portal.db"))
UPLOAD_ROOT = os.environ.get("PORTAL_UPLOAD_DIR", os.path.join(INSTANCE_DIR, "uploads"))
MATERIALS_DIR = os.path.join(UPLOAD_ROOT, "materials")
SUBMISSIONS_DIR = os.path.join(UPLOAD_ROOT, "submissions")
MAX_UPLOAD_MB = env_int("PORTAL_MAX_UPLOAD_MB", 50, minimum=1)

# Deployment settings
SECURE_COOKIES = env_flag("PORTAL_SECURE_COOKIES", False)
TRUST_PROXY = env_int("PORTAL_TRUST_PROXY", 0, minimum=0)
TRUSTED_HOSTS = [
    host.strip() for host in os.environ.get("PORTAL_TRUSTED_HOSTS", "").split(",") if host.strip()
]

# Session lifetime
SESSION_IDLE_SECONDS = env_int("PORTAL_SESSION_IDLE_MINUTES", 60, minimum=1) * 60
SESSION_MAX_SECONDS = env_int("PORTAL_SESSION_MAX_HOURS", 12, minimum=1) * 3600
SESSION_TOUCH_INTERVAL = 60

# Abuse protection (attempt counts inside a time window)
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_MAX_FAILURES_PER_ACCOUNT_AND_IP = 5
LOGIN_MAX_FAILURES_PER_IP = 30
LOGIN_MAX_FAILURES_PER_ACCOUNT = 50
PASSWORD_CHANGE_WINDOW_SECONDS = 15 * 60
PASSWORD_CHANGE_MAX_FAILURES = 5
REGISTER_WINDOW_SECONDS = 60 * 60
REGISTER_MAX_ATTEMPTS_PER_IP = 20
UPLOAD_WINDOW_SECONDS = 60 * 60
UPLOADS_PER_HOUR = env_int("PORTAL_UPLOADS_PER_HOUR", 30, minimum=1)
SECURITY_EVENT_RETENTION_SECONDS = 24 * 60 * 60

for _directory in (INSTANCE_DIR, os.path.dirname(DATABASE_PATH), MATERIALS_DIR, SUBMISSIONS_DIR):
    os.makedirs(_directory, mode=0o700, exist_ok=True)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
STORED_NAME_RE = re.compile(r"^[0-9a-f]{32}$")
MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 128
MAX_LOGIN_FIELD_LENGTH = 254
SECRET_KEY_MIN_LENGTH = 32

COMMON_PASSWORDS = frozenset(
    {
        "0000000000", "0123456789", "1111111111", "1234567890", "1234567891",
        "12345678910", "123456789a", "1q2w3e4r5t", "1qaz2wsx3edc", "a123456789",
        "abc1234567", "abcdefghij", "admin12345", "admin123456", "administrator",
        "asdfghjkl1", "baseball123", "changeme123", "dragon1234", "football123",
        "iloveyou123", "letmein123", "monkey1234", "passw0rd123", "password12",
        "password123", "password1234", "passwordpassword", "portal1234",
        "princess123", "q1w2e3r4t5", "qwerty1234", "qwerty12345", "qwertyuiop",
        "student123", "student1234", "sunshine123", "superman123", "teacher123",
        "teacher1234", "trustno1234", "university", "university1", "university123",
        "welcome123", "welcome1234",
    }
)

# ---------------------------------------------------------------------------
# Security logging
# ---------------------------------------------------------------------------

security_log = logging.getLogger("portal.security")
if not security_log.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] security: %(message)s"))
    security_log.addHandler(_handler)
security_log.setLevel(logging.INFO)
security_log.propagate = False


def load_secret_key():
    """Use SECRET_KEY from the environment, or a key persisted in the instance folder."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        if len(env_key) < SECRET_KEY_MIN_LENGTH:
            raise SystemExit(
                f"Configuration error: SECRET_KEY must be at least {SECRET_KEY_MIN_LENGTH} "
                "characters long. Generate one with: "
                "python -c \"import secrets; print(secrets.token_hex(32))\""
            )
        return env_key
    key_path = os.path.join(INSTANCE_DIR, "secret_key")
    if os.path.exists(key_path):
        with open(key_path, "r", encoding="utf-8") as handle:
            key = handle.read().strip()
        if len(key) >= SECRET_KEY_MIN_LENGTH:
            return key
        os.remove(key_path)
    key = secrets.token_hex(32)
    try:
        # Create the file with owner-only permissions from the start (no readable window).
        descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        # Another process created it at the same moment: use that key.
        with open(key_path, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(key)
    return key


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    DATABASE=DATABASE_PATH,
    MAX_CONTENT_LENGTH=MAX_UPLOAD_MB * 1024 * 1024,
    SESSION_COOKIE_NAME="__Host-portal_session" if SECURE_COOKIES else "portal_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=SECURE_COOKIES,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(seconds=SESSION_MAX_SECONDS),
    PREFERRED_URL_SCHEME="https" if SECURE_COOKIES else "http",
)
if TRUSTED_HOSTS:
    app.config["TRUSTED_HOSTS"] = TRUSTED_HOSTS
if TRUST_PROXY:
    app.wsgi_app = ProxyFix(
        app.wsgi_app, x_for=TRUST_PROXY, x_proto=TRUST_PROXY, x_host=TRUST_PROXY
    )

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name     TEXT NOT NULL,
    email         TEXT NOT NULL COLLATE NOCASE UNIQUE,
    username      TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'teacher', 'student')),
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    session_token TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS courses (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    title       TEXT NOT NULL,
    description TEXT NOT NULL,
    teacher_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS enrollments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    course_id   INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    enrolled_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (student_id, course_id)
);

CREATE TABLE IF NOT EXISTS materials (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    course_id         INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    original_filename TEXT NOT NULL,
    stored_filename   TEXT NOT NULL UNIQUE,
    file_size         INTEGER NOT NULL,
    uploaded_by       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    uploaded_at       TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS submissions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    course_id         INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    student_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    assignment_title  TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    stored_filename   TEXT NOT NULL UNIQUE,
    file_size         INTEGER NOT NULL,
    submitted_at      TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    grade             INTEGER CHECK (grade IS NULL OR (grade BETWEEN 0 AND 100)),
    feedback          TEXT,
    graded_at         TEXT
);

CREATE TABLE IF NOT EXISTS security_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL,
    subject    TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_courses_teacher ON courses (teacher_id);
CREATE INDEX IF NOT EXISTS idx_enrollments_course ON enrollments (course_id);
CREATE INDEX IF NOT EXISTS idx_materials_course ON materials (course_id);
CREATE INDEX IF NOT EXISTS idx_submissions_course ON submissions (course_id);
CREATE INDEX IF NOT EXISTS idx_submissions_student ON submissions (student_id);
CREATE INDEX IF NOT EXISTS idx_security_events_lookup
    ON security_events (kind, subject, created_at);
CREATE INDEX IF NOT EXISTS idx_security_events_created ON security_events (created_at);
"""


def get_db():
    """Return the SQLite connection for the current app context."""
    if "db" not in g:
        connection = sqlite3.connect(app.config["DATABASE"], timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        g.db = connection
    return g.db


@app.teardown_appcontext
def close_db(exception):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def new_session_token():
    return secrets.token_hex(32)


def print_admin_credentials(username, password, heading):
    line = "=" * 64
    print(line, flush=True)
    print(heading, flush=True)
    print(f"  Username: {username}", flush=True)
    print(f"  Password: {password}", flush=True)
    print("  Log in at /login. Change this password after logging in.", flush=True)
    print(line, flush=True)


def ensure_admin(db):
    """Create the initial administrator account if none exists yet."""
    if db.execute("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1").fetchone():
        return
    username = os.environ.get("ADMIN_USERNAME", "").strip() or "admin"
    email = os.environ.get("ADMIN_EMAIL", "").strip().lower() or "admin@portal.local"
    password = os.environ.get("ADMIN_PASSWORD", "")
    if not USERNAME_RE.match(username):
        raise SystemExit(
            "Configuration error: ADMIN_USERNAME must be 3-32 characters and contain only "
            "letters, digits, dots, dashes or underscores."
        )
    if len(email) > 254 or not EMAIL_RE.match(email):
        raise SystemExit("Configuration error: ADMIN_EMAIL is not a valid email address.")
    generated = not password
    if generated:
        password = secrets.token_urlsafe(18)
    else:
        problems = validate_password(password, password, username=username, email=email)
        if problems:
            raise SystemExit("Configuration error: ADMIN_PASSWORD rejected. " + " ".join(problems))
    db.execute(
        "INSERT INTO users (full_name, email, username, password_hash, role, session_token) "
        "VALUES (?, ?, ?, ?, 'admin', ?)",
        ("Administrator", email, username, generate_password_hash(password), new_session_token()),
    )
    db.commit()
    security_log.info("initial administrator account %r created", username)
    if generated:
        print_admin_credentials(username, password, "Initial administrator account created:")
    else:
        print(
            f"Initial administrator account '{username}' created with the password "
            "from the ADMIN_PASSWORD environment variable.",
            flush=True,
        )


def migrate_db(db):
    """Bring databases created by older versions of the app up to date."""
    columns = {row["name"] for row in db.execute("PRAGMA table_info(users)").fetchall()}
    if "session_token" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN session_token TEXT NOT NULL DEFAULT ''")
    for row in db.execute("SELECT id FROM users WHERE session_token = ''").fetchall():
        db.execute(
            "UPDATE users SET session_token = ? WHERE id = ?", (new_session_token(), row["id"])
        )
    db.commit()


def restrict_file_permissions(path):
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def init_db():
    db = get_db()
    db.executescript(SCHEMA)
    db.commit()
    migrate_db(db)
    restrict_file_permissions(app.config["DATABASE"])
    ensure_admin(db)


@app.cli.command("reset-admin-password")
def reset_admin_password_command():
    """Generate a new random password for the administrator account."""
    db = get_db()
    admin = db.execute(
        "SELECT id, username FROM users WHERE role = 'admin' ORDER BY id LIMIT 1"
    ).fetchone()
    if admin is None:
        ensure_admin(db)
        return
    password = secrets.token_urlsafe(18)
    db.execute(
        "UPDATE users SET password_hash = ?, session_token = ? WHERE id = ?",
        (generate_password_hash(password), new_session_token(), admin["id"]),
    )
    db.commit()
    security_log.info("administrator password for %r reset from the command line", admin["username"])
    print_admin_credentials(admin["username"], password, "Administrator password reset:")


# ---------------------------------------------------------------------------
# Rate limiting (stored in SQLite so it survives restarts and works across workers)
# ---------------------------------------------------------------------------


def client_ip():
    return request.remote_addr or "unknown"


def record_event(kind, subject):
    db = get_db()
    now = time.time()
    db.execute(
        "INSERT INTO security_events (kind, subject, created_at) VALUES (?, ?, ?)",
        (kind, subject, now),
    )
    db.execute(
        "DELETE FROM security_events WHERE created_at < ?",
        (now - SECURITY_EVENT_RETENTION_SECONDS,),
    )
    db.commit()


def count_events(kind, subject, window_seconds):
    return get_db().execute(
        "SELECT COUNT(*) FROM security_events WHERE kind = ? AND subject = ? AND created_at > ?",
        (kind, subject, time.time() - window_seconds),
    ).fetchone()[0]


def clear_events(kind, subject):
    db = get_db()
    db.execute("DELETE FROM security_events WHERE kind = ? AND subject = ?", (kind, subject))
    db.commit()


def login_subjects(username):
    account = username.lower()
    ip = client_ip()
    return {
        "login_fail_account_ip": f"{account}|{ip}",
        "login_fail_ip": ip,
        "login_fail_account": account,
    }


LOGIN_LIMITS = {
    "login_fail_account_ip": LOGIN_MAX_FAILURES_PER_ACCOUNT_AND_IP,
    "login_fail_ip": LOGIN_MAX_FAILURES_PER_IP,
    "login_fail_account": LOGIN_MAX_FAILURES_PER_ACCOUNT,
}


def login_is_throttled(subjects):
    return any(
        count_events(kind, subject, LOGIN_WINDOW_SECONDS) >= LOGIN_LIMITS[kind]
        for kind, subject in subjects.items()
    )


def record_login_failure(subjects):
    for kind, subject in subjects.items():
        record_event(kind, subject)


# A real hash to compare against when the username does not exist, so a failed
# login takes the same time whether or not the account exists.
DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(32))

# ---------------------------------------------------------------------------
# Request hooks, sessions, CSRF protection, helpers
# ---------------------------------------------------------------------------


def get_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = get_csrf_token
app.jinja_env.globals["min_password_length"] = MIN_PASSWORD_LENGTH
app.jinja_env.globals["max_password_length"] = MAX_PASSWORD_LENGTH


def start_session(user_id):
    """Start a fresh session for a user (new CSRF token, no data carried over)."""
    row = get_db().execute("SELECT session_token FROM users WHERE id = ?", (user_id,)).fetchone()
    session.clear()
    now = int(time.time())
    session["user_id"] = user_id
    session["session_token"] = row["session_token"]
    session["auth_time"] = now
    session["last_seen"] = now


def tokens_match(expected, submitted):
    if not isinstance(expected, str) or not isinstance(submitted, str) or not expected:
        return False
    return secrets.compare_digest(expected.encode("utf-8"), submitted.encode("utf-8"))


@app.before_request
def load_logged_in_user():
    g.user = None
    user_id = session.get("user_id")
    if user_id is None:
        return
    now = int(time.time())
    auth_time = session.get("auth_time")
    last_seen = session.get("last_seen")
    if (
        not isinstance(auth_time, int)
        or not isinstance(last_seen, int)
        or now - auth_time > SESSION_MAX_SECONDS
        or now - last_seen > SESSION_IDLE_SECONDS
    ):
        session.clear()
        flash("Your session has expired. Please log in again.", "info")
        return
    user = get_db().execute(
        "SELECT id, full_name, email, username, role, session_token FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    # The per-user token changes when the password changes, which signs out every
    # other session of that user (session cookies are otherwise valid until they expire).
    if user is None or not tokens_match(user["session_token"], session.get("session_token")):
        session.clear()
        return
    g.user = user
    if now - last_seen >= SESSION_TOUCH_INTERVAL:
        session["last_seen"] = now


@app.before_request
def csrf_protect():
    if request.method == "POST":
        expected = session.get("_csrf_token", "")
        submitted = request.form.get("csrf_token", "")
        if not tokens_match(expected, submitted):
            security_log.warning(
                "CSRF token check failed: ip=%s path=%r", client_ip(), request.path
            )
            abort(400, description="Your form session expired or is invalid. "
                                   "Please go back, reload the page and try again.")


CONTENT_SECURITY_POLICY = (
    "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'"
)
DOWNLOAD_ENDPOINTS = {"download_material", "download_submission"}


@app.after_request
def set_security_headers(response):
    headers = response.headers
    if request.endpoint in DOWNLOAD_ENDPOINTS:
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    else:
        headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("X-Frame-Options", "DENY")
    headers.setdefault("Referrer-Policy", "same-origin")
    headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    )
    if SECURE_COOKIES:
        headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.endpoint != "static":
        # Pages and downloads contain personal data: never store them in shared caches
        # or the browser's back/forward history on shared computers.
        headers["Cache-Control"] = "no-store"
        headers["Pragma"] = "no-cache"
        response.vary.add("Cookie")
    return response


@app.template_filter("filesize")
def filesize_filter(size):
    value = float(size or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


def is_safe_next(target):
    """Accept only relative paths on this site as a post-login redirect target."""
    if not target or len(target) > 2048:
        return False
    # Browsers drop tabs/newlines in URLs, so "/\t/evil.example" would become
    # "//evil.example". Reject every control character and space outright.
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in target):
        return False
    if not target.startswith("/") or target.startswith("//") or "\\" in target:
        return False
    parts = urlsplit(target)
    return not parts.scheme and not parts.netloc


def redirect_to_login():
    flash("Please log in to continue.", "error")
    next_url = None
    if request.method == "GET":
        next_url = request.full_path.rstrip("?")
        if not is_safe_next(next_url):
            next_url = None
    return redirect(url_for("login", next=next_url))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect_to_login()
        return view(*args, **kwargs)

    return wrapped


def role_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect_to_login()
            if g.user["role"] not in roles:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def validate_password(password, confirm, username="", email=""):
    errors = []
    if len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    elif len(password) > MAX_PASSWORD_LENGTH:
        errors.append(f"Password must be at most {MAX_PASSWORD_LENGTH} characters long.")
    else:
        lowered = password.lower()
        email_local = email.split("@", 1)[0].lower() if email else ""
        if lowered in COMMON_PASSWORDS or len(set(password)) < 4:
            errors.append("This password is too common or too simple. Please choose another one.")
        elif len(username) >= 4 and username.lower() in lowered:
            errors.append("Password must not contain the username.")
        elif len(email_local) >= 4 and email_local in lowered:
            errors.append("Password must not contain the email address.")
    if password != confirm:
        errors.append("The two passwords do not match.")
    return errors


def read_account_form():
    return {
        "full_name": request.form.get("full_name", "").strip(),
        "email": request.form.get("email", "").strip().lower(),
        "username": request.form.get("username", "").strip(),
    }


def validate_account_form(form, password, confirm):
    errors = []
    if not form["full_name"]:
        errors.append("Full name is required.")
    elif len(form["full_name"]) > 100:
        errors.append("Full name must be at most 100 characters.")
    elif not form["full_name"].isprintable():
        errors.append("Full name contains characters that are not allowed.")
    if len(form["email"]) > 254 or not EMAIL_RE.match(form["email"]) or not form["email"].isprintable():
        errors.append("Please enter a valid email address.")
    if not USERNAME_RE.match(form["username"]):
        errors.append(
            "Username must be 3-32 characters and contain only letters, digits, "
            "dots, dashes or underscores."
        )
    errors.extend(
        validate_password(password, confirm, username=form["username"], email=form["email"])
    )
    return errors


def create_user(form, password, role):
    """Insert a user. Returns (user_id, None) on success or (None, error_message)."""
    db = get_db()
    if db.execute("SELECT 1 FROM users WHERE username = ?", (form["username"],)).fetchone():
        return None, "That username is already taken."
    if db.execute("SELECT 1 FROM users WHERE email = ?", (form["email"],)).fetchone():
        return None, "An account with that email address already exists."
    try:
        cursor = db.execute(
            "INSERT INTO users (full_name, email, username, password_hash, role, session_token) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                form["full_name"],
                form["email"],
                form["username"],
                generate_password_hash(password),
                role,
                new_session_token(),
            ),
        )
        db.commit()
    except sqlite3.IntegrityError:
        db.rollback()
        return None, "That username or email address is already in use."
    return cursor.lastrowid, None


def get_course_or_404(course_id):
    course = get_db().execute(
        "SELECT c.id, c.title, c.description, c.teacher_id, c.created_at, "
        "u.full_name AS teacher_name, u.email AS teacher_email "
        "FROM courses c JOIN users u ON u.id = c.teacher_id WHERE c.id = ?",
        (course_id,),
    ).fetchone()
    if course is None:
        abort(404)
    return course


def is_student_enrolled(student_id, course_id):
    return (
        get_db().execute(
            "SELECT 1 FROM enrollments WHERE student_id = ? AND course_id = ?",
            (student_id, course_id),
        ).fetchone()
        is not None
    )


def escape_like(value):
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# ---------------------------------------------------------------------------
# File handling
# ---------------------------------------------------------------------------


class UploadError(Exception):
    """Raised when an uploaded file cannot be accepted."""


def clean_original_filename(filename):
    """Keep the user's file name for display/download, without any path parts."""
    name = filename.replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if ch.isprintable()).strip()
    if not name or name in (".", ".."):
        name = "file"
    if len(name) > 200:
        root, ext = os.path.splitext(name)
        if 0 < len(ext) <= 20:
            name = root[: 200 - len(ext)] + ext
        else:
            name = name[:200]
    return name


def upload_limit_reached():
    """True if the current user has uploaded too many files in the last hour."""
    return count_events("upload", str(g.user["id"]), UPLOAD_WINDOW_SECONDS) >= UPLOADS_PER_HOUR


def save_upload(file_storage, directory):
    """Save an uploaded file under a random name. Returns (original, stored, size)."""
    if file_storage is None or not file_storage.filename:
        raise UploadError("Please choose a file to upload.")
    original_name = clean_original_filename(file_storage.filename)
    stored_name = uuid.uuid4().hex
    path = os.path.join(directory, stored_name)
    file_storage.save(path)
    restrict_file_permissions(path)
    size = os.path.getsize(path)
    if size == 0:
        os.remove(path)
        raise UploadError("The selected file is empty.")
    record_event("upload", str(g.user["id"]))
    return original_name, stored_name, size


def remove_stored_file(directory, stored_name):
    if not STORED_NAME_RE.match(stored_name or ""):
        return
    try:
        os.remove(os.path.join(directory, stored_name))
    except OSError:
        pass


def send_stored_file(directory, stored_name, download_name):
    if not STORED_NAME_RE.match(stored_name or ""):
        abort(404)
    return send_from_directory(
        directory,
        stored_name,
        as_attachment=True,
        download_name=download_name,
        mimetype="application/octet-stream",
        max_age=0,
    )


# ---------------------------------------------------------------------------
# Public pages and authentication
# ---------------------------------------------------------------------------


@app.route("/")
def index():
    if g.user is not None:
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.route("/dashboard")
@login_required
def dashboard():
    role = g.user["role"]
    if role == "admin":
        return redirect(url_for("admin_dashboard"))
    if role == "teacher":
        return redirect(url_for("teacher_dashboard"))
    return redirect(url_for("student_dashboard"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user is not None:
        return redirect(url_for("dashboard"))
    form = {"full_name": "", "email": "", "username": ""}
    if request.method == "POST":
        form = read_account_form()
        ip = client_ip()
        if count_events("register", ip, REGISTER_WINDOW_SECONDS) >= REGISTER_MAX_ATTEMPTS_PER_IP:
            security_log.warning("registration rate limit reached: ip=%s", ip)
            flash("Too many registration attempts. Please try again later.", "error")
            return render_template("register.html", form=form), 429
        record_event("register", ip)
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        errors = validate_account_form(form, password, confirm)
        if not errors:
            user_id, error = create_user(form, password, "student")
            if error:
                errors.append(error)
            else:
                start_session(user_id)
                security_log.info(
                    "student account %r registered: id=%s ip=%s", form["username"], user_id, ip
                )
                flash("Welcome! Your student account has been created.", "success")
                return redirect(url_for("student_dashboard"))
        for error in errors:
            flash(error, "error")
    return render_template("register.html", form=form)


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("dashboard"))
    next_url = request.values.get("next", "")
    if not is_safe_next(next_url):
        next_url = ""
    username = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:MAX_LOGIN_FIELD_LENGTH]
        password = request.form.get("password", "")
        subjects = login_subjects(username)
        if login_is_throttled(subjects):
            security_log.warning(
                "login blocked by rate limit: username=%r ip=%s", username, client_ip()
            )
            flash(
                "Too many failed login attempts. Please wait 15 minutes and try again.", "error"
            )
            return render_template("login.html", username=username, next_url=next_url), 429
        user = get_db().execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
        password_ok = False
        if len(password) <= MAX_PASSWORD_LENGTH:
            stored_hash = user["password_hash"] if user is not None else DUMMY_PASSWORD_HASH
            password_ok = check_password_hash(stored_hash, password) and user is not None
        else:
            check_password_hash(DUMMY_PASSWORD_HASH, "")
        if password_ok:
            clear_events("login_fail_account_ip", subjects["login_fail_account_ip"])
            if not user["password_hash"].startswith("scrypt:"):
                # Upgrade hashes made with older/weaker methods on the next successful login.
                db = get_db()
                db.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (generate_password_hash(password), user["id"]),
                )
                db.commit()
            start_session(user["id"])
            security_log.info(
                "login succeeded: username=%r id=%s ip=%s", user["username"], user["id"], client_ip()
            )
            flash("You are now logged in.", "success")
            return redirect(next_url or url_for("dashboard"))
        record_login_failure(subjects)
        security_log.warning("login failed: username=%r ip=%s", username, client_ip())
        flash("Invalid username or password.", "error")
    return render_template("login.html", username=username, next_url=next_url)


@app.route("/logout", methods=["POST"])
def logout():
    if g.user is not None:
        security_log.info("logout: id=%s ip=%s", g.user["id"], client_ip())
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.route("/account/password", methods=["GET", "POST"])
@login_required
def change_password():
    if request.method == "POST":
        subject = str(g.user["id"])
        if (
            count_events("password_fail", subject, PASSWORD_CHANGE_WINDOW_SECONDS)
            >= PASSWORD_CHANGE_MAX_FAILURES
        ):
            security_log.warning(
                "password change blocked by rate limit: id=%s ip=%s", subject, client_ip()
            )
            flash("Too many incorrect attempts. Please wait 15 minutes and try again.", "error")
            return render_template("change_password.html"), 429
        current = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        db = get_db()
        row = db.execute(
            "SELECT password_hash FROM users WHERE id = ?", (g.user["id"],)
        ).fetchone()
        errors = []
        if len(current) > MAX_PASSWORD_LENGTH or not check_password_hash(
            row["password_hash"], current
        ):
            record_event("password_fail", subject)
            security_log.warning(
                "password change: wrong current password: id=%s ip=%s", subject, client_ip()
            )
            errors.append("Your current password is incorrect.")
        errors.extend(
            validate_password(
                new_password, confirm, username=g.user["username"], email=g.user["email"]
            )
        )
        if not errors and new_password == current:
            errors.append("The new password must be different from the current password.")
        if not errors:
            db.execute(
                "UPDATE users SET password_hash = ?, session_token = ? WHERE id = ?",
                (generate_password_hash(new_password), new_session_token(), g.user["id"]),
            )
            db.commit()
            clear_events("password_fail", subject)
            # Keep this browser signed in; every other session of this user ends.
            start_session(g.user["id"])
            security_log.info("password changed: id=%s ip=%s", subject, client_ip())
            flash(
                "Your password has been changed. Any other sessions have been signed out.",
                "success",
            )
            return redirect(url_for("dashboard"))
        for error in errors:
            flash(error, "error")
    return render_template("change_password.html")


# ---------------------------------------------------------------------------
# Administrator
# ---------------------------------------------------------------------------


@app.route("/admin", methods=["GET", "POST"])
@role_required("admin")
def admin_dashboard():
    db = get_db()
    form = {"full_name": "", "email": "", "username": ""}
    if request.method == "POST":
        form = read_account_form()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        errors = validate_account_form(form, password, confirm)
        if not errors:
            user_id, error = create_user(form, password, "teacher")
            if error:
                errors.append(error)
            else:
                security_log.info(
                    "teacher account %r created by admin id=%s: id=%s",
                    form["username"], g.user["id"], user_id,
                )
                flash(f"Teacher account '{form['username']}' has been created.", "success")
                return redirect(url_for("admin_dashboard"))
        for error in errors:
            flash(error, "error")
    teachers = db.execute(
        "SELECT u.id, u.full_name, u.email, u.username, u.created_at, "
        "COUNT(c.id) AS course_count "
        "FROM users u LEFT JOIN courses c ON c.teacher_id = u.id "
        "WHERE u.role = 'teacher' "
        "GROUP BY u.id ORDER BY u.full_name COLLATE NOCASE"
    ).fetchall()
    stats = {
        "students": db.execute("SELECT COUNT(*) FROM users WHERE role = 'student'").fetchone()[0],
        "teachers": len(teachers),
        "courses": db.execute("SELECT COUNT(*) FROM courses").fetchone()[0],
    }
    return render_template("admin_dashboard.html", teachers=teachers, form=form, stats=stats)


# ---------------------------------------------------------------------------
# Teacher
# ---------------------------------------------------------------------------


@app.route("/teacher", methods=["GET", "POST"])
@role_required("teacher")
def teacher_dashboard():
    db = get_db()
    form = {"title": "", "description": ""}
    if request.method == "POST":
        form = {
            "title": request.form.get("title", "").strip(),
            "description": request.form.get("description", "").strip(),
        }
        errors = []
        if not form["title"]:
            errors.append("Course title is required.")
        elif len(form["title"]) > 200:
            errors.append("Course title must be at most 200 characters.")
        if not form["description"]:
            errors.append("Course description is required.")
        elif len(form["description"]) > 5000:
            errors.append("Course description must be at most 5000 characters.")
        if not errors:
            cursor = db.execute(
                "INSERT INTO courses (title, description, teacher_id) VALUES (?, ?, ?)",
                (form["title"], form["description"], g.user["id"]),
            )
            db.commit()
            flash("Course created.", "success")
            return redirect(url_for("course_detail", course_id=cursor.lastrowid))
        for error in errors:
            flash(error, "error")
    courses = db.execute(
        "SELECT c.id, c.title, c.description, c.created_at, "
        "(SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id) AS student_count, "
        "(SELECT COUNT(*) FROM materials m WHERE m.course_id = c.id) AS material_count, "
        "(SELECT COUNT(*) FROM submissions s WHERE s.course_id = c.id) AS submission_count, "
        "(SELECT COUNT(*) FROM submissions s WHERE s.course_id = c.id AND s.grade IS NULL) "
        "AS ungraded_count "
        "FROM courses c WHERE c.teacher_id = ? ORDER BY c.created_at DESC, c.id DESC",
        (g.user["id"],),
    ).fetchall()
    return render_template("teacher_dashboard.html", courses=courses, form=form)


@app.route("/courses/<int:course_id>/materials", methods=["POST"])
@role_required("teacher")
def upload_material(course_id):
    course = get_course_or_404(course_id)
    if course["teacher_id"] != g.user["id"]:
        abort(403)
    target = url_for("course_detail", course_id=course_id, _anchor="materials")
    if upload_limit_reached():
        security_log.warning("upload rate limit reached: id=%s", g.user["id"])
        flash(
            f"You can upload at most {UPLOADS_PER_HOUR} files per hour. Please try again later.",
            "error",
        )
        return redirect(target)
    try:
        original_name, stored_name, size = save_upload(request.files.get("file"), MATERIALS_DIR)
    except UploadError as error:
        flash(str(error), "error")
        return redirect(url_for("course_detail", course_id=course_id))
    db = get_db()
    try:
        db.execute(
            "INSERT INTO materials (course_id, original_filename, stored_filename, file_size, "
            "uploaded_by) VALUES (?, ?, ?, ?, ?)",
            (course_id, original_name, stored_name, size, g.user["id"]),
        )
        db.commit()
    except Exception:
        db.rollback()
        remove_stored_file(MATERIALS_DIR, stored_name)
        raise
    flash(f"Material '{original_name}' uploaded.", "success")
    return redirect(target)


@app.route("/submissions/<int:submission_id>/grade", methods=["POST"])
@role_required("teacher")
def grade_submission(submission_id):
    db = get_db()
    submission = db.execute(
        "SELECT s.id, s.course_id, c.teacher_id FROM submissions s "
        "JOIN courses c ON c.id = s.course_id WHERE s.id = ?",
        (submission_id,),
    ).fetchone()
    if submission is None:
        abort(404)
    if submission["teacher_id"] != g.user["id"]:
        abort(403)
    target = url_for(
        "course_detail", course_id=submission["course_id"], _anchor=f"submission-{submission_id}"
    )
    try:
        grade = int(request.form.get("grade", "").strip())
    except ValueError:
        grade = None
    if grade is None or not 0 <= grade <= 100:
        flash("The grade must be a whole number between 0 and 100.", "error")
        return redirect(target)
    feedback = request.form.get("feedback", "").strip()
    if len(feedback) > 5000:
        flash("Feedback must be at most 5000 characters.", "error")
        return redirect(target)
    db.execute(
        "UPDATE submissions SET grade = ?, feedback = ?, graded_at = CURRENT_TIMESTAMP "
        "WHERE id = ?",
        (grade, feedback, submission_id),
    )
    db.commit()
    flash("Grade and feedback saved.", "success")
    return redirect(target)


# ---------------------------------------------------------------------------
# Student
# ---------------------------------------------------------------------------


@app.route("/student")
@role_required("student")
def student_dashboard():
    courses = get_db().execute(
        "SELECT c.id, c.title, c.description, u.full_name AS teacher_name, e.enrolled_at, "
        "(SELECT COUNT(*) FROM materials m WHERE m.course_id = c.id) AS material_count, "
        "(SELECT COUNT(*) FROM submissions s WHERE s.course_id = c.id "
        " AND s.student_id = e.student_id) AS submission_count "
        "FROM enrollments e "
        "JOIN courses c ON c.id = e.course_id "
        "JOIN users u ON u.id = c.teacher_id "
        "WHERE e.student_id = ? ORDER BY c.title COLLATE NOCASE",
        (g.user["id"],),
    ).fetchall()
    return render_template("student_dashboard.html", courses=courses)


@app.route("/student/submissions")
@role_required("student")
def student_submissions():
    submissions = get_db().execute(
        "SELECT s.id, s.course_id, s.assignment_title, s.original_filename, s.file_size, "
        "s.submitted_at, s.grade, s.feedback, s.graded_at, c.title AS course_title "
        "FROM submissions s JOIN courses c ON c.id = s.course_id "
        "WHERE s.student_id = ? ORDER BY s.submitted_at DESC, s.id DESC",
        (g.user["id"],),
    ).fetchall()
    return render_template("student_submissions.html", submissions=submissions)


@app.route("/courses/<int:course_id>/enroll", methods=["POST"])
@role_required("student")
def enroll(course_id):
    course = get_course_or_404(course_id)
    db = get_db()
    cursor = db.execute(
        "INSERT OR IGNORE INTO enrollments (student_id, course_id) VALUES (?, ?)",
        (g.user["id"], course_id),
    )
    db.commit()
    if cursor.rowcount:
        flash(f"You are now enrolled in '{course['title']}'.", "success")
    else:
        flash("You are already enrolled in this course.", "info")
    return redirect(url_for("course_detail", course_id=course_id))


@app.route("/courses/<int:course_id>/submissions", methods=["POST"])
@role_required("student")
def submit_assignment(course_id):
    get_course_or_404(course_id)
    if not is_student_enrolled(g.user["id"], course_id):
        abort(403)
    target = url_for("course_detail", course_id=course_id, _anchor="my-submissions")
    assignment_title = request.form.get("assignment_title", "").strip()
    if not assignment_title:
        flash("Please enter the assignment name.", "error")
        return redirect(target)
    if len(assignment_title) > 200:
        flash("The assignment name must be at most 200 characters.", "error")
        return redirect(target)
    if upload_limit_reached():
        security_log.warning("upload rate limit reached: id=%s", g.user["id"])
        flash(
            f"You can upload at most {UPLOADS_PER_HOUR} files per hour. Please try again later.",
            "error",
        )
        return redirect(target)
    try:
        original_name, stored_name, size = save_upload(
            request.files.get("file"), SUBMISSIONS_DIR
        )
    except UploadError as error:
        flash(str(error), "error")
        return redirect(target)
    db = get_db()
    try:
        db.execute(
            "INSERT INTO submissions (course_id, student_id, assignment_title, "
            "original_filename, stored_filename, file_size) VALUES (?, ?, ?, ?, ?, ?)",
            (course_id, g.user["id"], assignment_title, original_name, stored_name, size),
        )
        db.commit()
    except Exception:
        db.rollback()
        remove_stored_file(SUBMISSIONS_DIR, stored_name)
        raise
    flash(f"Your submission '{original_name}' was uploaded.", "success")
    return redirect(target)


# ---------------------------------------------------------------------------
# Courses (shared pages) and downloads
# ---------------------------------------------------------------------------


@app.route("/courses")
@login_required
def course_list():
    db = get_db()
    query = request.args.get("q", "").strip()[:100]
    sql = (
        "SELECT c.id, c.title, c.description, c.teacher_id, u.full_name AS teacher_name, "
        "(SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id) AS student_count "
        "FROM courses c JOIN users u ON u.id = c.teacher_id"
    )
    params = []
    if query:
        pattern = f"%{escape_like(query)}%"
        sql += " WHERE c.title LIKE ? ESCAPE '\\' OR c.description LIKE ? ESCAPE '\\'"
        params = [pattern, pattern]
    sql += " ORDER BY c.title COLLATE NOCASE, c.id"
    course_rows = db.execute(sql, params).fetchall()
    enrolled_ids = set()
    if g.user["role"] == "student":
        enrolled_ids = {
            row["course_id"]
            for row in db.execute(
                "SELECT course_id FROM enrollments WHERE student_id = ?", (g.user["id"],)
            ).fetchall()
        }
    return render_template(
        "courses.html", courses=course_rows, query=query, enrolled_ids=enrolled_ids
    )


@app.route("/courses/<int:course_id>")
@login_required
def course_detail(course_id):
    db = get_db()
    course = get_course_or_404(course_id)
    user = g.user
    is_owner = user["role"] == "teacher" and course["teacher_id"] == user["id"]
    is_enrolled = user["role"] == "student" and is_student_enrolled(user["id"], course_id)
    student_count = db.execute(
        "SELECT COUNT(*) FROM enrollments WHERE course_id = ?", (course_id,)
    ).fetchone()[0]
    materials = []
    students = []
    submissions = []
    my_submissions = []
    if is_owner or is_enrolled:
        materials = db.execute(
            "SELECT id, original_filename, file_size, uploaded_at FROM materials "
            "WHERE course_id = ? ORDER BY uploaded_at DESC, id DESC",
            (course_id,),
        ).fetchall()
    if is_owner:
        students = db.execute(
            "SELECT u.id, u.full_name, u.email, u.username, e.enrolled_at, "
            "(SELECT COUNT(*) FROM submissions s WHERE s.course_id = e.course_id "
            " AND s.student_id = u.id) AS submission_count "
            "FROM enrollments e JOIN users u ON u.id = e.student_id "
            "WHERE e.course_id = ? ORDER BY u.full_name COLLATE NOCASE",
            (course_id,),
        ).fetchall()
        submissions = db.execute(
            "SELECT s.id, s.assignment_title, s.original_filename, s.file_size, "
            "s.submitted_at, s.grade, s.feedback, s.graded_at, "
            "u.full_name AS student_name, u.username AS student_username "
            "FROM submissions s JOIN users u ON u.id = s.student_id "
            "WHERE s.course_id = ? ORDER BY s.submitted_at DESC, s.id DESC",
            (course_id,),
        ).fetchall()
    if is_enrolled:
        my_submissions = db.execute(
            "SELECT id, assignment_title, original_filename, file_size, submitted_at, "
            "grade, feedback, graded_at FROM submissions "
            "WHERE course_id = ? AND student_id = ? ORDER BY submitted_at DESC, id DESC",
            (course_id, user["id"]),
        ).fetchall()
    return render_template(
        "course_detail.html",
        course=course,
        is_owner=is_owner,
        is_enrolled=is_enrolled,
        student_count=student_count,
        materials=materials,
        students=students,
        submissions=submissions,
        my_submissions=my_submissions,
        max_upload_mb=MAX_UPLOAD_MB,
    )


@app.route("/materials/<int:material_id>/download")
@login_required
def download_material(material_id):
    material = get_db().execute(
        "SELECT m.id, m.course_id, m.original_filename, m.stored_filename, c.teacher_id "
        "FROM materials m JOIN courses c ON c.id = m.course_id WHERE m.id = ?",
        (material_id,),
    ).fetchone()
    if material is None:
        abort(404)
    user = g.user
    allowed = (user["role"] == "teacher" and material["teacher_id"] == user["id"]) or (
        user["role"] == "student" and is_student_enrolled(user["id"], material["course_id"])
    )
    if not allowed:
        abort(403)
    return send_stored_file(
        MATERIALS_DIR, material["stored_filename"], material["original_filename"]
    )


@app.route("/submissions/<int:submission_id>/download")
@login_required
def download_submission(submission_id):
    submission = get_db().execute(
        "SELECT s.id, s.student_id, s.original_filename, s.stored_filename, c.teacher_id "
        "FROM submissions s JOIN courses c ON c.id = s.course_id WHERE s.id = ?",
        (submission_id,),
    ).fetchone()
    if submission is None:
        abort(404)
    user = g.user
    allowed = (user["role"] == "teacher" and submission["teacher_id"] == user["id"]) or (
        user["role"] == "student" and submission["student_id"] == user["id"]
    )
    if not allowed:
        abort(403)
    return send_stored_file(
        SUBMISSIONS_DIR, submission["stored_filename"], submission["original_filename"]
    )


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------

ERROR_TITLES = {
    400: "Bad request",
    403: "Access denied",
    404: "Page not found",
    405: "Method not allowed",
    500: "Something went wrong",
}


def render_error(error, code, message=None):
    description = message if message is not None else (getattr(error, "description", "") or "")
    return render_template(
        "error.html", code=code, title=ERROR_TITLES.get(code, "Error"), message=description
    ), code


@app.errorhandler(400)
def bad_request(error):
    return render_error(error, 400)


@app.errorhandler(403)
def forbidden(error):
    user = g.get("user")
    security_log.warning(
        "access denied: user_id=%s ip=%s path=%r",
        user["id"] if user is not None else None, client_ip(), request.path,
    )
    return render_error(error, 403)


@app.errorhandler(404)
def not_found(error):
    return render_error(error, 404)


@app.errorhandler(405)
def method_not_allowed(error):
    return render_error(error, 405)


@app.errorhandler(500)
def internal_error(error):
    # Never show exception details to the user; Flask has already logged the traceback.
    return render_error(
        error, 500, "An unexpected error occurred. Please try again later."
    )


@app.errorhandler(RequestEntityTooLarge)
def file_too_large(error):
    flash(f"The file is too large. The maximum upload size is {MAX_UPLOAD_MB} MB.", "error")
    view_args = request.view_args or {}
    if g.get("user") is not None and "course_id" in view_args:
        return redirect(url_for("course_detail", course_id=view_args["course_id"]))
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Startup: create tables and the initial administrator automatically
# ---------------------------------------------------------------------------

with app.app_context():
    init_db()


LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

if __name__ == "__main__":
    host = os.environ.get("PORTAL_HOST", "127.0.0.1")
    port = env_int("PORTAL_PORT", 8000, minimum=1)
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    if debug and host not in LOOPBACK_HOSTS:
        # The interactive debugger allows running arbitrary code: never expose it.
        print(
            "Refusing to start: FLASK_DEBUG=1 is only allowed when PORTAL_HOST is a "
            "loopback address (127.0.0.1, localhost or ::1).",
            file=sys.stderr,
            flush=True,
        )
        sys.exit(1)
    print(f"Student University Portal running on http://{host}:{port}", flush=True)
    app.run(host=host, port=port, debug=debug)
