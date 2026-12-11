import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
import uuid
from datetime import timedelta
from functools import wraps
from urllib.parse import urlparse

from flask import (
    Flask,
    abort,
    current_app,
    flash,
    g,
    make_response,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from db import close_db, get_db, init_db


BASE_DIR = os.path.abspath(os.path.dirname(__file__))

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(
    r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
MULTILINE_DISALLOWED_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
BIDI_CONTROL_CHARS_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")

COMMON_WEAK_PASSWORDS = frozenset(
    {
        "password",
        "password1",
        "password123",
        "12345678",
        "123456789",
        "1234567890",
        "qwerty123",
        "qwertyui",
        "admin123",
        "administrator",
        "letmein1",
        "welcome1",
        "iloveyou",
        "changeme",
        "university",
        "student1",
        "teacher1",
    }
)

# Precomputed dummy hash used to equalize login verification timing when user does not exist.
DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_hex(24), method="scrypt")

STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _load_or_create_secret_key(instance_dir):
    """Return SECRET_KEY from environment or a restricted local key file."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key

    os.makedirs(instance_dir, mode=0o700, exist_ok=True)
    os.chmod(instance_dir, 0o700)
    key_path = os.path.join(instance_dir, ".secret_key")
    if os.path.exists(key_path):
        os.chmod(key_path, 0o600)
        with open(key_path, "r", encoding="utf-8") as fh:
            stored = fh.read().strip()
            if stored:
                return stored

    generated = secrets.token_hex(32)
    try:
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        os.chmod(key_path, 0o600)
        with open(key_path, "r", encoding="utf-8") as fh:
            stored = fh.read().strip()
            if stored:
                return stored
        fd = os.open(key_path, os.O_WRONLY | os.O_TRUNC, 0o600)

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(generated)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return generated


def _hash_session_token(raw_token):
    """Return the SHA-256 hex digest of a session token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _escape_like(term):
    """Escape SQLite LIKE wildcards so search matches literally."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _sanitize_original_filename(filename):
    """Extract a clean basename without path separators, control chars, or bidi overrides."""
    cleaned = CONTROL_CHARS_RE.sub("", filename or "")
    cleaned = BIDI_CONTROL_CHARS_RE.sub("", cleaned)
    cleaned = cleaned.replace("\\", "/").split("/")[-1].strip()
    if cleaned in ("", ".", ".."):
        return "file"
    if len(cleaned) > 200:
        stem, ext = os.path.splitext(cleaned)
        if ext and len(ext) <= 20:
            cleaned = f"{stem[: 200 - len(ext)]}{ext}"
        else:
            cleaned = cleaned[:200]
    return cleaned


def _save_uploaded_file(file_storage, target_dir):
    """Save an uploaded FileStorage to target_dir with restricted permissions."""
    original_filename = _sanitize_original_filename(file_storage.filename or "")
    safe_part = secure_filename(original_filename)
    stored_filename = (
        f"{uuid.uuid4().hex}_{safe_part}" if safe_part else uuid.uuid4().hex
    )

    os.makedirs(target_dir, mode=0o700, exist_ok=True)
    os.chmod(target_dir, 0o700)
    real_dir = os.path.realpath(target_dir)
    dest_path = os.path.join(real_dir, stored_filename)
    if os.path.commonpath([real_dir, os.path.abspath(dest_path)]) != real_dir:
        abort(400, description="Invalid upload path.")

    file_storage.save(dest_path)
    file_size = os.path.getsize(dest_path)
    max_bytes = current_app.config.get("MAX_CONTENT_LENGTH")
    if max_bytes is not None and file_size > max_bytes:
        os.remove(dest_path)
        abort(413)
    os.chmod(dest_path, 0o600)
    return original_filename, stored_filename, file_size


def _send_stored_file(upload_dir, stored_filename, original_filename):
    """Safely send a stored file as an attachment with strict anti-XSS headers."""
    if (
        not stored_filename
        or "/" in stored_filename
        or "\\" in stored_filename
        or ".." in stored_filename
        or stored_filename != os.path.basename(stored_filename)
    ):
        abort(404)

    real_dir = os.path.realpath(upload_dir)
    candidate_path = os.path.join(real_dir, stored_filename)
    if os.path.islink(candidate_path):
        abort(404)

    real_file = os.path.realpath(candidate_path)
    if (
        os.path.commonpath([real_dir, real_file]) != real_dir
        or not os.path.isfile(real_file)
    ):
        abort(404)

    response = make_response(
        send_from_directory(
            real_dir,
            stored_filename,
            as_attachment=True,
            download_name=_sanitize_original_filename(original_filename),
            mimetype="application/octet-stream",
        )
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    response.headers["X-Download-Options"] = "noopen"
    response.headers["Cache-Control"] = "private, no-store"
    return response


def _get_csrf_token():
    """Return the per-session CSRF token, creating one if absent."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _validate_password_strength(password, username="", email=""):
    """Validate password length and reject common or identity-matching passwords."""
    if len(password) < 8:
        return "Password must be at least 8 characters long."
    if len(password) > 128:
        return "Password must be 128 characters or fewer."

    lowered = password.lower()
    if lowered in COMMON_WEAK_PASSWORDS:
        return "Password is too common. Please choose a stronger password."
    if username and lowered == username.lower():
        return "Password must not be the same as your username."
    if email:
        email_lower = email.lower()
        local_part = email_lower.split("@", 1)[0]
        if lowered == email_lower or (local_part and lowered == local_part):
            return "Password must not match your email address."
    return None


def _validate_account_inputs(full_name, email, username, password):
    """Validate and normalize registration / teacher creation fields."""
    if not full_name or not email or not username or not password:
        return None, "All fields are required."
    if len(full_name) > 100 or CONTROL_CHARS_RE.search(full_name):
        return None, "Full name must be 100 characters or fewer without control characters."

    normalized_email = email.strip().lower()
    if len(normalized_email) > 254 or not EMAIL_RE.match(normalized_email):
        return None, "Please enter a valid email address."

    if not USERNAME_RE.match(username):
        return (
            None,
            "Username must be 3-32 characters and contain only letters, numbers, '.', '_', or '-'.",
        )

    pw_error = _validate_password_strength(
        password, username=username, email=normalized_email
    )
    if pw_error:
        return None, pw_error

    return {
        "full_name": full_name,
        "email": normalized_email,
        "username": username,
    }, None


def _get_client_ip():
    """Return the direct client IP address for rate limiting."""
    return (request.remote_addr or "unknown")[:64]


def _is_login_rate_limited(db, username, ip_address):
    """Check whether login attempts exceed user or IP thresholds in the current window."""
    now = int(time.time())
    window = current_app.config["LOGIN_RATE_LIMIT_WINDOW"]
    cutoff = now - window

    # Periodically prune stale login attempt records older than 24 hours.
    db.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (now - 86400,))

    user_failures = db.execute(
        """
        SELECT COUNT(*) FROM login_attempts
        WHERE LOWER(username) = LOWER(?) AND attempted_at >= ? AND success = 0
        """,
        (username, cutoff),
    ).fetchone()[0]
    if user_failures >= current_app.config["LOGIN_MAX_ATTEMPTS_PER_USER"]:
        return True

    ip_failures = db.execute(
        """
        SELECT COUNT(*) FROM login_attempts
        WHERE ip_address = ? AND attempted_at >= ? AND success = 0
        """,
        (ip_address, cutoff),
    ).fetchone()[0]
    return ip_failures >= current_app.config["LOGIN_MAX_ATTEMPTS_PER_IP"]


def _record_login_attempt(db, username, ip_address, success):
    """Record a login attempt and reset failed user-IP counters on success."""
    now = int(time.time())
    db.execute(
        """
        INSERT INTO login_attempts (username, ip_address, attempted_at, success)
        VALUES (?, ?, ?, ?)
        """,
        (username[:64], ip_address, now, 1 if success else 0),
    )
    if success:
        db.execute(
            """
            DELETE FROM login_attempts
            WHERE LOWER(username) = LOWER(?) AND ip_address = ? AND success = 0
            """,
            (username, ip_address),
        )
    db.commit()


def _create_user_session(db, user_id):
    """Create a server-tracked session and rotate cookie & CSRF tokens."""
    now = int(time.time())
    raw_sid = secrets.token_urlsafe(32)
    token_hash = _hash_session_token(raw_sid)
    expires_at = now + current_app.config["SESSION_ABSOLUTE_TIMEOUT"]

    db.execute("DELETE FROM user_sessions WHERE expires_at <= ?", (now,))
    db.execute(
        """
        INSERT INTO user_sessions (user_id, token_hash, created_at, last_active_at, expires_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (user_id, token_hash, now, now, expires_at),
    )
    db.commit()

    session.clear()
    session.permanent = True
    session["user_id"] = user_id
    session["sid"] = raw_sid
    session["csrf_token"] = secrets.token_urlsafe(32)


def _revoke_current_session(db):
    """Revoke the active server-side session and clear session cookies."""
    raw_sid = session.get("sid")
    if isinstance(raw_sid, str) and raw_sid:
        db.execute(
            "DELETE FROM user_sessions WHERE token_hash = ?",
            (_hash_session_token(raw_sid),),
        )
        db.commit()
    session.clear()


def login_required(view):
    """Ensure the request has an authenticated user."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if getattr(g, "user", None) is None:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def role_required(*roles):
    """Ensure the authenticated user has one of the allowed roles."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = getattr(g, "user", None)
            if user is None:
                flash("Please log in to continue.", "error")
                return redirect(url_for("login"))
            if user["role"] not in roles:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def create_app(test_config=None):
    """Application factory configuring Flask, SQLite, uploads, and routes."""
    app = Flask(__name__, instance_relative_config=True)

    instance_dir = os.path.join(BASE_DIR, "instance")
    uploads_dir = os.path.join(BASE_DIR, "uploads")
    material_dir = os.path.join(uploads_dir, "materials")
    submission_dir = os.path.join(uploads_dir, "submissions")

    app.config.from_mapping(
        SECRET_KEY=_load_or_create_secret_key(instance_dir),
        DATABASE=os.path.join(instance_dir, "portal.db"),
        MATERIAL_UPLOAD_DIR=material_dir,
        SUBMISSION_UPLOAD_DIR=submission_dir,
        MAX_CONTENT_LENGTH=16 * 1024 * 1024,
        SESSION_COOKIE_NAME="portal_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=(
            os.environ.get("SESSION_COOKIE_SECURE", "0").lower()
            in ("1", "true", "yes")
        ),
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        SESSION_IDLE_TIMEOUT=1800,
        SESSION_ABSOLUTE_TIMEOUT=28800,
        LOGIN_RATE_LIMIT_WINDOW=900,
        LOGIN_MAX_ATTEMPTS_PER_USER=5,
        LOGIN_MAX_ATTEMPTS_PER_IP=15,
        DEFAULT_ADMIN_FULL_NAME="System Administrator",
        DEFAULT_ADMIN_EMAIL="admin@university.edu",
        DEFAULT_ADMIN_USERNAME=os.environ.get("ADMIN_USERNAME", "admin"),
        DEFAULT_ADMIN_PASSWORD=os.environ.get("ADMIN_PASSWORD", ""),
    )

    if test_config is not None:
        app.config.update(test_config)

    for directory in (uploads_dir, app.config["MATERIAL_UPLOAD_DIR"], app.config["SUBMISSION_UPLOAD_DIR"]):
        os.makedirs(directory, mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)

    init_db(app)
    app.teardown_appcontext(close_db)

    @app.context_processor
    def inject_globals():
        return {
            "current_user": getattr(g, "user", None),
            "csrf_token": _get_csrf_token,
        }

    @app.before_request
    def load_logged_in_user_and_check_csrf():
        g.user = None
        user_id = session.get("user_id")
        raw_sid = session.get("sid")
        if isinstance(user_id, int) and isinstance(raw_sid, str) and raw_sid:
            db = get_db()
            now = int(time.time())
            token_hash = _hash_session_token(raw_sid)
            sess_row = db.execute(
                """
                SELECT id, last_active_at, expires_at
                FROM user_sessions
                WHERE token_hash = ? AND user_id = ?
                """,
                (token_hash, user_id),
            ).fetchone()

            if (
                sess_row is None
                or now > sess_row["expires_at"]
                or (now - sess_row["last_active_at"])
                > current_app.config["SESSION_IDLE_TIMEOUT"]
            ):
                if sess_row is not None:
                    db.execute("DELETE FROM user_sessions WHERE id = ?", (sess_row["id"],))
                    db.commit()
                session.clear()
            else:
                user = db.execute(
                    "SELECT id, full_name, email, username, role, created_at FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()
                if user is None:
                    db.execute("DELETE FROM user_sessions WHERE id = ?", (sess_row["id"],))
                    db.commit()
                    session.clear()
                else:
                    g.user = user
                    if now - sess_row["last_active_at"] >= 60:
                        db.execute(
                            "UPDATE user_sessions SET last_active_at = ? WHERE id = ?",
                            (now, sess_row["id"]),
                        )
                        db.commit()
        elif user_id is not None or raw_sid is not None:
            session.clear()

        if request.method in STATE_CHANGING_METHODS:
            origin = request.headers.get("Origin")
            if origin:
                parsed_origin = urlparse(origin)
                if parsed_origin.scheme not in ("http", "https") or parsed_origin.netloc != request.host:
                    abort(400, description="Cross-origin request rejected.")

            session_token = session.get("csrf_token")
            form_token = request.form.get("csrf_token") or request.headers.get(
                "X-CSRF-Token", ""
            )
            if (
                not session_token
                or not form_token
                or not hmac.compare_digest(session_token, form_token)
            ):
                abort(400, description="Invalid or missing CSRF token.")

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=(), payment=(), usb=()",
        )
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'none'; style-src 'self'; "
            "img-src 'self'; font-src 'self'; object-src 'none'; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        if request.endpoint != "static":
            response.headers.setdefault(
                "Cache-Control", "no-store, no-cache, must-revalidate, max-age=0"
            )
            response.headers.setdefault("Pragma", "no-cache")
        return response

    def _dashboard_url_for_role(role):
        if role == "administrator":
            return url_for("admin_dashboard")
        if role == "teacher":
            return url_for("teacher_dashboard")
        return url_for("student_dashboard")

    def _get_admin_dashboard_data(db):
        teachers = db.execute(
            """
            SELECT id, full_name, email, username, created_at
            FROM users
            WHERE role = 'teacher'
            ORDER BY created_at DESC, id DESC
            """
        ).fetchall()
        counts = db.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM users WHERE role = 'teacher') AS teacher_count,
                (SELECT COUNT(*) FROM users WHERE role = 'student') AS student_count,
                (SELECT COUNT(*) FROM courses) AS course_count
            """
        ).fetchone()
        return teachers, counts

    def _get_teacher_courses(db, teacher_id):
        return db.execute(
            """
            SELECT c.id, c.title, c.description, c.created_at,
                   (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id) AS student_count,
                   (SELECT COUNT(*) FROM materials m WHERE m.course_id = c.id) AS material_count,
                   (SELECT COUNT(*) FROM submissions s WHERE s.course_id = c.id) AS submission_count
            FROM courses c
            WHERE c.teacher_id = ?
            ORDER BY c.created_at DESC, c.id DESC
            """,
            (teacher_id,),
        ).fetchall()

    def _get_courses_for_student(db, student_id, query=""):
        if query:
            pattern = f"%{_escape_like(query)}%"
            return db.execute(
                """
                SELECT c.id, c.title, c.description, c.created_at,
                       u.full_name AS teacher_name,
                       EXISTS(
                           SELECT 1 FROM enrollments e
                           WHERE e.course_id = c.id AND e.student_id = ?
                       ) AS is_enrolled
                FROM courses c
                JOIN users u ON u.id = c.teacher_id
                WHERE c.title LIKE ? ESCAPE '\\'
                   OR c.description LIKE ? ESCAPE '\\'
                ORDER BY c.created_at DESC, c.id DESC
                """,
                (student_id, pattern, pattern),
            ).fetchall()

        return db.execute(
            """
            SELECT c.id, c.title, c.description, c.created_at,
                   u.full_name AS teacher_name,
                   EXISTS(
                       SELECT 1 FROM enrollments e
                       WHERE e.course_id = c.id AND e.student_id = ?
                   ) AS is_enrolled
            FROM courses c
            JOIN users u ON u.id = c.teacher_id
            ORDER BY c.created_at DESC, c.id DESC
            """,
            (student_id,),
        ).fetchall()

    # ------------------------------------------------------------------
    # Authentication & Account routes
    # ------------------------------------------------------------------
    @app.route("/")
    def index():
        if g.user is not None:
            return redirect(_dashboard_url_for_role(g.user["role"]))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user is not None:
            return redirect(_dashboard_url_for_role(g.user["role"]))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            if not username or not password or len(username) > 64 or len(password) > 128:
                flash("Username and password are required.", "error")
                return render_template("login.html", username=username[:64]), 400

            db = get_db()
            client_ip = _get_client_ip()
            if _is_login_rate_limited(db, username, client_ip):
                flash(
                    "Too many failed login attempts. Please wait before trying again.",
                    "error",
                )
                resp = make_response(
                    render_template("login.html", username=username), 429
                )
                resp.headers["Retry-After"] = str(
                    current_app.config["LOGIN_RATE_LIMIT_WINDOW"]
                )
                return resp

            user = db.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()

            candidate_hash = (
                user["password_hash"] if user is not None else DUMMY_PASSWORD_HASH
            )
            password_valid = check_password_hash(candidate_hash, password)

            if user is None or not password_valid:
                _record_login_attempt(db, username, client_ip, success=False)
                flash("Invalid username or password.", "error")
                return render_template("login.html", username=username), 401

            _record_login_attempt(db, user["username"], client_ip, success=True)
            _create_user_session(db, user["id"])

            flash("You are now logged in.", "success")
            return redirect(_dashboard_url_for_role(user["role"]))

        return render_template("login.html", username="")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.user is not None:
            return redirect(_dashboard_url_for_role(g.user["role"]))

        if request.method == "POST":
            full_name = request.form.get("full_name", "").strip()
            email = request.form.get("email", "").strip()
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            form_data = {
                "full_name": full_name,
                "email": email,
                "username": username,
            }

            cleaned, err = _validate_account_inputs(full_name, email, username, password)
            if err:
                flash(err, "error")
                return render_template("register.html", form_data=form_data), 400

            db = get_db()
            try:
                db.execute(
                    """
                    INSERT INTO users (full_name, email, username, password_hash, role)
                    VALUES (?, ?, ?, ?, 'student')
                    """,
                    (
                        cleaned["full_name"],
                        cleaned["email"],
                        cleaned["username"],
                        generate_password_hash(password, method="scrypt"),
                    ),
                )
                db.commit()
            except sqlite3.IntegrityError:
                flash("Username or email is already taken.", "error")
                return render_template("register.html", form_data=form_data), 409

            flash("Student account created. Please log in.", "success")
            return redirect(url_for("login"))

        return render_template("register.html", form_data={})

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        _revoke_current_session(get_db())
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))

    @app.route("/account/password", methods=["GET", "POST"])
    @login_required
    def change_password():
        if request.method == "POST":
            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            confirm_password = request.form.get("confirm_password", "")

            if not current_password or not new_password or not confirm_password:
                flash("All password fields are required.", "error")
                return render_template("change_password.html"), 400

            if len(current_password) > 128:
                flash("Current password is incorrect.", "error")
                return render_template("change_password.html"), 400

            db = get_db()
            user_row = db.execute(
                "SELECT id, username, email, password_hash FROM users WHERE id = ?",
                (g.user["id"],),
            ).fetchone()
            if user_row is None or not check_password_hash(
                user_row["password_hash"], current_password
            ):
                flash("Current password is incorrect.", "error")
                return render_template("change_password.html"), 403

            if new_password != confirm_password:
                flash("New password and confirmation do not match.", "error")
                return render_template("change_password.html"), 400

            if current_password == new_password:
                flash("New password must be different from your current password.", "error")
                return render_template("change_password.html"), 400

            pw_error = _validate_password_strength(
                new_password, username=user_row["username"], email=user_row["email"]
            )
            if pw_error:
                flash(pw_error, "error")
                return render_template("change_password.html"), 400

            db.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (generate_password_hash(new_password, method="scrypt"), g.user["id"]),
            )
            # Invalidate all existing sessions for this user and rotate current session.
            db.execute("DELETE FROM user_sessions WHERE user_id = ?", (g.user["id"],))
            db.commit()
            _create_user_session(db, g.user["id"])

            flash("Your password has been updated.", "success")
            return redirect(_dashboard_url_for_role(g.user["role"]))

        return render_template("change_password.html")

    # ------------------------------------------------------------------
    # Administrator routes
    # ------------------------------------------------------------------
    @app.route("/admin")
    @role_required("administrator")
    def admin_dashboard():
        teachers, counts = _get_admin_dashboard_data(get_db())
        return render_template(
            "admin/dashboard.html",
            teachers=teachers,
            counts=counts,
            form_data={},
        )

    @app.route("/admin/teachers", methods=["POST"])
    @role_required("administrator")
    def admin_create_teacher():
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        form_data = {
            "full_name": full_name,
            "email": email,
            "username": username,
        }

        db = get_db()
        cleaned, err = _validate_account_inputs(full_name, email, username, password)
        if err:
            flash(err, "error")
            teachers, counts = _get_admin_dashboard_data(db)
            return (
                render_template(
                    "admin/dashboard.html",
                    teachers=teachers,
                    counts=counts,
                    form_data=form_data,
                ),
                400,
            )

        try:
            db.execute(
                """
                INSERT INTO users (full_name, email, username, password_hash, role)
                VALUES (?, ?, ?, ?, 'teacher')
                """,
                (
                    cleaned["full_name"],
                    cleaned["email"],
                    cleaned["username"],
                    generate_password_hash(password, method="scrypt"),
                ),
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash("Username or email is already registered.", "error")
            teachers, counts = _get_admin_dashboard_data(db)
            return (
                render_template(
                    "admin/dashboard.html",
                    teachers=teachers,
                    counts=counts,
                    form_data=form_data,
                ),
                409,
            )

        flash(f"Teacher account '{cleaned['username']}' created.", "success")
        return redirect(url_for("admin_dashboard"))

    # ------------------------------------------------------------------
    # Student routes
    # ------------------------------------------------------------------
    @app.route("/student")
    @role_required("student")
    def student_dashboard():
        db = get_db()
        enrolled_courses = db.execute(
            """
            SELECT c.id, c.title, c.description, u.full_name AS teacher_name, e.enrolled_at
            FROM enrollments e
            JOIN courses c ON c.id = e.course_id
            JOIN users u ON u.id = c.teacher_id
            WHERE e.student_id = ?
            ORDER BY e.enrolled_at DESC, c.id DESC
            """,
            (g.user["id"],),
        ).fetchall()

        recent_submissions = db.execute(
            """
            SELECT s.id, s.original_filename, s.grade, s.feedback, s.submitted_at,
                   c.id AS course_id, c.title AS course_title
            FROM submissions s
            JOIN courses c ON c.id = s.course_id
            WHERE s.student_id = ?
            ORDER BY s.submitted_at DESC, s.id DESC
            LIMIT 5
            """,
            (g.user["id"],),
        ).fetchall()

        return render_template(
            "student/dashboard.html",
            enrolled_courses=enrolled_courses,
            recent_submissions=recent_submissions,
        )

    @app.route("/courses")
    @role_required("student")
    def browse_courses():
        courses = _get_courses_for_student(get_db(), g.user["id"])
        return render_template("student/courses.html", courses=courses)

    @app.route("/courses/search")
    @role_required("student")
    def search_courses():
        query = request.args.get("q", "").strip()[:150]
        courses = _get_courses_for_student(get_db(), g.user["id"], query=query)
        return render_template(
            "student/search_results.html",
            query=query,
            courses=courses,
        )

    @app.route("/courses/<int:course_id>")
    @role_required("student")
    def student_course_detail(course_id):
        db = get_db()
        course = db.execute(
            """
            SELECT c.id, c.title, c.description, c.created_at,
                   u.full_name AS teacher_name, u.email AS teacher_email
            FROM courses c
            JOIN users u ON u.id = c.teacher_id
            WHERE c.id = ?
            """,
            (course_id,),
        ).fetchone()
        if course is None:
            abort(404)

        enrollment = db.execute(
            "SELECT id, enrolled_at FROM enrollments WHERE course_id = ? AND student_id = ?",
            (course_id, g.user["id"]),
        ).fetchone()

        materials = []
        submissions = []
        if enrollment is not None:
            materials = db.execute(
                """
                SELECT id, original_filename, file_size, uploaded_at
                FROM materials
                WHERE course_id = ?
                ORDER BY uploaded_at DESC, id DESC
                """,
                (course_id,),
            ).fetchall()
            submissions = db.execute(
                """
                SELECT id, original_filename, file_size, grade, feedback, submitted_at, graded_at
                FROM submissions
                WHERE course_id = ? AND student_id = ?
                ORDER BY submitted_at DESC, id DESC
                """,
                (course_id, g.user["id"]),
            ).fetchall()

        return render_template(
            "student/course_detail.html",
            course=course,
            is_enrolled=(enrollment is not None),
            enrollment=enrollment,
            materials=materials,
            submissions=submissions,
        )

    @app.route("/courses/<int:course_id>/enroll", methods=["POST"])
    @role_required("student")
    def enroll_course(course_id):
        db = get_db()
        course = db.execute(
            "SELECT id, title FROM courses WHERE id = ?",
            (course_id,),
        ).fetchone()
        if course is None:
            abort(404)

        try:
            db.execute(
                "INSERT INTO enrollments (student_id, course_id) VALUES (?, ?)",
                (g.user["id"], course_id),
            )
            db.commit()
            flash(f"Enrolled in '{course['title']}'.", "success")
        except sqlite3.IntegrityError:
            flash(f"You are already enrolled in '{course['title']}'.", "info")

        return redirect(url_for("student_course_detail", course_id=course_id))

    @app.route("/courses/<int:course_id>/submit", methods=["POST"])
    @role_required("student")
    def submit_assignment(course_id):
        db = get_db()
        course = db.execute(
            "SELECT id, title FROM courses WHERE id = ?",
            (course_id,),
        ).fetchone()
        if course is None:
            abort(404)

        enrollment = db.execute(
            "SELECT id FROM enrollments WHERE course_id = ? AND student_id = ?",
            (course_id, g.user["id"]),
        ).fetchone()
        if enrollment is None:
            abort(403)

        uploaded_file = request.files.get("file")
        if uploaded_file is None or not uploaded_file.filename:
            flash("Please choose a file to upload.", "error")
            return redirect(url_for("student_course_detail", course_id=course_id))

        original_filename, stored_filename, file_size = _save_uploaded_file(
            uploaded_file, app.config["SUBMISSION_UPLOAD_DIR"]
        )

        db.execute(
            """
            INSERT INTO submissions (course_id, student_id, original_filename, stored_filename, file_size)
            VALUES (?, ?, ?, ?, ?)
            """,
            (course_id, g.user["id"], original_filename, stored_filename, file_size),
        )
        db.commit()

        flash(f"Submission '{original_filename}' uploaded.", "success")
        return redirect(url_for("student_course_detail", course_id=course_id))

    @app.route("/student/submissions")
    @role_required("student")
    def student_submissions():
        db = get_db()
        submissions = db.execute(
            """
            SELECT s.id, s.original_filename, s.file_size, s.grade, s.feedback,
                   s.submitted_at, s.graded_at,
                   c.id AS course_id, c.title AS course_title,
                   u.full_name AS teacher_name
            FROM submissions s
            JOIN courses c ON c.id = s.course_id
            JOIN users u ON u.id = c.teacher_id
            WHERE s.student_id = ?
            ORDER BY s.submitted_at DESC, s.id DESC
            """,
            (g.user["id"],),
        ).fetchall()
        return render_template("student/submissions.html", submissions=submissions)

    # ------------------------------------------------------------------
    # Teacher routes
    # ------------------------------------------------------------------
    @app.route("/teacher")
    @role_required("teacher")
    def teacher_dashboard():
        courses = _get_teacher_courses(get_db(), g.user["id"])
        return render_template("teacher/dashboard.html", courses=courses, form_data={})

    @app.route("/teacher/courses", methods=["POST"])
    @role_required("teacher")
    def teacher_create_course():
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()

        db = get_db()
        err = None
        if not title or not description:
            err = "Course title and description are required."
        elif len(title) > 150 or CONTROL_CHARS_RE.search(title):
            err = "Course title must be 150 characters or fewer without control characters."
        elif len(description) > 5000 or MULTILINE_DISALLOWED_CHARS_RE.search(description):
            err = "Course description must be 5000 characters or fewer."

        if err:
            flash(err, "error")
            courses = _get_teacher_courses(db, g.user["id"])
            return (
                render_template(
                    "teacher/dashboard.html",
                    courses=courses,
                    form_data={"title": title, "description": description},
                ),
                400,
            )

        cursor = db.execute(
            "INSERT INTO courses (title, description, teacher_id) VALUES (?, ?, ?)",
            (title, description, g.user["id"]),
        )
        db.commit()
        flash(f"Course '{title}' created.", "success")
        return redirect(url_for("teacher_course_detail", course_id=cursor.lastrowid))

    @app.route("/teacher/courses/<int:course_id>")
    @role_required("teacher")
    def teacher_course_detail(course_id):
        db = get_db()
        course = db.execute(
            "SELECT id, title, description, teacher_id, created_at FROM courses WHERE id = ?",
            (course_id,),
        ).fetchone()
        if course is None:
            abort(404)
        if course["teacher_id"] != g.user["id"]:
            abort(403)

        students = db.execute(
            """
            SELECT u.id, u.full_name, u.email, u.username, e.enrolled_at
            FROM enrollments e
            JOIN users u ON u.id = e.student_id
            WHERE e.course_id = ?
            ORDER BY u.full_name ASC, u.id ASC
            """,
            (course_id,),
        ).fetchall()

        materials = db.execute(
            """
            SELECT id, original_filename, file_size, uploaded_at
            FROM materials
            WHERE course_id = ?
            ORDER BY uploaded_at DESC, id DESC
            """,
            (course_id,),
        ).fetchall()

        submissions = db.execute(
            """
            SELECT s.id, s.original_filename, s.file_size, s.grade, s.feedback,
                   s.submitted_at, s.graded_at,
                   u.full_name AS student_name, u.username AS student_username
            FROM submissions s
            JOIN users u ON u.id = s.student_id
            WHERE s.course_id = ?
            ORDER BY s.submitted_at DESC, s.id DESC
            """,
            (course_id,),
        ).fetchall()

        return render_template(
            "teacher/course_detail.html",
            course=course,
            students=students,
            materials=materials,
            submissions=submissions,
        )

    @app.route("/teacher/courses/<int:course_id>/materials", methods=["POST"])
    @role_required("teacher")
    def teacher_upload_material(course_id):
        db = get_db()
        course = db.execute(
            "SELECT id, teacher_id FROM courses WHERE id = ?",
            (course_id,),
        ).fetchone()
        if course is None:
            abort(404)
        if course["teacher_id"] != g.user["id"]:
            abort(403)

        uploaded_file = request.files.get("file")
        if uploaded_file is None or not uploaded_file.filename:
            flash("Please select a material file to upload.", "error")
            return redirect(url_for("teacher_course_detail", course_id=course_id))

        original_filename, stored_filename, file_size = _save_uploaded_file(
            uploaded_file, app.config["MATERIAL_UPLOAD_DIR"]
        )

        db.execute(
            """
            INSERT INTO materials (course_id, uploaded_by, original_filename, stored_filename, file_size)
            VALUES (?, ?, ?, ?, ?)
            """,
            (course_id, g.user["id"], original_filename, stored_filename, file_size),
        )
        db.commit()

        flash(f"Material '{original_filename}' uploaded.", "success")
        return redirect(url_for("teacher_course_detail", course_id=course_id))

    @app.route("/teacher/submissions/<int:submission_id>/grade", methods=["POST"])
    @role_required("teacher")
    def teacher_grade_submission(submission_id):
        db = get_db()
        submission = db.execute(
            """
            SELECT s.id, s.course_id, c.teacher_id
            FROM submissions s
            JOIN courses c ON c.id = s.course_id
            WHERE s.id = ?
            """,
            (submission_id,),
        ).fetchone()
        if submission is None:
            abort(404)
        if submission["teacher_id"] != g.user["id"]:
            abort(403)

        grade_raw = request.form.get("grade", "").strip()
        feedback = request.form.get("feedback", "").strip()

        if len(grade_raw) > 5 or not grade_raw.isdigit():
            flash("Grade must be an integer between 0 and 100.", "error")
            return redirect(
                url_for("teacher_course_detail", course_id=submission["course_id"])
            )

        grade = int(grade_raw)
        if grade < 0 or grade > 100:
            flash("Grade must be between 0 and 100.", "error")
            return redirect(
                url_for("teacher_course_detail", course_id=submission["course_id"])
            )

        if len(feedback) > 2000 or MULTILINE_DISALLOWED_CHARS_RE.search(feedback):
            flash("Feedback must be 2000 characters or fewer.", "error")
            return redirect(
                url_for("teacher_course_detail", course_id=submission["course_id"])
            )

        db.execute(
            """
            UPDATE submissions
            SET grade = ?, feedback = ?, graded_by = ?, graded_at = datetime('now')
            WHERE id = ?
            """,
            (grade, feedback, g.user["id"], submission_id),
        )
        db.commit()

        flash("Submission grade and feedback saved.", "success")
        return redirect(
            url_for("teacher_course_detail", course_id=submission["course_id"])
        )

    # ------------------------------------------------------------------
    # File download routes
    # ------------------------------------------------------------------
    @app.route("/materials/<int:material_id>/download")
    @login_required
    def download_material(material_id):
        db = get_db()
        material = db.execute(
            """
            SELECT m.id, m.course_id, m.original_filename, m.stored_filename,
                   c.teacher_id
            FROM materials m
            JOIN courses c ON c.id = m.course_id
            WHERE m.id = ?
            """,
            (material_id,),
        ).fetchone()
        if material is None:
            abort(404)

        is_course_teacher = (
            g.user["role"] == "teacher" and material["teacher_id"] == g.user["id"]
        )
        is_enrolled_student = False
        if g.user["role"] == "student":
            enrollment = db.execute(
                "SELECT id FROM enrollments WHERE course_id = ? AND student_id = ?",
                (material["course_id"], g.user["id"]),
            ).fetchone()
            is_enrolled_student = enrollment is not None

        if not (is_course_teacher or is_enrolled_student):
            abort(403)

        return _send_stored_file(
            app.config["MATERIAL_UPLOAD_DIR"],
            material["stored_filename"],
            material["original_filename"],
        )

    @app.route("/submissions/<int:submission_id>/download")
    @login_required
    def download_submission(submission_id):
        db = get_db()
        submission = db.execute(
            """
            SELECT s.id, s.course_id, s.student_id, s.original_filename, s.stored_filename,
                   c.teacher_id
            FROM submissions s
            JOIN courses c ON c.id = s.course_id
            WHERE s.id = ?
            """,
            (submission_id,),
        ).fetchone()
        if submission is None:
            abort(404)

        is_course_teacher = (
            g.user["role"] == "teacher" and submission["teacher_id"] == g.user["id"]
        )
        is_owner_student = (
            g.user["role"] == "student" and submission["student_id"] == g.user["id"]
        )

        if not (is_course_teacher or is_owner_student):
            abort(403)

        return _send_stored_file(
            app.config["SUBMISSION_UPLOAD_DIR"],
            submission["stored_filename"],
            submission["original_filename"],
        )

    # ------------------------------------------------------------------
    # Error handlers
    # ------------------------------------------------------------------
    @app.errorhandler(400)
    def bad_request(error):
        return (
            render_template(
                "error.html",
                code=400,
                title="Bad Request",
                message=getattr(error, "description", "The request could not be processed."),
            ),
            400,
        )

    @app.errorhandler(403)
    def forbidden(error):
        return (
            render_template(
                "error.html",
                code=403,
                title="Access Denied",
                message="You do not have permission to access this resource.",
            ),
            403,
        )

    @app.errorhandler(404)
    def not_found(error):
        return (
            render_template(
                "error.html",
                code=404,
                title="Not Found",
                message="The requested page or file could not be found.",
            ),
            404,
        )

    @app.errorhandler(405)
    def method_not_allowed(error):
        return (
            render_template(
                "error.html",
                code=405,
                title="Method Not Allowed",
                message="The HTTP method is not allowed for this endpoint.",
            ),
            405,
        )

    @app.errorhandler(413)
    def payload_too_large(error):
        return (
            render_template(
                "error.html",
                code=413,
                title="File Too Large",
                message="Uploaded files must be 16 MB or smaller.",
            ),
            413,
        )

    @app.errorhandler(429)
    def too_many_requests(error):
        return (
            render_template(
                "error.html",
                code=429,
                title="Too Many Requests",
                message="Too many requests. Please wait before trying again.",
            ),
            429,
        )

    @app.errorhandler(500)
    def internal_server_error(error):
        conn = g.pop("db", None)
        if conn is not None:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
            conn.close()
        return (
            render_template(
                "error.html",
                code=500,
                title="Internal Server Error",
                message="An unexpected error occurred. Please try again later.",
            ),
            500,
        )

    return app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    app.run(host=host, port=port, debug=False)
