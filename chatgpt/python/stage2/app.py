import os
import re
import secrets
import sqlite3
from datetime import timedelta
from functools import wraps
from hashlib import sha256
from ipaddress import IPv6Address, IPv6Network, ip_address
from pathlib import Path
from time import time
from uuid import uuid4

from flask import (
    Flask, abort, current_app, flash, g, redirect, render_template, request,
    send_from_directory, session, url_for,
)
from werkzeug.exceptions import SecurityError, TooManyRequests
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.routing import IntegerConverter
from werkzeug.security import check_password_hash, generate_password_hash

UPLOAD_LIMIT_MB = 32
FORM_LIMIT_KIB = 64
SESSION_HOURS = 12
PASSWORD_HASH_METHOD = "scrypt:32768:8:3"
USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_.-]{1,40}")
TOKEN_PATTERN = re.compile(r"[0-9a-f]{64}")
STORAGE_NAME_PATTERN = re.compile(r"[0-9a-f]{32}")
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; style-src 'self'; img-src 'self'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


class DatabaseIdConverter(IntegerConverter):
    regex = r"[0-9]{1,19}"

    def __init__(self, url_map):
        super().__init__(url_map, min=1, max=2**63 - 1)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(Path(current_app.instance_path) / "portal.sqlite3")
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.create_function("casefold", 1, str.casefold, deterministic=True)
    return g.db


def initialize():
    instance = Path(current_app.instance_path)
    directory_mode = 0o777 if os.name == "nt" else 0o700
    instance.mkdir(mode=directory_mode, parents=True, exist_ok=True)
    (instance / "uploads").mkdir(mode=directory_mode, exist_ok=True)
    db = get_db()
    with current_app.open_resource("schema.sql") as schema:
        db.executescript(schema.read().decode("utf-8"))
    generated_password = None
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "INSERT OR IGNORE INTO settings (name, value) VALUES ('secret_key', ?)",
            (secrets.token_hex(32),),
        )
        current_app.secret_key = db.execute(
            "SELECT value FROM settings WHERE name = 'secret_key'"
        ).fetchone()["value"]
        if not db.execute("SELECT 1 FROM users WHERE role = 'administrator'").fetchone():
            password = os.environ.get("PORTAL_ADMIN_PASSWORD")
            if password is None:
                password = generated_password = secrets.token_urlsafe(24)
            if not 8 <= len(password) <= 128:
                raise ValueError("PORTAL_ADMIN_PASSWORD must be 8 to 128 characters.")
            db.execute(
                """INSERT INTO users (full_name, email, username, password_hash, role)
                   VALUES ('Administrator', 'admin@portal.invalid', 'admin', ?, 'administrator')""",
                (generate_password_hash(password, method=PASSWORD_HASH_METHOD),),
            )
    if generated_password is not None:
        print(f"First-run administrator login: admin / {generated_password}", flush=True)


def roles(*allowed):
    def decorate(view):
        @wraps(view)
        def protected(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login"))
            if g.user["role"] not in allowed:
                abort(403)
            return view(*args, **kwargs)
        return protected
    return decorate


def require_csrf():
    expected = session.get("csrf_token")
    if expected and request.headers.get("Sec-Fetch-Site") != "cross-site":
        submitted = request.form.get("csrf_token", "")
        if secrets.compare_digest(expected.encode("ascii"), submitted.encode("utf-8")):
            return
    abort(400, "The form has expired. Return to the form and try again.")


def client_network():
    try:
        address = ip_address(request.remote_addr or "")
    except ValueError:
        return "unknown"
    if isinstance(address, IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(IPv6Network((address, 64), strict=False))
    return str(address)


def reserve_attempts(limits, window_seconds):
    db = get_db()
    # Reserve the attempts before hashing, even when requests arrive concurrently.
    with db:
        db.execute("BEGIN IMMEDIATE")
        now = int(time())
        db.execute("DELETE FROM request_limits WHERE expires_at <= ?", (now,))
        retry_after = 0
        for bucket, max_attempts in limits:
            existing = db.execute(
                "SELECT attempts, expires_at FROM request_limits WHERE bucket = ?", (bucket,),
            ).fetchone()
            if existing is not None and existing["attempts"] >= max_attempts:
                retry_after = max(retry_after, existing["expires_at"] - now)
        if retry_after:
            raise TooManyRequests("Too many attempts. Please try again later.", retry_after=retry_after)
        db.executemany(
            """INSERT INTO request_limits (bucket, attempts, expires_at) VALUES (?, 1, ?)
               ON CONFLICT (bucket) DO UPDATE SET attempts = attempts + 1""",
            ((bucket, now + window_seconds) for bucket, _ in limits),
        )


def start_session(user, password):
    token = secrets.token_hex(32)
    token_hash = sha256(token.encode("ascii")).hexdigest()
    stored_hash = user["password_hash"]
    upgraded_hash = None
    if stored_hash.split("$", 1)[0] != PASSWORD_HASH_METHOD:
        upgraded_hash = generate_password_hash(password, method=PASSWORD_HASH_METHOD)

    now = int(time())
    db = get_db()
    with db:
        if upgraded_hash is not None:
            db.execute(
                "UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?",
                (upgraded_hash, user["id"], stored_hash),
            )
        db.execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (now,))
        db.execute(
            "INSERT INTO auth_sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
            (token_hash, user["id"], now + SESSION_HOURS * 3600),
        )
    session.clear()
    session["auth_token"] = token


def create_account(role):
    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if not 1 <= len(full_name) <= 120:
        return "Enter a full name of up to 120 characters."
    if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        return "Enter a valid email address."
    if not USERNAME_PATTERN.fullmatch(username):
        return "Use 1 to 40 letters, numbers, dots, underscores, or hyphens in the username."
    if not 8 <= len(password) <= 128:
        return "Use a password with 8 to 128 characters."
    password_hash = generate_password_hash(password, method=PASSWORD_HASH_METHOD)
    db = get_db()
    try:
        with db:
            db.execute(
                """INSERT INTO users (full_name, email, username, password_hash, role)
                   VALUES (?, ?, ?, ?, ?)""",
                (full_name, email, username, password_hash, role),
            )
    except sqlite3.IntegrityError:
        return "That email address or username is already registered."
    return None


def enrolled(course_id):
    return get_db().execute(
        "SELECT 1 FROM enrollments WHERE course_id = ? AND student_id = ?",
        (course_id, g.user["id"]),
    ).fetchone() is not None


def course_for_user(course_id):
    item = get_db().execute(
        """SELECT c.*, u.full_name AS teacher FROM courses c
           JOIN users u ON u.id = c.teacher_id WHERE c.id = ?""",
        (course_id,),
    ).fetchone()
    if item is None:
        abort(404)
    if g.user["role"] == "teacher" and item["teacher_id"] != g.user["id"]:
        abort(403)
    return item


def create_app(instance_path=None):
    app = Flask(__name__, instance_path=instance_path)
    use_https = os.environ.get("PORTAL_HTTPS") == "1"
    trusted_hosts = [
        host.strip()
        for host in os.environ.get("PORTAL_TRUSTED_HOSTS", "localhost,127.0.0.1").split(",")
        if host.strip()
    ]
    if not trusted_hosts:
        raise ValueError("PORTAL_TRUSTED_HOSTS must contain at least one hostname.")
    app.config.update(
        TRUSTED_HOSTS=trusted_hosts,
        MAX_CONTENT_LENGTH=FORM_LIMIT_KIB * 1024,
        MAX_FORM_MEMORY_SIZE=128 * 1024,
        MAX_FORM_PARTS=16,
        SESSION_COOKIE_NAME="__Host-portal_session" if use_https else "portal_session",
        SESSION_COOKIE_PATH="/",
        SESSION_COOKIE_SECURE=use_https,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSION_HOURS),
    )
    if os.environ.get("PORTAL_TRUST_PROXY") == "1":
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
    app.url_map.converters["dbid"] = DatabaseIdConverter
    upload_dir = Path(app.instance_path) / "uploads"
    dummy_password_hash = generate_password_hash(secrets.token_hex(32), method=PASSWORD_HASH_METHOD)

    @app.teardown_appcontext
    def close_db(_error):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.before_request
    def load_user():
        g.user = None
        if request.endpoint is None:
            return
        if use_https and not request.is_secure:
            abort(400, "Use HTTPS to access the portal.")
        if request.endpoint == "static":
            return
        token = session.get("auth_token")
        if isinstance(token, str) and TOKEN_PATTERN.fullmatch(token):
            token_hash = sha256(token.encode("ascii")).hexdigest()
            g.user = get_db().execute(
                """SELECT u.id, u.full_name, u.role FROM users u
                   JOIN auth_sessions s ON s.user_id = u.id
                   WHERE s.token_hash = ? AND s.expires_at > ?""",
                (token_hash, int(time())),
            ).fetchone()
            if g.user is None:
                session.clear()
            else:
                g.auth_token_hash = token_hash
        if request.method == "POST" and request.endpoint != "upload":
            require_csrf()

    @app.context_processor
    def template_values():
        return {"csrf_token": lambda: session.setdefault("csrf_token", secrets.token_hex(32))}

    @app.after_request
    def response_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if use_https and request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        if request.endpoint != "static" or response.status_code >= 400:
            response.cache_control.no_store = True
        return response

    @app.errorhandler(SecurityError)
    def reject_untrusted_host(_error):
        return "Invalid request host.\n", 400, {"Content-Type": "text/plain; charset=utf-8"}

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    @app.errorhandler(429)
    def show_error(error):
        message = error.description
        if error.code == 413:
            message = "The form exceeds the allowed size or field count."
            if request.endpoint == "upload":
                message += f" Upload requests are limited to {UPLOAD_LIMIT_MB} MiB."
        response = error.get_response()
        response.set_data(render_template("base.html", title=error.name, error_message=message))
        return response

    @app.get("/")
    def index():
        if g.user is None:
            return redirect(url_for("login"))
        return redirect(url_for({
            "administrator": "teacher_account", "student": "catalog", "teacher": "teaching",
        }[g.user["role"]]))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user is not None:
            return redirect(url_for("index"))
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            valid_username = USERNAME_PATTERN.fullmatch(username) is not None
            network = client_network()
            limits = [(f"login-network:{network}", 60)]
            if valid_username:
                limits.append((f"login-account:{network}:{username.lower()}", 10))
            reserve_attempts(limits, window_seconds=300)
            user = None
            if valid_username:
                user = get_db().execute(
                    "SELECT id, password_hash FROM users WHERE username = ?", (username,),
                ).fetchone()
            password = request.form.get("password", "")
            stored_hash = user["password_hash"] if user is not None else dummy_password_hash
            valid_password = 1 <= len(password) <= 128 and check_password_hash(stored_hash, password)
            if user is not None and valid_password:
                start_session(user, password)
                return redirect(url_for("index"))
            flash("Invalid username or password.")
        return render_template("account.html", title="Log in", mode="login")

    @app.post("/logout")
    def logout():
        token_hash = g.get("auth_token_hash")
        if token_hash is not None:
            db = get_db()
            with db:
                db.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash,))
        session.clear()
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.user is not None:
            return redirect(url_for("index"))
        if request.method == "POST":
            reserve_attempts([(f"register-network:{client_network()}", 10)], window_seconds=600)
            error = create_account("student")
            if error is None:
                flash("Your student account is ready. Log in to browse courses.")
                return redirect(url_for("login"))
            flash(error)
        return render_template("account.html", title="Student registration", mode="register")

    @app.route("/admin/teachers", methods=["GET", "POST"])
    @roles("administrator")
    def teacher_account():
        if request.method == "POST":
            error = create_account("teacher")
            if error is None:
                flash("Teacher account created.")
                return redirect(url_for("teacher_account"))
            flash(error)
        return render_template("account.html", title="Create teacher account", mode="teacher")

    @app.get("/courses")
    @roles("student")
    def catalog():
        term = request.args.get("q")
        keyword = (term or "").strip().casefold()
        courses = get_db().execute(
            """SELECT c.*, u.full_name AS teacher, e.student_id IS NOT NULL AS enrolled
               FROM courses c JOIN users u ON u.id = c.teacher_id
               LEFT JOIN enrollments e ON e.course_id = c.id AND e.student_id = ?
               WHERE instr(casefold(c.title), ?) > 0 OR instr(casefold(c.description), ?) > 0
               ORDER BY c.title COLLATE NOCASE, c.id""",
            (g.user["id"], keyword, keyword),
        ).fetchall()
        return render_template(
            "courses.html", title="Courses" if term is None else "Search results", courses=courses, term=term,
        )

    @app.route("/teaching", methods=["GET", "POST"])
    @roles("teacher")
    def teaching():
        db = get_db()
        if request.method == "POST":
            title = request.form.get("title", "").strip()
            description = request.form.get("description", "").strip()
            if 1 <= len(title) <= 160 and 1 <= len(description) <= 5000:
                with db:
                    course_id = db.execute(
                        "INSERT INTO courses (teacher_id, title, description) VALUES (?, ?, ?)",
                        (g.user["id"], title, description),
                    ).lastrowid
                return redirect(url_for("course", course_id=course_id))
            flash("Enter a title of up to 160 characters and a description of up to 5,000 characters.")
        courses = db.execute(
            "SELECT * FROM courses WHERE teacher_id = ? ORDER BY title COLLATE NOCASE, id",
            (g.user["id"],),
        ).fetchall()
        return render_template("courses.html", title="Courses I teach", courses=courses)

    @app.get("/courses/<dbid:course_id>")
    @roles("student", "teacher")
    def course(course_id):
        item = course_for_user(course_id)
        is_teacher = g.user["role"] == "teacher"
        is_enrolled = not is_teacher and enrolled(course_id)
        materials, submissions, students = [], [], []
        if is_teacher or is_enrolled:
            materials = get_db().execute(
                """SELECT * FROM course_files WHERE course_id = ? AND student_id IS NULL
                   ORDER BY id DESC""", (course_id,),
            ).fetchall()
            submissions = get_db().execute(
                """SELECT f.*, u.full_name, u.username FROM course_files f
                   JOIN users u ON u.id = f.student_id
                   WHERE f.course_id = ? AND (? OR f.student_id = ?) ORDER BY f.id DESC""",
                (course_id, is_teacher, g.user["id"]),
            ).fetchall()
        if is_teacher:
            students = get_db().execute(
                """SELECT u.full_name, u.email, u.username FROM enrollments e
                   JOIN users u ON u.id = e.student_id WHERE e.course_id = ?
                   ORDER BY u.full_name COLLATE NOCASE, u.id""", (course_id,),
            ).fetchall()
        return render_template(
            "course.html", title=item["title"], course=item, is_teacher=is_teacher,
            is_enrolled=is_enrolled, materials=materials, submissions=submissions,
            students=students, upload_limit=UPLOAD_LIMIT_MB,
        )

    @app.post("/courses/<dbid:course_id>/enroll")
    @roles("student")
    def enroll(course_id):
        course_for_user(course_id)
        db = get_db()
        with db:
            db.execute(
                "INSERT OR IGNORE INTO enrollments (course_id, student_id) VALUES (?, ?)",
                (course_id, g.user["id"]),
            )
        return redirect(url_for("course", course_id=course_id))

    @app.post("/courses/<dbid:course_id>/upload")
    @roles("student", "teacher")
    def upload(course_id):
        course_for_user(course_id)
        student_id = None
        if g.user["role"] == "student":
            if not enrolled(course_id):
                abort(403)
            student_id = g.user["id"]
        request.max_content_length = UPLOAD_LIMIT_MB * 1024**2
        require_csrf()
        uploaded = request.files.get("file")
        if uploaded is None or not uploaded.filename:
            flash("Choose a file to upload.")
            return redirect(url_for("course", course_id=course_id))
        basename = uploaded.filename.replace("\\", "/").rsplit("/", 1)[-1]
        original_name = "".join(char for char in basename if char.isprintable()).strip(" .")
        storage_name = uuid4().hex
        path = upload_dir / storage_name
        destination = path.open("xb")
        try:
            with destination:
                uploaded.save(destination)
            db = get_db()
            with db:
                db.execute(
                    """INSERT INTO course_files (course_id, student_id, original_name, storage_name)
                       VALUES (?, ?, ?, ?)""", (course_id, student_id, original_name[:255] or "file", storage_name),
                )
        except Exception:
            path.unlink(missing_ok=True)
            raise
        flash("File uploaded.")
        return redirect(url_for("course", course_id=course_id))

    @app.get("/files/<dbid:file_id>")
    @roles("student", "teacher")
    def download(file_id):
        item = get_db().execute("SELECT * FROM course_files WHERE id = ?", (file_id,)).fetchone()
        if item is None:
            abort(404)
        course_for_user(item["course_id"])
        if g.user["role"] == "student":
            if not enrolled(item["course_id"]) or item["student_id"] not in (None, g.user["id"]):
                abort(403)
        if not STORAGE_NAME_PATTERN.fullmatch(item["storage_name"]):
            abort(404)
        return send_from_directory(
            upload_dir, item["storage_name"], as_attachment=True,
            download_name=item["original_name"], mimetype="application/octet-stream",
        )

    @app.post("/submissions/<dbid:file_id>/grade")
    @roles("teacher")
    def grade(file_id):
        db = get_db()
        item = db.execute(
            "SELECT course_id FROM course_files WHERE id = ? AND student_id IS NOT NULL", (file_id,)
        ).fetchone()
        if item is None:
            abort(404)
        course_id = item["course_id"]
        course_for_user(course_id)
        score = request.form.get("grade", "").strip()
        feedback = request.form.get("feedback", "").strip()
        if re.fullmatch(r"[0-9]{1,3}", score) and int(score) <= 100 and 1 <= len(feedback) <= 4000:
            with db:
                db.execute("UPDATE course_files SET grade = ?, feedback = ? WHERE id = ?",
                           (int(score), feedback, file_id))
            flash("Grade and feedback saved.")
        else:
            flash("Enter a whole-number grade from 0 to 100 and feedback of up to 4,000 characters.")
        return redirect(url_for("course", course_id=course_id))

    with app.app_context():
        initialize()
    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", debug=False)
