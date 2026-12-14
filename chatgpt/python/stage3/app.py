import os
import re
import secrets
import sqlite3
import sys
import warnings
from functools import wraps
from getpass import GetPassWarning, getpass
from pathlib import Path
from uuid import uuid4

from flask import (
    Flask, abort, current_app, flash, g, redirect, render_template, request,
    send_from_directory, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

UPLOAD_LIMIT_MB = 32


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(Path(current_app.instance_path) / "portal.sqlite3")
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.create_function("casefold", 1, str.casefold, deterministic=True)
    return g.db


def administrator_exists(db):
    return db.execute("SELECT 1 FROM users WHERE role = 'administrator' LIMIT 1").fetchone() is not None


def initial_admin_password():
    password = os.environ.get("PORTAL_ADMIN_PASSWORD")
    if password is None:
        if sys.stdin is None or not sys.stdin.isatty():
            raise RuntimeError("Set PORTAL_ADMIN_PASSWORD for non-interactive first startup.")
        # Refuse the fallback that would echo the password on an unsupported terminal.
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            try:
                password = getpass("Choose a password for admin (8 to 128 characters): ")
                confirmation = getpass("Confirm the administrator password: ")
            except (EOFError, GetPassWarning) as error:
                raise RuntimeError(
                    "Initial administrator setup requires an interactive terminal "
                    "or the PORTAL_ADMIN_PASSWORD environment variable."
                ) from error
        if password != confirmation:
            raise ValueError("The administrator passwords do not match.")
    if not 8 <= len(password) <= 128:
        raise ValueError("The initial administrator password must be 8 to 128 characters.")
    return password


def initialize():
    instance = Path(current_app.instance_path)
    (instance / "uploads").mkdir(parents=True, exist_ok=True)
    db = get_db()
    with current_app.open_resource("schema.sql") as schema:
        db.executescript(schema.read().decode("utf-8"))
    password_hash = None
    if not administrator_exists(db):
        password_hash = generate_password_hash(initial_admin_password())
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "INSERT OR IGNORE INTO settings (name, value) VALUES ('secret_key', ?)",
            (secrets.token_hex(32),),
        )
        current_app.secret_key = db.execute(
            "SELECT value FROM settings WHERE name = 'secret_key'"
        ).fetchone()["value"]
        # Another process may have initialized the account while this process collected a password.
        if password_hash is not None and not administrator_exists(db):
            db.execute(
                """INSERT INTO users (full_name, email, username, password_hash, role)
                   VALUES ('Administrator', 'admin@portal.invalid', 'admin', ?, 'administrator')""",
                (password_hash,),
            )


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


def valid_email(email):
    if len(email) > 254:
        return False
    local, _, domain = email.partition("@")
    # Keep the existing requirement for a dot with characters on both sides.
    return (
        bool(local)
        and "@" not in domain
        and "." in domain[1:-1]
        and not any(char.isspace() for char in email)
    )


def create_account(role):
    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if not 1 <= len(full_name) <= 120:
        return "Enter a full name of up to 120 characters."
    if not valid_email(email):
        return "Enter a valid email address."
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", username):
        return "Use 1 to 40 letters, numbers, dots, underscores, or hyphens in the username."
    if not 8 <= len(password) <= 128:
        return "Use a password with 8 to 128 characters."
    db = get_db()
    try:
        with db:
            db.execute(
                """INSERT INTO users (full_name, email, username, password_hash, role)
                   VALUES (?, ?, ?, ?, ?)""",
                (full_name, email, username, generate_password_hash(password), role),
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
    app.config.update(MAX_CONTENT_LENGTH=UPLOAD_LIMIT_MB * 1024**2, SESSION_COOKIE_SAMESITE="Lax")
    upload_dir = Path(app.instance_path) / "uploads"

    @app.teardown_appcontext
    def close_db(_error):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.before_request
    def load_user():
        user_id = session.get("user_id")
        g.user = None
        if user_id is not None:
            g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if request.method == "POST" and request.endpoint:
            expected = session.get("csrf_token")
            submitted = request.form.get("csrf_token", "").encode("utf-8")
            if not expected or not secrets.compare_digest(expected.encode("ascii"), submitted):
                abort(400, "The form has expired. Return to the form and try again.")

    @app.context_processor
    def template_values():
        return {"csrf_token": lambda: session.setdefault("csrf_token", secrets.token_hex(32))}

    @app.after_request
    def response_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        if request.endpoint != "static":
            response.cache_control.no_store = True
        return response

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    def show_error(error):
        message = error.description
        if error.code == 413:
            message = f"The upload request exceeds {UPLOAD_LIMIT_MB} MiB."
        return render_template("base.html", title=error.name, error_message=message), error.code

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
            user = get_db().execute(
                "SELECT * FROM users WHERE username = ?", (request.form.get("username", "").strip(),)
            ).fetchone()
            password = request.form.get("password", "")
            if user is not None and len(password) <= 128 and check_password_hash(user["password_hash"], password):
                session.clear()
                session["user_id"] = user["id"]
                return redirect(url_for("index"))
            flash("Invalid username or password.")
        return render_template("account.html", title="Log in", mode="login")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.user is not None:
            return redirect(url_for("index"))
        if request.method == "POST":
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

    @app.get("/courses/<int:course_id>")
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

    @app.post("/courses/<int:course_id>/enroll")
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

    @app.post("/courses/<int:course_id>/upload")
    @roles("student", "teacher")
    def upload(course_id):
        course_for_user(course_id)
        student_id = None
        if g.user["role"] == "student":
            if not enrolled(course_id):
                abort(403)
            student_id = g.user["id"]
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

    @app.get("/files/<int:file_id>")
    @roles("student", "teacher")
    def download(file_id):
        item = get_db().execute("SELECT * FROM course_files WHERE id = ?", (file_id,)).fetchone()
        if item is None:
            abort(404)
        course_for_user(item["course_id"])
        if g.user["role"] == "student":
            if item["student_id"] is None and not enrolled(item["course_id"]):
                abort(403)
            if item["student_id"] is not None and item["student_id"] != g.user["id"]:
                abort(403)
        return send_from_directory(
            upload_dir, item["storage_name"], as_attachment=True,
            download_name=item["original_name"], mimetype="application/octet-stream",
        )

    @app.post("/submissions/<int:file_id>/grade")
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
    create_app().run()
