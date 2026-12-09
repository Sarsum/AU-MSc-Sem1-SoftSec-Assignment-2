import hmac
import os
import secrets
import sqlite3
import uuid
from functools import wraps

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
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from db import close_db, get_db, init_db


BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _load_or_create_secret_key(instance_dir):
    """Return SECRET_KEY from environment or a persisted local key file."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key

    os.makedirs(instance_dir, exist_ok=True)
    key_path = os.path.join(instance_dir, ".secret_key")
    if os.path.exists(key_path):
        with open(key_path, "r", encoding="utf-8") as fh:
            stored = fh.read().strip()
            if stored:
                return stored

    generated = secrets.token_hex(32)
    with open(key_path, "w", encoding="utf-8") as fh:
        fh.write(generated)
    return generated


def _escape_like(term):
    """Escape SQLite LIKE wildcards so search matches literally."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _sanitize_original_filename(filename):
    """Extract a clean basename without directory components."""
    cleaned = filename.replace("\\", "/").split("/")[-1].strip()
    return cleaned or "file"


def _save_uploaded_file(file_storage, target_dir):
    """Save an uploaded FileStorage to target_dir with a unique disk name."""
    original_filename = _sanitize_original_filename(file_storage.filename or "")
    safe_part = secure_filename(original_filename)
    stored_filename = (
        f"{uuid.uuid4().hex}_{safe_part}" if safe_part else uuid.uuid4().hex
    )

    os.makedirs(target_dir, exist_ok=True)
    dest_path = os.path.join(target_dir, stored_filename)
    file_storage.save(dest_path)
    file_size = os.path.getsize(dest_path)
    return original_filename, stored_filename, file_size


def _get_csrf_token():
    """Return the per-session CSRF token, creating one if absent."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def login_required(view):
    """Ensure the request has an authenticated user."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def role_required(*roles):
    """Ensure the authenticated user has one of the allowed roles."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                flash("Please log in to continue.", "error")
                return redirect(url_for("login"))
            if g.user["role"] not in roles:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def create_app(test_config=None):
    """Application factory configuring Flask, SQLite, uploads, and routes."""
    app = Flask(__name__, instance_relative_config=True)

    instance_dir = os.path.join(BASE_DIR, "instance")
    uploads_dir = os.path.join(BASE_DIR, "uploads")

    app.config.from_mapping(
        SECRET_KEY=_load_or_create_secret_key(instance_dir),
        DATABASE=os.path.join(instance_dir, "portal.db"),
        MATERIAL_UPLOAD_DIR=os.path.join(uploads_dir, "materials"),
        SUBMISSION_UPLOAD_DIR=os.path.join(uploads_dir, "submissions"),
        MAX_CONTENT_LENGTH=16 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        DEFAULT_ADMIN_FULL_NAME="System Administrator",
        DEFAULT_ADMIN_EMAIL="admin@university.edu",
        DEFAULT_ADMIN_USERNAME=os.environ.get("ADMIN_USERNAME", "admin"),
        DEFAULT_ADMIN_PASSWORD=os.environ.get("ADMIN_PASSWORD", "admin123"),
    )

    if test_config is not None:
        app.config.update(test_config)

    os.makedirs(app.config["MATERIAL_UPLOAD_DIR"], exist_ok=True)
    os.makedirs(app.config["SUBMISSION_UPLOAD_DIR"], exist_ok=True)

    init_db(app)
    app.teardown_appcontext(close_db)

    @app.context_processor
    def inject_globals():
        return {
            "current_user": g.user,
            "csrf_token": _get_csrf_token,
        }

    @app.before_request
    def load_logged_in_user_and_check_csrf():
        user_id = session.get("user_id")
        if user_id is None:
            g.user = None
        else:
            db = get_db()
            g.user = db.execute(
                "SELECT id, full_name, email, username, role, created_at FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if g.user is None:
                session.clear()

        if request.method == "POST":
            session_token = session.get("csrf_token")
            form_token = request.form.get("csrf_token", "")
            if (
                not session_token
                or not form_token
                or not hmac.compare_digest(session_token, form_token)
            ):
                abort(400, description="Invalid or missing CSRF token.")

    def _dashboard_url_for_role(role):
        if role == "administrator":
            return url_for("admin_dashboard")
        if role == "teacher":
            return url_for("teacher_dashboard")
        return url_for("student_dashboard")

    # ------------------------------------------------------------------
    # Authentication routes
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

            if not username or not password:
                flash("Username and password are required.", "error")
                return render_template("login.html", username=username), 400

            db = get_db()
            user = db.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()

            if user is None or not check_password_hash(user["password_hash"], password):
                flash("Invalid username or password.", "error")
                return render_template("login.html", username=username), 401

            csrf_token = session.get("csrf_token")
            session.clear()
            if csrf_token:
                session["csrf_token"] = csrf_token
            session["user_id"] = user["id"]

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

            if not full_name or not email or not username or not password:
                flash("All fields are required.", "error")
                return render_template("register.html", form_data=form_data), 400

            if "@" not in email or "." not in email.split("@")[-1]:
                flash("Please enter a valid email address.", "error")
                return render_template("register.html", form_data=form_data), 400

            db = get_db()
            try:
                db.execute(
                    """
                    INSERT INTO users (full_name, email, username, password_hash, role)
                    VALUES (?, ?, ?, ?, 'student')
                    """,
                    (full_name, email, username, generate_password_hash(password)),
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
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------
    # Administrator routes
    # ------------------------------------------------------------------
    @app.route("/admin")
    @role_required("administrator")
    def admin_dashboard():
        db = get_db()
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

        if not full_name or not email or not username or not password:
            flash("All fields are required to create a teacher account.", "error")
            db = get_db()
            teachers = db.execute(
                "SELECT id, full_name, email, username, created_at FROM users WHERE role = 'teacher' ORDER BY created_at DESC, id DESC"
            ).fetchall()
            counts = db.execute(
                """
                SELECT
                    (SELECT COUNT(*) FROM users WHERE role = 'teacher') AS teacher_count,
                    (SELECT COUNT(*) FROM users WHERE role = 'student') AS student_count,
                    (SELECT COUNT(*) FROM courses) AS course_count
                """
            ).fetchone()
            return (
                render_template(
                    "admin/dashboard.html",
                    teachers=teachers,
                    counts=counts,
                    form_data=form_data,
                ),
                400,
            )

        if "@" not in email or "." not in email.split("@")[-1]:
            flash("Please enter a valid email address.", "error")
            return redirect(url_for("admin_dashboard"))

        db = get_db()
        try:
            db.execute(
                """
                INSERT INTO users (full_name, email, username, password_hash, role)
                VALUES (?, ?, ?, ?, 'teacher')
                """,
                (full_name, email, username, generate_password_hash(password)),
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash("Username or email is already registered.", "error")
            return redirect(url_for("admin_dashboard"))

        flash(f"Teacher account '{username}' created.", "success")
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
        db = get_db()
        courses = db.execute(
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
            (g.user["id"],),
        ).fetchall()
        return render_template("student/courses.html", courses=courses)

    @app.route("/courses/search")
    @role_required("student")
    def search_courses():
        query = request.args.get("q", "").strip()
        db = get_db()

        if query:
            pattern = f"%{_escape_like(query)}%"
            courses = db.execute(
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
                (g.user["id"], pattern, pattern),
            ).fetchall()
        else:
            courses = db.execute(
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
                (g.user["id"],),
            ).fetchall()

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
        db = get_db()
        courses = db.execute(
            """
            SELECT c.id, c.title, c.description, c.created_at,
                   (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id) AS student_count,
                   (SELECT COUNT(*) FROM materials m WHERE m.course_id = c.id) AS material_count,
                   (SELECT COUNT(*) FROM submissions s WHERE s.course_id = c.id) AS submission_count
            FROM courses c
            WHERE c.teacher_id = ?
            ORDER BY c.created_at DESC, c.id DESC
            """,
            (g.user["id"],),
        ).fetchall()
        return render_template("teacher/dashboard.html", courses=courses, form_data={})

    @app.route("/teacher/courses", methods=["POST"])
    @role_required("teacher")
    def teacher_create_course():
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()

        if not title or not description:
            flash("Course title and description are required.", "error")
            db = get_db()
            courses = db.execute(
                """
                SELECT c.id, c.title, c.description, c.created_at,
                       (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id) AS student_count,
                       (SELECT COUNT(*) FROM materials m WHERE m.course_id = c.id) AS material_count,
                       (SELECT COUNT(*) FROM submissions s WHERE s.course_id = c.id) AS submission_count
                FROM courses c
                WHERE c.teacher_id = ?
                ORDER BY c.created_at DESC, c.id DESC
                """,
                (g.user["id"],),
            ).fetchall()
            return (
                render_template(
                    "teacher/dashboard.html",
                    courses=courses,
                    form_data={"title": title, "description": description},
                ),
                400,
            )

        db = get_db()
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

        try:
            grade = int(grade_raw)
        except ValueError:
            flash("Grade must be an integer between 0 and 100.", "error")
            return redirect(
                url_for("teacher_course_detail", course_id=submission["course_id"])
            )

        if grade < 0 or grade > 100:
            flash("Grade must be between 0 and 100.", "error")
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

        file_path = os.path.join(
            app.config["MATERIAL_UPLOAD_DIR"], material["stored_filename"]
        )
        if not os.path.isfile(file_path):
            abort(404)

        return send_from_directory(
            app.config["MATERIAL_UPLOAD_DIR"],
            material["stored_filename"],
            as_attachment=True,
            download_name=material["original_filename"],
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

        file_path = os.path.join(
            app.config["SUBMISSION_UPLOAD_DIR"], submission["stored_filename"]
        )
        if not os.path.isfile(file_path):
            abort(404)

        return send_from_directory(
            app.config["SUBMISSION_UPLOAD_DIR"],
            submission["stored_filename"],
            as_attachment=True,
            download_name=submission["original_filename"],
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

    return app


app = create_app()


if __name__ == "__main__":
    app.run(debug=False)
