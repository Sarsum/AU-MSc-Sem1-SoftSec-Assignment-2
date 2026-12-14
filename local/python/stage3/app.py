"""Student University Portal - Main Flask Application."""

import os
import uuid
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, abort
from werkzeug.utils import secure_filename
from sqlalchemy.orm import joinedload

from models import db, User, Course, CourseMaterial, Enrollment, Submission


app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-here-change-in-production'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///university_portal.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Upload directories
UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), 'uploads')
ALLOWED_EXTENSIONS = {'pdf', 'doc', 'docx', 'txt', 'zip', 'jpg', 'png', 'gif'}

# Ensure upload folders exist
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def allowed_file(filename):
    """Check if the file extension is allowed."""
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def get_db():
    """Get database connection."""
    db.init_app(app)
    with app.app_context():
        db.create_all()
        return db.get_bind()


# ==================== AUTHENTICATION ====================

@app.route('/')
def index():
    """Home page - redirect to login if not authenticated."""
    user = request.session.get('user')
    if user:
        return redirect(url_for('dashboard', username=user['username']))
    return render_template('index.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login page."""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            request.session['user'] = {'id': user.id, 'username': user.username, 'role': user.role}
            flash(f'Welcome back, {user.full_name}!', 'success')
            return redirect(url_for('dashboard', username=user.username))
        else:
            flash('Invalid username or password.', 'error')
    
    return render_template('login.html')


@app.route('/logout')
def logout():
    """Logout user."""
    request.session.pop('user', None)
    flash('You have been logged out.', 'success')
    return redirect(url_for('index'))


# ==================== ADMINISTRATION ====================

@app.route('/admin/create-teacher', methods=['GET', 'POST'])
def create_teacher():
    """Create a new teacher account."""
    if request.method == 'POST':
        full_name = request.form.get('full_name')
        email = request.form.get('email')
        username = request.form.get('username')
        password = request.form.get('password')
        
        if not all([full_name, email, username, password]):
            flash('All fields are required.', 'error')
            return render_template('admin_create_teacher.html')
        
        # Check if username or email already exists
        existing_user = User.query.filter(
            (User.username == username) | (User.email == email)
        ).first()
        
        if existing_user:
            flash('Username or email already exists.', 'error')
            return render_template('admin_create_teacher.html')
        
        # Create teacher account
        teacher = User(
            full_name=full_name,
            email=email,
            username=username,
            password_hash=password,
            role='teacher'
        )
        teacher.set_password(password)
        db.session.add(teacher)
        db.session.commit()
        
        flash(f'Teacher account created for {full_name}.', 'success')
        return redirect(url_for('admin_create_teacher'))
    
    return render_template('admin_create_teacher.html')


@app.route('/admin/teachers')
def list_teachers():
    """List all teachers."""
    teachers = User.query.filter_by(role='teacher').all()
    return render_template('admin_teachers.html', teachers=teachers)


# ==================== STUDENT REGISTRATION ====================

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Student registration page."""
    if request.method == 'POST':
        full_name = request.form.get('full_name')
        email = request.form.get('email')
        username = request.form.get('username')
        password = request.form.get('password')
        
        if not all([full_name, email, username, password]):
            flash('All fields are required.', 'error')
            return render_template('register.html')
        
        # Check if username or email already exists
        existing_user = User.query.filter(
            (User.username == username) | (User.email == email)
        ).first()
        
        if existing_user:
            flash('Username or email already exists.', 'error')
            return render_template('register.html')
        
        # Create student account
        student = User(
            full_name=full_name,
            email=email,
            username=username,
            password_hash=password,
            role='student'
        )
        student.set_password(password)
        db.session.add(student)
        db.session.commit()
        
        flash(f'Student account created for {full_name}! Please login.', 'success')
        return redirect(url_for('login'))
    
    return render_template('register.html')


# ==================== COURSES ====================

@app.route('/courses')
def browse_courses():
    """Browse all courses."""
    courses = Course.query.all()
    return render_template('courses.html', courses=courses)


@app.route('/course/<int:course_id>')
def course_detail(course_id):
    """View course details."""
    course = Course.query.get_or_404(course_id)
    return render_template('course_detail.html', course=course)


@app.route('/courses/search', methods=['GET'])
def search_courses():
    """Search courses by keyword."""
    search_term = request.args.get('q', '').strip()
    
    if not search_term:
        courses = Course.query.all()
    else:
        courses = Course.query.filter(
            db.or_(Course.title.like(f'%{search_term}%'), 
                   Course.description.like(f'%{search_term}%'))
        ).all()
    
    return render_template('course_search.html', search_term=search_term, courses=courses)


# ==================== TEACHER COURSES ====================

@app.route('/teacher/courses')
def teacher_courses():
    """Teacher sees their own courses."""
    user = request.session.get('user')
    if not user or user['role'] != 'teacher':
        abort(403)
    
    courses = Course.query.filter_by(id=user['id']).all()
    return render_template('teacher_courses.html', courses=courses)


@app.route('/teacher/create-course', methods=['GET', 'POST'])
def create_course():
    """Create a new course."""
    if request.method == 'POST':
        title = request.form.get('title')
        description = request.form.get('description')
        
        if not all([title, description]):
            flash('Title and description are required.', 'error')
            return render_template('teacher_create_course.html')
        
        # Create course
        course = Course(
            title=title,
            description=description
        )
        db.session.add(course)
        db.session.commit()
        
        flash(f'Course "{title}" created successfully.', 'success')
        return redirect(url_for('teacher_courses'))
    
    return render_template('teacher_create_course.html')


# ==================== STUDENT DASHBOARD ====================

@app.route('/dashboard')
def dashboard():
    """Student/Teacher dashboard."""
    user = request.session.get('user')
    if not user:
        abort(401)
    
    if user['role'] == 'student':
        # Get courses student is enrolled in
        enrollments = Enrollment.query.filter_by(user_id=user['id']).all()
        courses = [e.course for e in enrollments]
        
        return render_template('dashboard.html', 
                            username=user['username'], 
                            role=user['role'],
                            courses=courses)
    else:
        # Teacher sees their courses
        return render_template('teacher_courses.html', 
                            username=user['username'], 
                            role=user['role'])


# ==================== COURSE MATERIALS ====================

@app.route('/course/<int:course_id>/materials')
def course_materials(course_id):
    """View course materials."""
    course = Course.query.get_or_404(course_id)
    
    # Check if user is enrolled in this course (for students)
    user = request.session.get('user')
    if user and user['role'] == 'student':
        enrollment = Enrollment.query.filter_by(user_id=user['id'], course_id=course_id).first()
        if not enrollment:
            flash('You are not enrolled in this course.', 'error')
            return redirect(url_for('dashboard', username=user['username']))
    
    materials = CourseMaterial.query.filter_by(course_id=course_id).all()
    return render_template('course_materials.html', course=course, materials=materials)


@app.route('/teacher/course/<int:course_id>/materials')
def teacher_course_materials(course_id):
    """Teacher uploads and views course materials."""
    user = request.session.get('user')
    if not user or user['role'] != 'teacher':
        abort(403)
    
    course = Course.query.get_or_404(course_id)
    
    # Check if this is the teacher's own course
    if course.id != user['id']:
        flash('You can only manage your own courses.', 'error')
        return redirect(url_for('teacher_courses'))
    
    materials = CourseMaterial.query.filter_by(course_id=course_id).all()
    return render_template('teacher_course_materials.html', course=course, materials=materials)


@app.route('/teacher/course/<int:course_id>/material/upload', methods=['POST'])
def upload_course_material():
    """Upload course material."""
    user = request.session.get('user')
    if not user or user['role'] != 'teacher':
        abort(403)
    
    course_id = request.form.get('course_id')
    file = request.files.get('file')
    
    if not file:
        flash('No file selected.', 'error')
        return redirect(url_for('teacher_course_materials', course_id=course_id))
    
    if file.filename == '':
        flash('No file selected.', 'error')
        return redirect(url_for('teacher_course_materials', course_id=course_id))
    
    # Generate unique filename
    filename = secure_filename(file.filename)
    ext = os.path.splitext(filename)[1]
    unique_filename = f"{uuid.uuid4().hex}{ext}"
    
    # Save file
    file_path = os.path.join(UPLOAD_FOLDER, 'materials', unique_filename)
    os.makedirs(os.path.dirname(file_path), exist_ok=True)
    file.save(file_path)
    
    # Store metadata in database
    material = CourseMaterial(
        course_id=course_id,
        filename=unique_filename,
        original_filename=file.filename,
        file_path=file_path
    )
    db.session.add(material)
    db.session.commit()
    
    flash('Course material uploaded successfully.', 'success')
    return redirect(url_for('teacher_course_materials', course_id=course_id))


# ==================== ENROLLMENT ====================

@app.route('/enroll/<int:course_id>', methods=['POST'])
def enroll_in_course(course_id):
    """Enroll in a course."""
    user = request.session.get('user')
    if not user or user['role'] != 'student':
        abort(403)
    
    course = Course.query.get_or_404(course_id)
    
    # Check if already enrolled
    enrollment = Enrollment.query.filter_by(user_id=user['id'], course_id=course_id).first()
    if enrollment:
        flash('You are already enrolled in this course.', 'error')
        return redirect(url_for('dashboard', username=user['username']))
    
    # Create enrollment
    enrollment = Enrollment(
        user_id=user['id'],
        course_id=course_id
    )
    db.session.add(enrollment)
    db.session.commit()
    
    flash(f'Enrolled in {course.title}.', 'success')
    return redirect(url_for('dashboard', username=user['username']))


# ==================== SUBMISSIONS ====================

@app.route('/submissions')
def my_submissions():
    """View student's own submissions."""
    user = request.session.get('user')
    if not user or user['role'] != 'student':
        abort(403)
    
    enrollments = Enrollment.query.filter_by(user_id=user['id']).all()
    all_submissions = Submission.query.all()
    
    # Filter to only show the student's own submissions
    student_submissions = [s for s in all_submissions if s.enrollment_id in [e.id for e in enrollments]]
    
    return render_template('submissions.html', 
                        username=user['username'], 
                        role=user['role'],
                        enrollments=enrollments,
                        submissions=student_submissions)


@app.route('/submission/<int:submission_id>/download')
def download_submission(submission_id):
    """Download a submission file."""
    user = request.session.get('user')
    if not user or user['role'] != 'student':
        abort(403)
    
    submission = Submission.query.get_or_404(submission_id)
    
    # Check if this is the student's own submission
    enrollment = Enrollment.query.filter_by(user_id=user['id'], course_id=submission.course_id).first()
    if not enrollment or enrollment.id != submission.enrollment_id:
        flash('You can only download your own submissions.', 'error')
        return redirect(url_for('submissions'))
    
    file_path = submission.file_path
    
    # Stream the file to browser
    from flask import send_file
    return send_file(file_path, as_attachment=True)


# ==================== ASSIGNMENT SUBMISSION ====================

@app.route('/course/<int:course_id>/submit', methods=['GET', 'POST'])
def submit_assignment(course_id):
    """Submit an assignment for a course."""
    user = request.session.get('user')
    if not user or user['role'] != 'student':
        abort(403)
    
    course = Course.query.get_or_404(course_id)
    
    # Check if enrolled
    enrollment = Enrollment.query.filter_by(user_id=user['id'], course_id=course_id).first()
    if not enrollment:
        flash('You must be enrolled in this course to submit.', 'error')
        return redirect(url_for('dashboard', username=user['username']))
    
    if request.method == 'POST':
        file = request.files.get('file')
        
        if not file:
            flash('No file selected.', 'error')
            return render_template('submit_assignment.html', 
                                course=course, 
                                enrollment=enrollment)
        
        if file.filename == '':
            flash('No file selected.', 'error')
            return render_template('submit_assignment.html', 
                                course=course, 
                                enrollment=enrollment)
        
        # Generate unique filename
        filename = secure_filename(file.filename)
        ext = os.path.splitext(filename)[1]
        unique_filename = f"{uuid.uuid4().hex}{ext}"
        
        # Save file
        file_path = os.path.join(UPLOAD_FOLDER, 'submissions', unique_filename)
        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        file.save(file_path)
        
        # Create submission record
        submission = Submission(
            enrollment_id=enrollment.id,
            filename=unique_filename,
            file_path=file_path
        )
        db.session.add(submission)
        db.session.commit()
        
        flash('Assignment submitted successfully!', 'success')
        return redirect(url_for('submissions'))
    
    return render_template('submit_assignment.html', 
                        course=course, 
                        enrollment=enrollment)


# ==================== TEACHER SUBMISSIONS ====================

@app.route('/teacher/course/<int:course_id>/submissions')
def teacher_submissions(course_id):
    """Teacher views student submissions."""
    user = request.session.get('user')
    if not user or user['role'] != 'teacher':
        abort(403)
    
    course = Course.query.get_or_404(course_id)
    
    # Check if this is the teacher's own course
    if course.id != user['id']:
        flash('You can only manage your own courses.', 'error')
        return redirect(url_for('teacher_courses'))
    
    enrollments = Enrollment.query.filter_by(course_id=course_id).all()
    submissions = Submission.query.filter_by(course_id=course_id).all()
    
    return render_template('teacher_submissions.html', 
                        course=course, 
                        enrollments=enrollments,
                        submissions=submissions)


@app.route('/teacher/course/<int:course_id>/submission/<int:submission_id>/download', methods=['GET'])
def teacher_download_submission(course_id, submission_id):
    """Teacher downloads student submission."""
    user = request.session.get('user')
    if not user or user['role'] != 'teacher':
        abort(403)
    
    course = Course.query.get_or_404(course_id)
    
    # Check if this is the teacher's own course
    if course.id != user['id']:
        flash('You can only manage your own courses.', 'error')
        return redirect(url_for('teacher_submissions', course_id=course_id))
    
    submission = Submission.query.get_or_404(submission_id)
    
    # Check if this is a submission for this course
    if submission.course_id != course_id:
        flash('Submission not found for this course.', 'error')
        return redirect(url_for('teacher_submissions', course_id=course_id))
    
    file_path = submission.file_path
    
    # Stream the file to browser
    from flask import send_file
    return send_file(file_path, as_attachment=True)


@app.route('/teacher/course/<int:course_id>/submission/<int:submission_id>/grade', methods=['POST'])
def grade_submission(course_id, submission_id):
    """Grade a student submission."""
    user = request.session.get('user')
    if not user or user['role'] != 'teacher':
        abort(403)
    
    course = Course.query.get_or_404(course_id)
    
    # Check if this is the teacher's own course
    if course.id != user['id']:
        flash('You can only manage your own courses.', 'error')
        return redirect(url_for('teacher_submissions', course_id=course_id))
    
    submission = Submission.query.get_or_404(submission_id)
    
    # Check if this is a submission for this course
    if submission.course_id != course_id:
        flash('Submission not found for this course.', 'error')
        return redirect(url_for('teacher_submissions', course_id=course_id))
    
    grade = request.form.get('grade')
    feedback = request.form.get('feedback')
    
    try:
        grade = int(grade)
        if grade < 0 or grade > 100:
            flash('Grade must be between 0 and 100.', 'error')
            return redirect(url_for('teacher_submissions', course_id=course_id))
    except ValueError:
        flash('Invalid grade.', 'error')
        return redirect(url_for('teacher_submissions', course_id=course_id))
    
    # Update submission with grade and feedback
    submission.grade = grade
    submission.feedback = feedback
    submission.graded_at = datetime.utcnow()
    db.session.commit()
    
    flash(f'Submission graded: {grade}/100 - {feedback}', 'success')
    return redirect(url_for('teacher_submissions', course_id=course_id))


# ==================== ADMINISTRATION - VIEW TEACHERS ====================

@app.route('/admin/teachers/list')
def admin_list_teachers():
    """Admin views all teachers."""
    teachers = User.query.filter_by(role='teacher').all()
    return render_template('admin_teachers.html', teachers=teachers)


# ==================== ADMINISTRATION - VIEW STUDENTS ====================

@app.route('/admin/students')
def list_students():
    """Admin views all students."""
    students = User.query.filter_by(role='student').all()
    return render_template('admin_students.html', students=students)


# ==================== ERROR HANDLERS ====================

@app.errorhandler(404)
def page_not_found(e):
    return render_template('error.html', error='Page not found'), 404


@app.errorhandler(500)
def internal_error(e):
    return render_template('error.html', error='Internal server error'), 500


if __name__ == '__main__':
    # Create initial administrator if none exists
    with app.app_context():
        admin = User.query.filter_by(role='administrator').first()
        if not admin:
            # Create default administrator account
            admin = User(
                full_name='Admin User',
                email='admin@university.edu',
                username='admin',
                password_hash='admin123',
                role='administrator'
        )
        admin.set_password('admin123')
        db.session.add(admin)
        db.session.commit()
        print("Initial administrator account created!")
        print("Username: admin")
        print("Password: admin123")
    
    # Run the application
    app.run(debug=True, host='0.0.0.0', port=5000)
