const express = require('express');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const { Database } = require('better-sqlite3');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

// Initialize Express app
const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());
app.use(express.static('public'));

// Setup EJS views with layout
app.set('view engine', 'ejs');
app.set('views', './views');
app.use(express.layout('./views/layout.ejs'));

// Initialize database
const db = new Database('./database.db');
db.pragma('journal_mode = WAL');

// Read schema and create tables if needed
const fs = require('fs');
const schema = fs.readFileSync('./schema.sql', 'utf8');
db.exec(schema);

// Configure multer for file uploads
const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir, { recursive: true });
}

const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        let uploadPath;
        if (req.session.role === 'teacher') {
            const courseId = req.body.course_id || req.query.course_id;
            uploadPath = path.join(uploadDir, `materials/${courseId}`);
            fs.mkdirSync(uploadPath, { recursive: true });
        } else if (req.session.role === 'student') {
            const courseId = req.body.course_id || req.query.course_id;
            uploadPath = path.join(uploadDir, `submissions/${courseId}`);
            fs.mkdirSync(uploadPath, { recursive: true });
        }
        cb(null, uploadPath);
    },
    filename: (req, file, cb) => {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, uniqueSuffix + path.extname(file.originalname));
    }
};

const upload = multer({ storage: storage });

// Session management
function generateSessionId() {
    return 'session_' + Date.now();
}

function setSession(req, res, session) {
    const sessionId = generateSessionId();
    res.cookie('sessionId', sessionId);
    req.session = session;
}

function getSession(req) {
    let session = {};
    if (req.cookies.sessionId) {
        try {
            session = JSON.parse(fs.readFileSync(`./sessions/${req.cookies.sessionId}`, 'utf8'));
        } catch (e) {
            return null;
        }
    }
    return session;
}

function destroySession(req, res) {
    if (req.cookies.sessionId) {
        try {
            fs.unlinkSync(`./sessions/${req.cookies.sessionId}`);
        } catch (e) {}
    }
    res.clearCookie('sessionId');
    req.session = {};
}

// Helper to check if user is logged in
function isLoggedIn(req) {
    const session = getSession(req);
    return session && session.user;
}

// Helper to get current user from session
function getCurrentUser(req) {
    const session = getSession(req);
    return session ? session.user : null;
}

// Routes - Landing Page
app.get('/', (req, res) => {
    if (isLoggedIn(req)) {
        res.redirect('/dashboard');
    } else {
        res.render('index', { title: 'Student University Portal' });
    }
});

// Routes - Login
app.get('/login', (req, res) => {
    const session = getSession(req);
    if (session && session.user) {
        return res.redirect('/dashboard');
    }
    res.render('login', { title: 'Login' });
});

app.post('/login', async (req, res) => {
    const username = req.body.username;
    const password = req.body.password;
    
    const user = db.prepare('SELECT * FROM users WHERE username = ?');
    const userData = user.get(username);
    
    if (!userData) {
        return res.render('login', { title: 'Login', error: 'Invalid username or password' });
    }
    
    const isPasswordValid = await bcrypt.compare(password, userData.password_hash);
    if (!isPasswordValid) {
        return res.render('login', { title: 'Login', error: 'Invalid username or password' });
    }
    
    const sessionData = {
        sessionId: generateSessionId(),
        user: userData
    };
    
    try {
        fs.writeFileSync(`./sessions/${sessionData.sessionId}`, JSON.stringify(sessionData));
        setSession(req, res, sessionData);
        res.redirect('/dashboard');
    } catch (e) {
        destroySession(req, res);
        res.render('login', { title: 'Login', error: 'Login failed' });
    }
});

// Routes - Register (Students only)
app.get('/register', (req, res) => {
    const session = getSession(req);
    if (session && session.user) {
        return res.redirect('/dashboard');
    }
    res.render('register', { title: 'Register' });
});

app.post('/register', async (req, res) => {
    const username = req.body.username;
    const email = req.body.email;
    const password = req.body.password;
    const fullName = req.body.full_name;
    
    // Check if username or email already exists
    const existingUser = db.prepare('SELECT * FROM users WHERE username = ? OR email = ?').get(username, email);
    if (existingUser) {
        return res.render('register', { title: 'Register', error: 'Username or email already exists' });
    }
    
    // Hash password
    const passwordHash = await bcrypt.hash(password, 10);
    
    // Insert new user
    const stmt = db.prepare('INSERT INTO users (username, email, password_hash, full_name, role) VALUES (?, ?, ?, ?, ?)');
    stmt.run(username, email, passwordHash, fullName, 'student');
    
    res.redirect('/login');
});

// Routes - Dashboard
app.get('/dashboard', (req, res) => {
    const user = getCurrentUser(req);
    if (!user) {
        return res.redirect('/login');
    }
    
    let courses;
    let enrolledCourses;
    let mySubmissions;
    
    if (user.role === 'student') {
        // Get all courses
        courses = db.prepare('SELECT * FROM courses').all();
        
        // Get enrolled courses
        enrolledCourses = db.prepare(`
            SELECT c.* FROM courses c
            JOIN submissions s ON c.id = s.course_id
            WHERE s.student_id = ?
        `).get(user.id);
        
        // Get my submissions
        mySubmissions = db.prepare(`
            SELECT s.*, c.title, c.description, u.full_name as student_name
            FROM submissions s
            JOIN courses c ON s.course_id = c.id
            JOIN users u ON s.student_id = u.id
            WHERE s.student_id = ?
        `).all(user.id);
    } else if (user.role === 'teacher') {
        // Get courses taught by this teacher
        courses = db.prepare(`
            SELECT c.*, u.full_name as teacher_name
            FROM courses c
            JOIN users u ON c.teacher_id = u.id
            WHERE c.teacher_id = ?
        `).get(user.id);
        
        // Get students enrolled in courses taught by this teacher
        enrolledCourses = db.prepare(`
            SELECT DISTINCT s.student_id, u.full_name as student_name
            FROM submissions s
            JOIN users u ON s.student_id = u.id
            JOIN courses c ON s.course_id = c.id
            WHERE c.teacher_id = ?
        `).get(user.id);
    } else if (user.role === 'administrator') {
        // Get all courses
        courses = db.prepare('SELECT * FROM courses').all();
        
        // Get students enrolled in courses
        enrolledCourses = db.prepare(`
            SELECT DISTINCT s.student_id, u.full_name as student_name
            FROM submissions s
            JOIN users u ON s.student_id = u.id
            JOIN courses c ON s.course_id = c.id
        `).all();
    }
    
    res.render('dashboard', { 
        title: 'Dashboard',
        user: user,
        courses: courses,
        enrolledCourses: enrolledCourses,
        mySubmissions: mySubmissions
    });
});

// Routes - Logout
app.get('/logout', (req, res) => {
    destroySession(req, res);
    res.redirect('/login');
});

// ==================== STUDENT ROUTES ====================

// Browse all courses
app.get('/courses', (req, res) => {
    const user = getCurrentUser(req);
    if (!user || user.role !== 'student') {
        return res.redirect('/dashboard');
    }
    
    let searchQuery = req.query.search || '';
    let courses;
    
    if (searchQuery.trim()) {
        // Search by title or description
        const searchLower = searchQuery.toLowerCase();
        courses = db.prepare(`
            SELECT * FROM courses 
            WHERE LOWER(title) LIKE ? OR LOWER(description) LIKE ?
        `).all('%' + searchLower + '%', '%' + searchLower + '%');
    } else {
        // Get all courses
        courses = db.prepare('SELECT * FROM courses').all();
    }
    
    res.render('courses', { 
        title: 'Browse Courses',
        user: user,
        courses: courses,
        searchQuery: searchQuery
    });
});

// Enroll in a course
app.post('/enroll/:courseId', (req, res) => {
    const userId = req.params.courseId;
    const courseId = parseInt(req.body.course_id);
    
    // Check if already enrolled
    const existingSubmission = db.prepare('SELECT * FROM submissions WHERE student_id = ? AND course_id = ?').get(userId, courseId);
    if (existingSubmission) {
        return res.redirect('/courses');
    }
    
    // Enroll in the course
    db.prepare('INSERT INTO submissions (student_id, course_id) VALUES (?, ?)').run(userId, courseId);
    
    res.redirect('/courses');
});

// Course details page
app.get('/course/:courseId', (req, res) => {
    const user = getCurrentUser(req);
    if (!user || user.role !== 'student') {
        return res.redirect('/dashboard');
    }
    
    const courseId = parseInt(req.params.courseId);
    const course = db.prepare('SELECT * FROM courses WHERE id = ?').get(courseId);
    
    if (!course) {
        return res.render('error', { title: 'Course Not Found', error: 'The requested course does not exist' });
    }
    
    // Check if enrolled
    const enrollment = db.prepare('SELECT * FROM submissions WHERE student_id = ? AND course_id = ?').get(user.id, courseId);
    
    res.render('course_detail', { 
        title: course.title,
        user: user,
        course: course,
        isEnrolled: !!enrollment
    });
});

// Download course materials
app.get('/download-materials/:courseId', (req, res) => {
    const courseId = parseInt(req.params.courseId);
    
    // Check if student is enrolled
    const user = getCurrentUser(req);
    if (!user || user.role !== 'student') {
        return res.redirect('/dashboard');
    }
    
    const enrollment = db.prepare('SELECT * FROM submissions WHERE student_id = ? AND course_id = ?').get(user.id, courseId);
    if (!enrollment) {
        return res.redirect('/courses');
    }
    
    // Get all materials for this course
    const materials = db.prepare(`
        SELECT cm.filename, cm.file_path 
        FROM course_materials cm 
        JOIN courses c ON cm.course_id = c.id 
        WHERE c.id = ?
    `).all(courseId);
    
    res.render('course_materials', { 
        title: 'Course Materials',
        user: user,
        courseId: courseId,
        materials: materials
    });
});

// Download single file
app.get('/download/:filename', (req, res) => {
    const filename = req.params.filename;
    
    // Find the file in uploads directory
    const uploadDir = path.join(__dirname, 'uploads');
    const files = fs.readdirSync(uploadDir);
    
    let filePath = null;
    for (const file of files) {
        if (file === filename) {
            filePath = path.join(uploadDir, file);
            break;
        }
    }
    
    if (!filePath) {
        return res.status(404).send('File not found');
    }
    
    // Check file extension
    const ext = path.extname(filename).toLowerCase();
    if (ext === '.pdf' || ext === '.doc' || ext === '.docx' || ext === '.txt' || ext === '.ppt' || ext === '.pptx') {
        res.setHeader('Content-Type', 'application/pdf'); // For PDF files
        res.setHeader('Content-Disposition', `inline; filename="${filename}"`);
    } else {
        res.setHeader('Content-Type', 'application/octet-stream');
        res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    }
    
    res.sendFile(filePath);
});

// Upload assignment submission
app.post('/upload-submission/:courseId', upload.single('file'), (req, res) => {
    const courseId = parseInt(req.params.courseId);
    const userId = req.body.student_id;
    
    // Check if student is enrolled
    const user = getCurrentUser(req);
    if (!user || user.role !== 'student') {
        return res.redirect('/dashboard');
    }
    
    const enrollment = db.prepare('SELECT * FROM submissions WHERE student_id = ? AND course_id = ?').get(user.id, courseId);
    if (!enrollment) {
        return res.redirect('/courses');
    }
    
    // Check if file already exists for this submission
    const existingSubmission = db.prepare('SELECT * FROM submissions WHERE id = ?').get(enrollment.id);
    if (existingSubmission && existingSubmission.filename === req.file.originalname) {
        return res.redirect('/courses');
    }
    
    // Save file to uploads directory
    const uploadDir = path.join(__dirname, 'uploads', 'submissions', courseId);
    fs.mkdirSync(uploadDir, { recursive: true });
    
    const filePath = path.join(uploadDir, req.file.filename);
    req.file.path = filePath;
    
    // Insert submission record
    db.prepare('INSERT INTO submissions (course_id, student_id, filename, file_path) VALUES (?, ?, ?, ?)').run(
        courseId, userId, req.file.originalname, filePath
    );
    
    res.redirect('/courses');
});

// View my submissions
app.get('/my-submissions', (req, res) => {
    const user = getCurrentUser(req);
    if (!user || user.role !== 'student') {
        return res.redirect('/dashboard');
    }
    
    const mySubmissions = db.prepare(`
        SELECT s.*, c.title, c.description, u.full_name as student_name
        FROM submissions s
        JOIN courses c ON s.course_id = c.id
        JOIN users u ON s.student_id = u.id
        WHERE s.student_id = ?
    `).all(user.id);
    
    res.render('my_submissions', { 
        title: 'My Submissions',
        user: user,
        mySubmissions: mySubmissions
    });
});

// ==================== TEACHER ROUTES ====================

// Create course
app.post('/create-course', (req, res) => {
    const userId = req.body.teacher_id;
    const courseId = parseInt(req.body.course_id);
    const title = req.body.title;
    const description = req.body.description || '';
    
    // Check if teacher exists
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    if (!user) {
        return res.redirect('/dashboard');
    }
    
    // Create course
    db.prepare('INSERT INTO courses (title, description, teacher_id) VALUES (?, ?, ?)').run(title, description, userId);
    
    res.redirect('/dashboard');
});

// Get courses taught by teacher
app.get('/my-courses', (req, res) => {
    const user = getCurrentUser(req);
    if (!user || user.role !== 'teacher') {
        return res.redirect('/dashboard');
    }
    
    const courses = db.prepare(`
        SELECT c.*, u.full_name as teacher_name
        FROM courses c
        JOIN users u ON c.teacher_id = u.id
        WHERE c.teacher_id = ?
    `).get(user.id);
    
    res.render('my_courses', { 
        title: 'My Courses',
        user: user,
        courses: courses
    });
});

// Upload course materials
app.post('/upload-materials/:courseId', upload.single('file'), (req, res) => {
    const courseId = parseInt(req.params.courseId);
    
    // Check if teacher owns this course
    const user = getCurrentUser(req);
    if (!user || user.role !== 'teacher') {
        return res.redirect('/dashboard');
    }
    
    const course = db.prepare('SELECT * FROM courses WHERE id = ?').get(courseId);
    if (!course || course.teacher_id !== user.id) {
        return res.redirect('/dashboard');
    }
    
    // Save file to uploads directory
    const uploadDir = path.join(__dirname, 'uploads', 'materials', courseId);
    fs.mkdirSync(uploadDir, { recursive: true });
    
    const filePath = path.join(uploadDir, req.file.filename);
    req.file.path = filePath;
    
    // Insert course material record
    db.prepare('INSERT INTO course_materials (course_id, filename, file_path) VALUES (?, ?, ?)').run(
        courseId, req.file.originalname, filePath
    );
    
    res.redirect('/my-courses');
});

// Download student submissions
app.get('/download-submissions/:courseId', (req, res) => {
    const courseId = parseInt(req.params.courseId);
    
    // Check if teacher owns this course
    const user = getCurrentUser(req);
    if (!user || user.role !== 'teacher') {
        return res.redirect('/dashboard');
    }
    
    const course = db.prepare('SELECT * FROM courses WHERE id = ?').get(courseId);
    if (!course || course.teacher_id !== user.id) {
        return res.redirect('/dashboard');
    }
    
    // Get submissions for this course
    const submissions = db.prepare(`
        SELECT s.*, u.full_name as student_name, u.email as student_email
        FROM submissions s
        JOIN users u ON s.student_id = u.id
        WHERE s.course_id = ?
    `).all(courseId);
    
    res.render('submissions', { 
        title: 'Student Submissions',
        user: user,
        courseId: courseId,
        submissions: submissions
    });
});

// Grade submission
app.post('/grade-submission/:submissionId', (req, res) => {
    const submissionId = parseInt(req.params.submissionId);
    const grade = req.body.grade;
    const feedback = req.body.feedback || '';
    
    // Check if teacher owns this course
    const user = getCurrentUser(req);
    if (!user || user.role !== 'teacher') {
        return res.redirect('/dashboard');
    }
    
    // Update submission with grade and feedback
    db.prepare('UPDATE submissions SET grade = ?, feedback = ? WHERE id = ?').run(grade, feedback, submissionId);
    
    res.redirect('/my-courses');
});

// View students enrolled in course
app.get('/students/:courseId', (req, res) => {
    const courseId = parseInt(req.params.courseId);
    
    // Check if teacher owns this course
    const user = getCurrentUser(req);
    if (!user || user.role !== 'teacher') {
        return res.redirect('/dashboard');
    }
    
    const course = db.prepare('SELECT * FROM courses WHERE id = ?').get(courseId);
    if (!course || course.teacher_id !== user.id) {
        return res.redirect('/dashboard');
    }
    
    // Get students enrolled in this course
    const students = db.prepare(`
        SELECT DISTINCT s.student_id, u.full_name as student_name, u.email as student_email
        FROM submissions s
        JOIN users u ON s.student_id = u.id
        WHERE s.course_id = ?
    `).all(courseId);
    
    res.render('students', { 
        title: 'Students Enrolled',
        user: user,
        courseId: courseId,
        students: students
    });
});

// ==================== ADMIN ROUTES ====================

// Create teacher account
app.post('/create-teacher', async (req, res) => {
    const userId = req.body.teacher_id;
    const username = req.body.username;
    const email = req.body.email;
    const password = req.body.password;
    const fullName = req.body.full_name;
    
    // Check if teacher exists
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    if (!user) {
        return res.redirect('/dashboard');
    }
    
    // Hash password
    const passwordHash = await bcrypt.hash(password, 10);
    
    // Insert new teacher account
    db.prepare('INSERT INTO users (username, email, password_hash, full_name, role) VALUES (?, ?, ?, ?, ?)').run(
        username, email, passwordHash, fullName, 'teacher'
    );
    
    res.redirect('/dashboard');
});

// Get all teachers
app.get('/teachers', (req, res) => {
    const user = getCurrentUser(req);
    if (!user || user.role !== 'administrator') {
        return res.redirect('/dashboard');
    }
    
    const teachers = db.prepare(`
        SELECT * FROM users 
        WHERE role = 'teacher' 
        ORDER BY full_name
    `).all();
    
    res.render('teachers', { 
        title: 'Teachers',
        user: user,
        teachers: teachers
    });
});

// ==================== ERROR ROUTE ====================

app.get('/error', (req, res) => {
    const error = req.query.error || 'An error occurred';
    res.render('error', { title: 'Error', error: error });
});

// Start server
app.listen(PORT, () => {
    console.log(`Student University Portal running on port ${PORT}`);
    console.log(`Initial administrator account: admin / admin@university.edu`);
});
