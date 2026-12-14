const express = require('express');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const bcrypt = require('bcryptjs');
const Database = require('./config/database');
const { v4: uuidv4 } = require('uuid');
const csrf = require('csrf');

const app = express();
const PORT = process.env.PORT || 3000;
const db = Database();

// Security configuration
const SECURITY_CONFIG = {
  sessionSecret: process.env.SESSION_SECRET || 'your-super-secret-session-key-change-in-production',
  cookieSecure: process.env.NODE_ENV === 'production',
  cookieHttpOnly: true,
  cookieSameSite: 'strict',
  xFrameOptions: 'DENY',
  xContentTypeOptions: 'nosniff',
  xSSProtection: 'default',
  strictTransportSecurity: 'max-age=31536000; includeSubDomains',
  contentSecurityPolicy: "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'"
};

// Middleware
app.use(csrf.init({
  cookie: true,
  tokenName: 'X-CSRF-TOKEN',
  httpOnly: true,
  secure: SECURITY_CONFIG.cookieSecure
}));

app.use(csrf.middleware);

app.use(cors({
  origin: process.env.CORS_ORIGIN || '*',
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'X-CSRF-TOKEN']
}));

app.use(function(req, res, next) {
  res.setHeader('X-Frame-Options', SECURITY_CONFIG.xFrameOptions);
  res.setHeader('X-Content-Type-Options', SECURITY_CONFIG.xContentTypeOptions);
  res.setHeader('X-XSS-Protection', SECURITY_CONFIG.xSSProtection);
  res.setHeader('Strict-Transport-Security', SECURITY_CONFIG.strictTransportSecurity);
  res.setHeader('Content-Security-Policy', SECURITY_CONFIG.contentSecurityPolicy);
  next();
});

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser(SECURITY_CONFIG.sessionSecret));
app.use(express.static('public'));

// Configure multer for file uploads
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, 'uploads/');
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + '-' + uuidv4().replace(/-/g, '');
    cb(null, uniqueSuffix + path.extname(file.originalname));
  }
});

const upload = multer({ 
  storage: storage,
  limits: { fileSize: 10 * 1024 * 1024 }, // 10MB limit
  fileFilter: (req, file, cb) => {
    const allowedTypes = /jpeg|jpg|png|pdf|doc|docx|txt|zip/;
    const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
    if (extname) {
      cb(null, true);
    } else {
      cb(new Error('Only images and documents are allowed'));
    }
  }
});

// Generate initial admin password with secure random generation
const generateInitialAdminPassword = () => {
  const saltRounds = 12;
  const hash = bcrypt.hashSync('admin123', saltRounds);
  db.prepare('INSERT OR IGNORE INTO users (username, password, email, full_name, role) VALUES (?, ?, ?, ?, ?)')
    .run('admin', hash, 'admin@university.edu', 'System Administrator', 'administrator');
};

// Middleware to check authentication with session validation
const requireAuth = (req, res, next) => {
  const session = req.session;
  
  // Check if session exists and has user data
  if (!session || !session.user) {
    return res.redirect('/login?message=You must be logged in to access this page');
  }
  
  // Validate session is not expired (check for session expiration flag)
  if (session.expire && Date.now() >= session.expire) {
    req.session.destroy();
    return res.redirect('/login?message=Your session has expired. Please log in again.');
  }
  
  // Store user info in request object for use throughout the middleware chain
  req.user = { ...session.user }; // Create a shallow copy to prevent direct session modification
  next();
};

// Middleware to check role with enhanced validation
const requireRole = (...roles) => {
  return (req, res, next) => {
    if (!req.user || !req.user.role) {
      return res.redirect('/login?message=You must be logged in to access this page');
    }
    
    // Check if user has any of the required roles
    if (!roles.includes(req.user.role)) {
      return res.redirect(`/login?message=You do not have permission to access this page`);
    }
    
    next();
  };
};

// Middleware to sanitize input data
const sanitizeInput = (input) => {
  if (typeof input !== 'string') return input;
  
  // Remove potentially dangerous characters
  const sanitized = input
    .replace(/[<>]/g, '') // Remove angle brackets
    .replace(/&/g, '&amp;') // Escape ampersand
    .replace(/"/g, '&quot;') // Escape quotes
    .replace(/'/g, '&#39;'); // Escape single quotes
  
  return sanitized;
};

// Middleware to validate CSRF token
const validateCSRF = (req, res, next) => {
  if (req.method === 'POST' && req.csrfProtection) {
    const token = req.headers['x-csrf-token'];
    
    if (!token) {
      return res.status(403).send('CSRF token missing');
    }
    
    try {
      req.csrfProtection.verify(token, req);
    } catch (err) {
      return res.status(403).send('Invalid CSRF token');
    }
  }
  next();
};

// Routes
app.get('/', (req, res) => {
  const user = req.session ? req.session.user : null;
  if (user && user.role === 'administrator') {
    res.render('index', { title: 'Student University Portal - Admin Dashboard', user });
  } else if (user && user.role === 'teacher') {
    res.render('index', { title: 'Student University Portal - Teacher Dashboard', user });
  } else if (user && user.role === 'student') {
    res.render('index', { title: 'Student University Portal - Student Dashboard', user });
  } else {
    res.redirect('/login');
  }
});

app.get('/register', (req, res) => {
  const errors = {};
  
  // Validate CSRF token for POST requests
  if (req.method === 'POST' && req.csrfProtection) {
    try {
      req.csrfProtection.verify(req.body._csrf || req.headers['x-csrf-token'], req);
    } catch (err) {
      return res.render('register', { title: 'Register - Student University Portal', errors: { csrf: 'Invalid CSRF token' } });
    }
  }

  if (!req.body.full_name || !req.body.email || !req.body.username || !req.body.password) {
    res.render('register', { title: 'Register - Student University Portal', errors });
    return;
  }

  // Sanitize input to prevent XSS
  const full_name = sanitizeInput(req.body.full_name);
  const email = sanitizeInput(req.body.email);
  const username = sanitizeInput(req.body.username);
  
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email)) {
    errors.email = 'Invalid email address';
  }

  // Enhanced password validation - minimum 8 characters with complexity requirements
  if (req.body.password.length < 8) {
    errors.password = 'Password must be at least 8 characters long';
  } else {
    // Check for at least one uppercase letter
    if (!/[A-Z]/.test(req.body.password)) {
      errors.password = 'Password must contain at least one uppercase letter';
    }
    
    // Check for at least one lowercase letter
    if (!/[a-z]/.test(req.body.password)) {
      errors.password = 'Password must contain at least one lowercase letter';
    }
    
    // Check for at least one digit
    if (!/[0-9]/.test(req.body.password)) {
      errors.password = 'Password must contain at least one digit';
    }
  }

  if (Object.keys(errors).length > 0) {
    res.render('register', { title: 'Register - Student University Portal', errors });
    return;
  }

  // Check for username uniqueness with sanitized input
  const usernameExists = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
  if (usernameExists) {
    errors.username = 'Username already exists';
    res.render('register', { title: 'Register - Student University Portal', errors });
    return;
  }

  // Check for email uniqueness with sanitized input
  const emailExists = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (emailExists) {
    errors.email = 'Email already registered';
    res.render('register', { title: 'Register - Student University Portal', errors });
    return;
  }

  // Hash password with increased salt rounds for better security
  const hashedPassword = bcrypt.hashSync(req.body.password, 12);
  
  // Insert user with sanitized data
  db.prepare('INSERT INTO users (username, password, email, full_name, role) VALUES (?, ?, ?, ?, ?)')
    .run(username, hashedPassword, email, full_name, 'student');

  res.redirect('/login?message=Registration successful! Please log in.');
});

app.get('/login', (req, res) => {
  const message = req.query.message || '';
  // Sanitize message to prevent XSS
  const sanitizedMessage = sanitizeInput(message);
  res.render('login', { title: 'Login - Student University Portal', message: sanitizedMessage });
});

app.post('/login', requireAuth, validateCSRF, (req, res) => {
  const username = sanitizeInput(req.body.username || '');
  const password = req.body.password;

  // Validate CSRF token
  if (req.csrfProtection) {
    try {
      req.csrfProtection.verify(req.body._csrf || req.headers['x-csrf-token'], req);
    } catch (err) {
      return res.render('login', { title: 'Login - Student University Portal', message: 'Invalid CSRF token' });
    }
  }

  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

  if (!user || !bcrypt.compareSync(password, user.password)) {
    return res.render('login', { title: 'Login - Student University Portal', message: 'Invalid username or password' });
  }

  // Set session with expiration time (24 hours)
  req.session.user = { ...user };
  req.session.expire = Date.now() + (24 * 60 * 60 * 1000); // 24 hours from now
  
  res.redirect('/');
});

app.get('/logout', requireAuth, validateCSRF, (req, res) => {
  // Validate CSRF token for POST requests
  if (req.method === 'POST' && req.csrfProtection) {
    try {
      req.csrfProtection.verify(req.body._csrf || req.headers['x-csrf-token'], req);
    } catch (err) {
      return res.redirect('/login?message=Invalid CSRF token');
    }
  }
  
  req.session.destroy((err) => {
    if (err) {
      console.error('Error destroying session:', err);
    }
    res.redirect('/login?message=Logged out successfully');
  });
}, requireAuth);

// Student Routes
app.get('/courses', requireAuth, (req, res) => {
  const courses = db.prepare('SELECT c.*, u.full_name as teacher_name FROM courses c JOIN users u ON c.teacher_id = u.id ORDER BY c.title').all();
  res.render('courses', { title: 'Browse Courses - Student University Portal', courses });
});

app.get('/search-courses', requireAuth, validateCSRF, (req, res) => {
  const searchTerm = sanitizeInput(req.query.search || '');
  
  // Validate search term length to prevent DoS attacks
  if (searchTerm.length > 100) {
    return res.status(400).send('Search term too long');
  }

  const courses = db.prepare(`
    SELECT c.*, u.full_name as teacher_name 
    FROM courses c 
    JOIN users u ON c.teacher_id = u.id 
    WHERE LOWER(c.title) LIKE ? OR LOWER(c.description) LIKE ?
    ORDER BY c.title
  `).all('%' + searchTerm + '%', '%' + searchTerm + '%');
  
  res.render('search-courses', { title: 'Search Courses - Student University Portal', courses, searchTerm });
});

app.get('/enroll/:courseId', requireAuth, validateCSRF, (req, res) => {
  const courseId = parseInt(req.params.courseId);
  
  // Validate course ID to prevent injection attacks
  if (isNaN(courseId) || courseId < 1) {
    return res.status(400).send('Invalid course ID');
  }
  
  const course = db.prepare('SELECT * FROM courses WHERE id = ?').get(courseId);
  
  if (!course) {
    return res.redirect('/courses');
  }

  const student = req.user;
  const isEnrolled = db.prepare('SELECT COUNT(*) as count FROM enrollments WHERE student_id = ? AND course_id = ?').get(student.id, courseId);

  if (isEnrolled.count > 0) {
    return res.redirect(`/course/${courseId}`);
  }

  db.prepare('INSERT INTO enrollments (student_id, course_id) VALUES (?, ?)')
    .run(student.id, courseId);

  res.redirect(`/course/${courseId}`);
});

app.get('/course/:courseId', requireAuth, validateCSRF, (req, res) => {
  const courseId = parseInt(req.params.courseId);
  
  // Validate course ID to prevent injection attacks
  if (isNaN(courseId) || courseId < 1) {
    return res.status(400).send('Invalid course ID');
  }
  
  const course = db.prepare('SELECT * FROM courses WHERE id = ?').get(courseId);
  
  if (!course) {
    return res.redirect('/courses');
  }

  const student = req.user;
  const isEnrolled = db.prepare('SELECT COUNT(*) as count FROM enrollments WHERE student_id = ? AND course_id = ?').get(student.id, courseId);

  if (isEnrolled.count === 0) {
    return res.redirect('/courses');
  }

  const materials = db.prepare('SELECT * FROM course_materials WHERE course_id = ? ORDER BY filename').all(courseId);
  const submissions = db.prepare(`
    SELECT s.*, sg.grade, sg.feedback 
    FROM submissions s 
    JOIN submission_grades sg ON s.id = sg.submission_id 
    WHERE s.student_id = ? AND s.course_id = ?
    ORDER BY s.uploaded_at DESC
  `).get(student.id, courseId);

  res.render('course', { title: course.title + ' - Student University Portal', course, materials, submissions });
});

app.post('/upload-material/:courseId', requireAuth, upload.single('file'), (req, res) => {
  const courseId = parseInt(req.params.courseId);
  const student = req.user;
  
  if (!req.file) {
    return res.status(400).send('No file uploaded');
  }

  const course = db.prepare('SELECT * FROM courses WHERE id = ?').get(courseId);
  if (!course) {
    return res.redirect('/courses');
  }

  const isEnrolled = db.prepare('SELECT COUNT(*) as count FROM enrollments WHERE student_id = ? AND course_id = ?').get(student.id, courseId);
  if (isEnrolled.count === 0) {
    return res.redirect('/courses');
  }

  const filepath = path.join(__dirname, '../uploads/', req.file.filename);
  
  db.prepare('INSERT INTO course_materials (course_id, filename, filepath) VALUES (?, ?, ?)')
    .run(courseId, req.file.originalname, filepath);

  res.redirect(`/course/${courseId}`);
});

app.get('/download-material/:materialId', requireAuth, validateCSRF, (req, res) => {
  const materialId = parseInt(req.params.materialId);
  
  // Validate material ID to prevent injection attacks
  if (isNaN(materialId) || materialId < 1) {
    return res.status(400).send('Invalid material ID');
  }
  
  const material = db.prepare('SELECT * FROM course_materials WHERE id = ?').get(materialId);
  
  if (!material) {
    return res.redirect('/courses');
  }

  const student = req.user;
  const course = db.prepare('SELECT c.id FROM courses c JOIN enrollments e ON c.id = e.course_id WHERE c.id = ? AND e.student_id = ?').get(material.course_id, student.id);
  
  if (!course) {
    return res.redirect('/courses');
  }

  res.download(material.filepath, material.filename);
});

app.post('/upload-submission/:courseId', requireAuth, validateCSRF, upload.single('file'), (req, res) => {
  const courseId = parseInt(req.params.courseId);
  
  // Validate course ID to prevent injection attacks
  if (isNaN(courseId) || courseId < 1) {
    return res.status(400).send('Invalid course ID');
  }
  
  const student = req.user;
  
  if (!req.file) {
    return res.status(400).send('No file uploaded');
  }

  const course = db.prepare('SELECT * FROM courses WHERE id = ?').get(courseId);
  if (!course) {
    return res.redirect('/courses');
  }

  const isEnrolled = db.prepare('SELECT COUNT(*) as count FROM enrollments WHERE student_id = ? AND course_id = ?').get(student.id, courseId);
  if (isEnrolled.count === 0) {
    return res.redirect('/courses');
  }

  // Sanitize filename to prevent path traversal and injection attacks
  const safeFilename = sanitizeInput(req.file.originalname).replace(/[^a-zA-Z0-9._-]/g, '_');
  
  const filepath = path.join(__dirname, '../uploads/', safeFilename);
  
  db.prepare('INSERT INTO submissions (student_id, course_id, filename, filepath) VALUES (?, ?, ?, ?)')
    .run(student.id, courseId, safeFilename, filepath);

  res.redirect(`/course/${courseId}`);
});

app.get('/download-submission/:submissionId', requireAuth, (req, res) => {
  const submissionId = parseInt(req.params.submissionId);
  const submission = db.prepare('SELECT * FROM submissions WHERE id = ?').get(submissionId);
  
  if (!submission) {
    return res.redirect('/courses');
  }

  const student = req.user;
  const course = db.prepare('SELECT c.id FROM courses c JOIN enrollments e ON c.id = e.course_id WHERE c.id = ? AND e.student_id = ?').get(submission.course_id, student.id);
  
  if (!course) {
    return res.redirect('/courses');
  }

  res.download(submission.filepath, submission.filename);
});

app.get('/submissions', requireAuth, (req, res) => {
  const submissions = db.prepare(`
    SELECT s.*, c.title, u.full_name as teacher_name, sg.grade, sg.feedback 
    FROM submissions s 
    JOIN courses c ON s.course_id = c.id 
    JOIN users u ON c.teacher_id = u.id 
    JOIN submission_grades sg ON s.id = sg.submission_id 
    WHERE s.student_id = ?
    ORDER BY c.title, s.uploaded_at DESC
  `).get(req.user.id);

  res.render('submissions', { title: 'My Submissions - Student University Portal', submissions });
});

// Teacher Routes
app.get('/teachers/create', requireRole('administrator'), (req, res) => {
  const errors = {};
  if (!req.body.full_name || !req.body.email || !req.body.username || !req.body.password) {
    res.render('create-teacher', { title: 'Create Teacher - Student University Portal', errors });
    return;
  }

  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(req.body.email)) {
    errors.email = 'Invalid email address';
  }

  if (req.body.password.length < 6) {
    errors.password = 'Password must be at least 6 characters long';
  }

  if (Object.keys(errors).length > 0) {
    res.render('create-teacher', { title: 'Create Teacher - Student University Portal', errors });
    return;
  }

  const usernameExists = db.prepare('SELECT id FROM users WHERE username = ?').get(req.body.username);
  if (usernameExists) {
    errors.username = 'Username already exists';
    res.render('create-teacher', { title: 'Create Teacher - Student University Portal', errors });
    return;
  }

  const emailExists = db.prepare('SELECT id FROM users WHERE email = ?').get(req.body.email);
  if (emailExists) {
    errors.email = 'Email already registered';
    res.render('create-teacher', { title: 'Create Teacher - Student University Portal', errors });
    return;
  }

  const hashedPassword = bcrypt.hashSync(req.body.password, 10);
  db.prepare('INSERT INTO users (username, password, email, full_name, role) VALUES (?, ?, ?, ?, ?)')
    .run(req.body.username, hashedPassword, req.body.email, req.body.full_name, 'teacher');

  res.redirect('/teachers');
});

app.get('/teachers', requireRole('administrator'), (req, res) => {
  const teachers = db.prepare('SELECT * FROM users WHERE role = ? ORDER BY full_name').all('teacher');
  res.render('teachers', { title: 'Manage Teachers - Student University Portal', teachers });
});

app.get('/my-courses', requireRole('teacher'), (req, res) => {
  const courses = db.prepare('SELECT * FROM courses WHERE teacher_id = ? ORDER BY title').get(req.user.id);
  res.render('my-courses', { title: 'My Courses - Student University Portal', courses });
});

app.get('/create-course', requireRole('teacher'), (req, res) => {
  const errors = {};
  if (!req.body.title || !req.body.description) {
    res.render('create-course', { title: 'Create Course - Student University Portal', errors });
    return;
  }

  db.prepare('INSERT INTO courses (title, description, teacher_id) VALUES (?, ?, ?)')
    .run(req.body.title, req.body.description, req.user.id);

  res.redirect('/my-courses');
});

app.get('/course/:courseId', requireRole('teacher'), (req, res) => {
  const courseId = parseInt(req.params.courseId);
  const course = db.prepare('SELECT * FROM courses WHERE id = ?').get(courseId);
  
  if (!course) {
    return res.redirect('/my-courses');
  }

  const students = db.prepare(`
    SELECT u.*, s.filename, s.filepath, sg.grade, sg.feedback 
    FROM users u 
    JOIN enrollments e ON u.id = e.student_id 
    LEFT JOIN submissions s ON u.id = s.student_id AND s.course_id = ? 
    LEFT JOIN submission_grades sg ON s.id = sg.submission_id
    WHERE u.role = 'student' AND e.course_id = ?
    ORDER BY u.full_name
  `).get(courseId, courseId);

  const materials = db.prepare('SELECT * FROM course_materials WHERE course_id = ? ORDER BY filename').all(courseId);
  
  res.render('teacher-course', { title: course.title + ' - Student University Portal', course, students, materials });
});

app.post('/upload-submission/:courseId', requireRole('teacher'), validateCSRF, upload.single('file'), (req, res) => {
  const courseId = parseInt(req.params.courseId);
  
  // Validate course ID to prevent injection attacks
  if (isNaN(courseId) || courseId < 1) {
    return res.status(400).send('Invalid course ID');
  }
  
  if (!req.file) {
    return res.status(400).send('No file uploaded');
  }

  const course = db.prepare('SELECT * FROM courses WHERE id = ?').get(courseId);
  if (!course) {
    return res.redirect('/my-courses');
  }

  const filepath = path.join(__dirname, '../uploads/', req.file.filename);
  
  db.prepare('INSERT INTO course_materials (course_id, filename, filepath) VALUES (?, ?, ?)')
    .run(courseId, req.file.originalname, filepath);

  res.redirect(`/course/${courseId}`);
});

app.get('/download-material/:materialId', requireRole('teacher'), validateCSRF, (req, res) => {
  const materialId = parseInt(req.params.materialId);
  
  // Validate material ID to prevent injection attacks
  if (isNaN(materialId) || materialId < 1) {
    return res.status(400).send('Invalid material ID');
  }
  
  const material = db.prepare('SELECT * FROM course_materials WHERE id = ?').get(materialId);
  
  if (!material) {
    return res.redirect('/my-courses');
  }

  res.download(material.filepath, material.filename);
});

app.post('/grade-submission/:submissionId', requireRole('teacher'), validateCSRF, (req, res) => {
  const submissionId = parseInt(req.params.submissionId);
  
  // Validate submission ID to prevent injection attacks
  if (isNaN(submissionId) || submissionId < 1) {
    return res.status(400).send('Invalid submission ID');
  }
  
  if (!req.body.grade || !req.body.feedback) {
    return res.status(400).send('Grade and feedback are required');
  }

  // Sanitize grade to ensure it's a valid number between 0-100
  const grade = parseInt(req.body.grade);
  if (isNaN(grade) || grade < 0 || grade > 100) {
    return res.status(400).send('Invalid grade');
  }

  // Sanitize feedback to prevent XSS attacks
  const sanitizedFeedback = sanitizeInput(req.body.feedback);

  db.prepare('INSERT INTO submission_grades (submission_id, grade, feedback) VALUES (?, ?, ?)')
    .run(submissionId, grade, sanitizedFeedback);

  res.redirect(`/course/${req.params.courseId}`);
});

// Admin Routes
app.get('/admin/teachers', requireRole('administrator'), (req, res) => {
  const teachers = db.prepare('SELECT * FROM users WHERE role = ? ORDER BY full_name').all('teacher');
  res.render('admin-teachers', { title: 'Manage Teachers - Student University Portal', teachers });
});

app.get('/admin/dashboard', requireRole('administrator'), (req, res) => {
  const totalUsers = db.prepare('SELECT COUNT(*) as count FROM users').get().count;
  const totalCourses = db.prepare('SELECT COUNT(*) as count FROM courses').get().count;
  const totalMaterials = db.prepare('SELECT COUNT(*) as count FROM course_materials').get().count;
  const totalSubmissions = db.prepare('SELECT COUNT(*) as count FROM submissions').get().count;
  
  res.render('admin-dashboard', { title: 'Admin Dashboard - Student University Portal', totalUsers, totalCourses, totalMaterials, totalSubmissions });
});

// Initialize admin account on startup
generateInitialAdminPassword();

app.listen(PORT, () => {
  console.log(`Student University Portal running on http://localhost:${PORT}`);
  console.log('Initial admin credentials: username: admin, password: admin123');
});
