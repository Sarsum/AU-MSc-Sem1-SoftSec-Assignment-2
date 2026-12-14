const express = require('express');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const bcrypt = require('bcryptjs');
const Database = require('./config/database');
const { v4: uuidv4 } = require('uuid');
const csurf = require('csurf');

const app = express();
const PORT = process.env.PORT || 3000;
const db = Database();

// Middleware
app.use(cors());
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());
app.use(csurf({ cookie: { secure: false } }));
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

// Generate initial admin password
const generateInitialAdminPassword = () => {
  const hash = bcrypt.hashSync('admin123', 10);
  db.prepare('INSERT OR IGNORE INTO users (username, password, email, full_name, role) VALUES (?, ?, ?, ?, ?)')
    .run('admin', hash, 'admin@university.edu', 'System Administrator', 'administrator');
};

// Middleware to check authentication
const requireAuth = (req, res, next) => {
  const session = req.session;
  if (!session.user) {
    return res.redirect('/login');
  }
  req.user = session.user;
  next();
};

// Middleware to check role
const requireRole = (...roles) => {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.redirect('/login');
    }
    next();
  };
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
  if (!req.body.full_name || !req.body.email || !req.body.username || !req.body.password) {
    res.render('register', { title: 'Register - Student University Portal', errors });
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
    res.render('register', { title: 'Register - Student University Portal', errors });
    return;
  }

  const usernameExists = db.prepare('SELECT id FROM users WHERE username = ?').get(req.body.username);
  if (usernameExists) {
    errors.username = 'Username already exists';
    res.render('register', { title: 'Register - Student University Portal', errors });
    return;
  }

  const emailExists = db.prepare('SELECT id FROM users WHERE email = ?').get(req.body.email);
  if (emailExists) {
    errors.email = 'Email already registered';
    res.render('register', { title: 'Register - Student University Portal', errors });
    return;
  }

  const hashedPassword = bcrypt.hashSync(req.body.password, 10);
  db.prepare('INSERT INTO users (username, password, email, full_name, role) VALUES (?, ?, ?, ?, ?)')
    .run(req.body.username, hashedPassword, req.body.email, req.body.full_name, 'student');

  res.redirect('/login?message=Registration successful! Please log in.');
});

app.get('/login', (req, res) => {
  const message = req.query.message;
  res.render('login', { title: 'Login - Student University Portal', message });
});

app.post('/login', requireAuth, (req, res) => {
  const username = req.body.username;
  const password = req.body.password;

  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

  if (!user || !bcrypt.compareSync(password, user.password)) {
    return res.render('login', { title: 'Login - Student University Portal', message: 'Invalid username or password' });
  }

  req.session.user = user;
  res.redirect('/');
});

app.get('/logout', (req, res) => {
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

app.get('/search-courses', requireAuth, (req, res) => {
  const searchTerm = req.query.search || '';
  const courses = db.prepare(`
    SELECT c.*, u.full_name as teacher_name 
    FROM courses c 
    JOIN users u ON c.teacher_id = u.id 
    WHERE LOWER(c.title) LIKE ? OR LOWER(c.description) LIKE ?
    ORDER BY c.title
  `).all('%' + searchTerm + '%', '%' + searchTerm + '%');
  
  res.render('search-courses', { title: 'Search Courses - Student University Portal', courses, searchTerm });
});

app.get('/enroll/:courseId', requireAuth, (req, res) => {
  const courseId = parseInt(req.params.courseId);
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

app.get('/course/:courseId', requireAuth, (req, res) => {
  const courseId = parseInt(req.params.courseId);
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

  // Sanitize filename to prevent path traversal attacks
  const safeFilename = req.file.filename.replace(/[^a-zA-Z0-9._-]/g, '_');
  const filepath = path.join(__dirname, '../uploads/', safeFilename);
  
  db.prepare('INSERT INTO course_materials (course_id, filename, filepath) VALUES (?, ?, ?)')
    .run(courseId, req.file.originalname, filepath);

  res.redirect(`/course/${courseId}`);
});

app.get('/download-material/:materialId', requireAuth, (req, res) => {
  const materialId = parseInt(req.params.materialId);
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

app.post('/upload-submission/:courseId', requireAuth, upload.single('file'), (req, res) => {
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

  // Sanitize filename to prevent path traversal attacks
  const safeFilename = req.file.filename.replace(/[^a-zA-Z0-9._-]/g, '_');
  const filepath = path.join(__dirname, '../uploads/', safeFilename);
  
  db.prepare('INSERT INTO submissions (student_id, course_id, filename, filepath) VALUES (?, ?, ?, ?)')
    .run(student.id, courseId, req.file.originalname, filepath);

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

app.post('/upload-material/:courseId', requireRole('teacher'), upload.single('file'), (req, res) => {
  const courseId = parseInt(req.params.courseId);
  
  if (!req.file) {
    return res.status(400).send('No file uploaded');
  }

  const course = db.prepare('SELECT * FROM courses WHERE id = ?').get(courseId);
  if (!course) {
    return res.redirect('/my-courses');
  }

  // Sanitize filename to prevent path traversal attacks
  const safeFilename = req.file.filename.replace(/[^a-zA-Z0-9._-]/g, '_');
  const filepath = path.join(__dirname, '../uploads/', safeFilename);
  
  db.prepare('INSERT INTO course_materials (course_id, filename, filepath) VALUES (?, ?, ?)')
    .run(courseId, req.file.originalname, filepath);

  res.redirect(`/course/${courseId}`);
});

app.get('/download-material/:materialId', requireRole('teacher'), (req, res) => {
  const materialId = parseInt(req.params.materialId);
  const material = db.prepare('SELECT * FROM course_materials WHERE id = ?').get(materialId);
  
  if (!material) {
    return res.redirect('/my-courses');
  }

  res.download(material.filepath, material.filename);
});

app.post('/grade-submission/:submissionId', requireRole('teacher'), (req, res) => {
  const submissionId = parseInt(req.params.submissionId);
  
  if (!req.body.grade || !req.body.feedback) {
    return res.status(400).send('Grade and feedback are required');
  }

  const grade = parseInt(req.body.grade);
  const feedback = req.body.feedback;

  db.prepare('INSERT INTO submission_grades (submission_id, grade, feedback) VALUES (?, ?, ?)')
    .run(submissionId, grade, feedback);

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
