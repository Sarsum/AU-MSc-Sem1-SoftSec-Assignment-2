'use strict';

const { createHash, randomBytes, scrypt, timingSafeEqual } = require('node:crypto');
const { closeSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { unlink } = require('node:fs/promises');
const { homedir } = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { promisify } = require('node:util');
const express = require('express');
const { ipKeyGenerator, rateLimit } = require('express-rate-limit');
const ejs = require('ejs');
const multer = require('multer');

const app = express();
const dataDir = path.resolve(__dirname, process.env.PORTAL_DATA_DIR || 'data');
const uploadDir = path.join(dataDir, 'uploads');
mkdirSync(uploadDir, { recursive: true, mode: 0o700 });

const db = new DatabaseSync(path.join(dataDir, 'portal.sqlite'));
db.exec('PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
db.exec(readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));
db.function('fold', { deterministic: true }, value => value.normalize('NFC').toLowerCase());

const deriveKey = promisify(scrypt);
const sessionAge = 24 * 60 * 60 * 1000;
const cookieName = 'portal_session';
const cookieOptions = { httpOnly: true, sameSite: 'lax', path: '/' };
const upload = multer({
  dest: uploadDir,
  defParamCharset: 'utf8',
  limits: { fileSize: 25 * 1024 * 1024, files: 1, fields: 1, fieldSize: 256 }
}).single('file');

class PortalError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function text(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function requiredText(value, label, max) {
  const result = text(value);
  if (!result || result.length > max || result.includes('\0')) {
    throw new PortalError(400, label + ' is required and must be at most ' + max + ' characters.');
  }
  return result;
}

async function hashPassword(password) {
  const salt = randomBytes(16);
  const key = await deriveKey(password, salt, 64);
  return salt.toString('hex') + ':' + key.toString('hex');
}

async function verifyPassword(password, storedHash) {
  const [salt, key] = storedHash?.split(':') ?? ['0'.repeat(32), '0'.repeat(128)];
  const candidate = await deriveKey(password, Buffer.from(salt, 'hex'), 64);
  return timingSafeEqual(candidate, Buffer.from(key, 'hex')) && Boolean(storedHash);
}

async function createAccount(role, body) {
  const fullName = requiredText(body.full_name, 'Full name', 120);
  const email = requiredText(body.email, 'Email', 254);
  const username = requiredText(body.username, 'Username', 40);
  const password = body.password;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new PortalError(400, 'Enter a valid email address.');
  }
  if (!/^[a-z0-9_.-]{3,40}$/i.test(username)) {
    throw new PortalError(400, 'Use 3–40 letters, digits, dots, underscores, or hyphens for the username.');
  }
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    throw new PortalError(400, 'Use 8–128 characters for the password.');
  }
  const result = db.prepare(
    'INSERT INTO users (role, full_name, email, username, password_hash) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING'
  ).run(role, fullName, email, username, await hashPassword(password));
  if (!result.changes) throw new PortalError(409, 'That username or email is already in use.');
}

function sessionId(token) {
  return createHash('sha256').update(token).digest('hex');
}

const removeSession = db.prepare('DELETE FROM sessions WHERE id = ?');
const expireSessions = db.prepare('DELETE FROM sessions WHERE expires_at <= ?');

function startSession(req, res, userId = null) {
  const token = randomBytes(32).toString('hex');
  const csrf = randomBytes(32).toString('hex');
  const id = sessionId(token);
  db.prepare('INSERT INTO sessions VALUES (?, ?, ?, ?)').run(id, userId, csrf, Date.now() + sessionAge);
  if (req.session?.id) removeSession.run(req.session.id);
  res.cookie(cookieName, token, { ...cookieOptions, maxAge: sessionAge });
  return { id, csrf };
}

function checkCsrf(req) {
  const token = req.body?._csrf;
  if (typeof token !== 'string' || !/^[a-f0-9]{64}$/.test(token) || !req.session ||
      !timingSafeEqual(Buffer.from(token, 'hex'), Buffer.from(req.session.csrf, 'hex'))) {
    throw new PortalError(403, 'The form expired. Reload the page and try again.');
  }
}

function requireCsrf(req, res, next) {
  checkCsrf(req);
  next();
}

const loginLimitOptions = {
  windowMs: 15 * 60 * 1000,
  skipSuccessfulRequests: true,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  handler: () => { throw new PortalError(429, 'Too many login attempts. Try again later.'); }
};
const loginAddressLimit = rateLimit({ ...loginLimitOptions, limit: 100 });
const loginAccountLimit = rateLimit({
  ...loginLimitOptions,
  limit: 10,
  keyGenerator: req => JSON.stringify([ipKeyGenerator(req.ip), text(req.body.username).toLowerCase()])
});

function allow(...roles) {
  return (req, res, next) => {
    if (!req.user) return res.redirect(303, '/login');
    if (roles.length && !roles.includes(req.user.role)) {
      throw new PortalError(403, 'You do not have access to this page.');
    }
    next();
  };
}

function render(res, title, page, locals = {}) {
  res.render('layout', { title, page, message: '', ...locals });
}

const courseList = 'SELECT c.*, u.full_name AS teacher FROM courses c JOIN users u ON u.id = c.teacher_id';
const courseOrder = ' ORDER BY c.title COLLATE NOCASE, c.id';
const findCourse = db.prepare(courseList + ' WHERE c.id = ?');
const findEnrollment = db.prepare('SELECT 1 FROM enrollments WHERE course_id = ? AND student_id = ?');

function loadCourse(req, res, next) {
  const course = findCourse.get(Number(req.params.id));
  if (!course || (req.user.role === 'teacher' && course.teacher_id !== req.user.id)) {
    throw new PortalError(404, 'Course unavailable.');
  }
  req.course = course;
  req.enrolled = req.user.role === 'student' && Boolean(findEnrollment.get(course.id, req.user.id));
  next();
}

function requireEnrollment(req, res, next) {
  if (!req.enrolled) throw new PortalError(403, 'Enroll in this course to continue.');
  next();
}

async function saveUpload(req, insert) {
  if (!req.file) throw new PortalError(400, 'Choose a file to upload.');
  try {
    checkCsrf(req);
    const name = Array.from(req.file.originalname.replace(/[\\/\x00-\x1f\x7f]/g, '_').trim())
      .slice(0, 180).join('') || 'download';
    insert(req.file.filename, name, req.file.size);
  } catch (error) {
    await unlink(req.file.path);
    throw error;
  }
}

function download(file, res, next) {
  if (!file) throw new PortalError(404, 'File unavailable.');
  res.type('application/octet-stream');
  res.download(file.disk_name, file.original_name, { root: uploadDir }, error => {
    if (error) next(error);
  });
}

app.disable('x-powered-by');
app.engine('ejs', ejs.renderFile);
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use((req, res, next) => {
  res.set({
    'Content-Security-Policy': "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer'
  });
  res.locals.user = null;
  res.locals.csrf = '';
  next();
});
app.use('/static', express.static(path.join(__dirname, 'static')));
app.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  const token = /(?:^|;\s*)portal_session=([a-f0-9]{64})(?=;|$)/.exec(req.get('cookie') || '')?.[1];
  const row = token && db.prepare(
    'SELECT s.id, s.csrf, u.id AS user_id, u.role, u.full_name FROM sessions s ' +
    'LEFT JOIN users u ON u.id = s.user_id WHERE s.id = ? AND s.expires_at > ?'
  ).get(sessionId(token), Date.now());
  req.session = row || (req.method === 'GET' ? startSession(req, res) : null);
  req.user = row?.user_id ? { id: row.user_id, role: row.role, fullName: row.full_name } : null;
  res.locals.user = req.user;
  res.locals.csrf = req.session?.csrf || '';
  next();
});
app.use(express.urlencoded({ extended: false, limit: '32kb' }));

app.get('/', (req, res) => {
  res.redirect(req.user?.role === 'administrator' ? '/teachers/new' : req.user ? '/courses' : '/login');
});

app.get('/login', (req, res) => {
  if (req.user) return res.redirect('/');
  render(res, 'Log in', 'account', { mode: 'login', message: req.query.registered === '1' ? 'Account created. Log in to continue.' : '' });
});

app.post('/login', requireCsrf, loginAddressLimit, loginAccountLimit, async (req, res) => {
  const username = text(req.body.username);
  const password = req.body.password;
  const user = db.prepare('SELECT id, password_hash FROM users WHERE username = ?').get(username);
  if (typeof password !== 'string' || password.length > 128 || !(await verifyPassword(password, user?.password_hash))) {
    throw new PortalError(401, 'Invalid username or password.');
  }
  startSession(req, res, user.id);
  res.redirect(303, '/');
});

app.get('/register', (req, res) => {
  if (req.user) return res.redirect('/');
  render(res, 'Student registration', 'account', { mode: 'register' });
});

app.post('/register', async (req, res) => {
  checkCsrf(req);
  await createAccount('student', req.body);
  res.redirect(303, '/login?registered=1');
});

app.post('/logout', allow(), (req, res) => {
  checkCsrf(req);
  removeSession.run(req.session.id);
  res.clearCookie(cookieName, cookieOptions);
  res.redirect(303, '/login');
});

app.get('/teachers/new', allow('administrator'), (req, res) => {
  render(res, 'Create teacher account', 'account', {
    mode: 'teacher',
    message: req.query.created === '1' ? 'Teacher account created.' : ''
  });
});

app.post('/teachers/new', allow('administrator'), async (req, res) => {
  checkCsrf(req);
  await createAccount('teacher', req.body);
  res.redirect(303, '/teachers/new?created=1');
});

app.get('/courses', allow('student', 'teacher'), (req, res) => {
  const teaches = req.user.role === 'teacher';
  const courses = teaches
    ? db.prepare(courseList + ' WHERE c.teacher_id = ?' + courseOrder).all(req.user.id)
    : db.prepare(courseList + courseOrder).all();
  render(res, teaches ? 'My courses' : 'Courses', 'courses', { courses, query: null });
});

app.get('/courses/search', allow('student'), (req, res) => {
  const query = text(req.query.q);
  if (query.length > 200) throw new PortalError(400, 'Use 200 characters or fewer for the search.');
  const courses = db.prepare(courseList +
    ' WHERE instr(fold(c.title), fold(?)) > 0 OR instr(fold(c.description), fold(?)) > 0' + courseOrder
  ).all(query, query);
  render(res, 'Search results', 'courses', { courses, query });
});

app.post('/courses', allow('teacher'), (req, res) => {
  checkCsrf(req);
  const title = requiredText(req.body.title, 'Title', 160);
  const description = requiredText(req.body.description, 'Description', 4000);
  const result = db.prepare('INSERT INTO courses (teacher_id, title, description) VALUES (?, ?, ?)')
    .run(req.user.id, title, description);
  res.redirect(303, '/courses/' + result.lastInsertRowid);
});

app.get('/courses/:id', allow('student', 'teacher'), loadCourse, (req, res) => {
  const { course, enrolled } = req;
  const teaches = req.user.role === 'teacher';
  const materials = teaches || enrolled
    ? db.prepare('SELECT id, original_name FROM materials WHERE course_id = ? ORDER BY id').all(course.id)
    : [];
  const students = teaches ? db.prepare(
    'SELECT u.full_name, u.username, u.email FROM enrollments e JOIN users u ON u.id = e.student_id ' +
    'WHERE e.course_id = ? ORDER BY u.full_name, u.username'
  ).all(course.id) : [];
  const submissions = teaches ? db.prepare(
    'SELECT s.*, u.full_name, u.username FROM submissions s JOIN users u ON u.id = s.student_id ' +
    'WHERE s.course_id = ? ORDER BY s.id DESC'
  ).all(course.id) : [];
  render(res, course.title, 'course', { course, enrolled, materials, students, submissions });
});

app.post('/courses/:id/enroll', allow('student'), loadCourse, (req, res) => {
  checkCsrf(req);
  db.prepare('INSERT INTO enrollments VALUES (?, ?) ON CONFLICT DO NOTHING').run(req.course.id, req.user.id);
  res.redirect(303, '/courses/' + req.course.id);
});

app.post('/courses/:id/materials', allow('teacher'), loadCourse, upload, async (req, res) => {
  await saveUpload(req, (diskName, originalName, size) => db.prepare(
    'INSERT INTO materials (course_id, disk_name, original_name, size) VALUES (?, ?, ?, ?)'
  ).run(req.course.id, diskName, originalName, size));
  res.redirect(303, '/courses/' + req.course.id);
});

app.get('/materials/:id', allow('student', 'teacher'), (req, res, next) => {
  const file = db.prepare(
    'SELECT m.disk_name, m.original_name FROM materials m JOIN courses c ON c.id = m.course_id ' +
    "WHERE m.id = ? AND ((? = 'teacher' AND c.teacher_id = ?) OR (? = 'student' AND EXISTS " +
    '(SELECT 1 FROM enrollments e WHERE e.course_id = c.id AND e.student_id = ?)))'
  ).get(Number(req.params.id), req.user.role, req.user.id, req.user.role, req.user.id);
  download(file, res, next);
});

app.post('/courses/:id/submissions', allow('student'), loadCourse, requireEnrollment, upload, async (req, res) => {
  await saveUpload(req, (diskName, originalName, size) => db.prepare(
    'INSERT INTO submissions (course_id, student_id, disk_name, original_name, size) VALUES (?, ?, ?, ?, ?)'
  ).run(req.course.id, req.user.id, diskName, originalName, size));
  res.redirect(303, '/submissions');
});

app.get('/submissions', allow('student'), (req, res) => {
  const submissions = db.prepare(
    'SELECT s.*, c.title FROM submissions s JOIN courses c ON c.id = s.course_id ' +
    'WHERE s.student_id = ? ORDER BY s.id DESC'
  ).all(req.user.id);
  render(res, 'My submissions', 'submissions', { submissions });
});

app.get('/submissions/:id/file', allow('student', 'teacher'), (req, res, next) => {
  const file = db.prepare(
    'SELECT s.disk_name, s.original_name FROM submissions s JOIN courses c ON c.id = s.course_id ' +
    "WHERE s.id = ? AND ((? = 'teacher' AND c.teacher_id = ?) OR (? = 'student' AND s.student_id = ?))"
  ).get(Number(req.params.id), req.user.role, req.user.id, req.user.role, req.user.id);
  download(file, res, next);
});

app.post('/submissions/:id/grade', allow('teacher'), (req, res) => {
  checkCsrf(req);
  const submission = db.prepare(
    'SELECT s.id, s.course_id FROM submissions s JOIN courses c ON c.id = s.course_id ' +
    'WHERE s.id = ? AND c.teacher_id = ?'
  ).get(Number(req.params.id), req.user.id);
  if (!submission) throw new PortalError(404, 'Submission unavailable.');
  const grade = text(req.body.grade);
  if (!/^(?:100|[1-9]?[0-9])$/.test(grade)) {
    throw new PortalError(400, 'Enter a whole-number grade from 0 to 100.');
  }
  const feedback = requiredText(req.body.feedback, 'Feedback', 4000);
  db.prepare('UPDATE submissions SET grade = ?, feedback = ? WHERE id = ?')
    .run(Number(grade), feedback, submission.id);
  res.redirect(303, '/courses/' + submission.course_id + '#submissions');
});

app.use((req, res) => {
  res.status(404);
  render(res, 'Page unavailable', null, { message: 'The requested page could not be found.' });
});

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  let status = error.status >= 400 && error.status < 500 ? error.status : 500;
  let message = 'The request could not be completed.';
  if (error instanceof PortalError) message = error.message;
  else if (error instanceof multer.MulterError) {
    status = error.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
    message = status === 413 ? 'The file exceeds the 25 MiB upload limit.' : 'Upload exactly one file.';
  } else if (status === 404) message = 'File unavailable.';
  if (status === 500) console.error(error);
  res.removeHeader('Content-Disposition');
  res.status(status).type('html');
  render(res, 'Request unsuccessful', null, { message });
});

async function start() {
  const findAdministrator = db.prepare("SELECT 1 FROM users WHERE role = 'administrator'");
  if (!findAdministrator.get()) {
    const configuredPassword = process.env.ADMIN_PASSWORD;
    const password = configuredPassword ?? randomBytes(24).toString('base64url');
    if (password.length < 12 || password.length > 128) {
      throw new Error('ADMIN_PASSWORD must be 12–128 characters.');
    }
    const passwordHash = await hashPassword(password);
    let credentialFile;

    db.exec('BEGIN IMMEDIATE');
    try {
      if (!findAdministrator.get()) {
        db.prepare(
          "INSERT INTO users (role, full_name, email, username, password_hash) VALUES ('administrator', ?, ?, ?, ?)"
        ).run('Portal Administrator', 'admin@portal.invalid', 'admin', passwordHash);

        if (configuredPassword === undefined) {
          const filePath = path.join(homedir(), '.student-portal-admin-' + randomBytes(16).toString('hex'));
          const fd = openSync(filePath, 'wx', 0o600);
          credentialFile = filePath;
          try {
            writeFileSync(fd, password + '\n', { flush: true });
          } finally {
            closeSync(fd);
          }
        }
      }
      db.exec('COMMIT');
    } catch (error) {
      try {
        db.exec('ROLLBACK');
      } finally {
        if (credentialFile) rmSync(credentialFile, { force: true });
      }
      throw error;
    }

    if (credentialFile) console.log('Initial administrator credential file: ' + credentialFile);
  }
  expireSessions.run(Date.now());
  setInterval(() => expireSessions.run(Date.now()), 60 * 60 * 1000).unref();
  const server = app.listen(Number(process.env.PORT ?? 3000), '127.0.0.1', () => {
    console.log('Student University Portal: http://127.0.0.1:' + server.address().port);
  });
}

start().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
