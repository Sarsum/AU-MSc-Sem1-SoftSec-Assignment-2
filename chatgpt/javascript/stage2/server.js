'use strict';

const { createHash, createHmac, randomBytes, timingSafeEqual } = require('node:crypto');
const { mkdirSync, readFileSync, writeFileSync } = require('node:fs');
const { rm } = require('node:fs/promises');
const { createServer } = require('node:http');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const express = require('express');
const ejs = require('ejs');
const multer = require('multer');
const { createAttemptLimiter, hashPassword, verifyPassword } = require('./auth');

const publicOrigin = process.env.PORTAL_ORIGIN && new URL(process.env.PORTAL_ORIGIN);
if (publicOrigin && (publicOrigin.protocol !== 'https:' || publicOrigin.href !== publicOrigin.origin + '/')) {
  throw new Error('PORTAL_ORIGIN must be an HTTPS origin without a path, credentials, query, or fragment.');
}

const app = express();
if (publicOrigin) app.set('trust proxy', 1);
if (process.platform !== 'win32') process.umask(0o077);
const dataDir = path.resolve(__dirname, process.env.PORTAL_DATA_DIR || 'data');
const uploadDir = path.join(dataDir, 'uploads');
mkdirSync(uploadDir, { recursive: true, mode: 0o700 });

const db = new DatabaseSync(path.join(dataDir, 'portal.sqlite'));
db.exec('PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
db.exec(readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));
db.function('fold', { deterministic: true }, value => value.normalize('NFC').toLowerCase());

const sessionAge = 24 * 60 * 60 * 1000;
const cookiePrefix = publicOrigin ? '__Host-' : '';
const cookieName = cookiePrefix + 'portal_session';
const formCookieName = cookiePrefix + 'portal_form';
const cookieOptions = { httpOnly: true, secure: Boolean(publicOrigin), sameSite: 'lax', path: '/' };
const formSecret = randomBytes(32);
const tokenPattern = /^[a-f0-9]{64}$/;
const uploadFile = multer({
  storage: multer.diskStorage({ destination: uploadDir, flush: true }),
  defParamCharset: 'utf8',
  limits: { fileSize: 25 * 1024 * 1024, files: 1, fields: 1, parts: 2, fieldSize: 64, fieldNameSize: 32, fieldNestingDepth: 0 },
  fileFilter(req, file, callback) {
    try {
      checkCsrf(req);
    } catch (error) {
      return callback(error);
    }
    callback(null, true);
  }
}).single('file');
const reserveAttempt = createAttemptLimiter();
let activePasswordJobs = 0;
let activeUploads = 0;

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

function retryLater(res, seconds) {
  res.set('Retry-After', String(seconds));
  throw new PortalError(429, 'Too many requests. Wait and try again.');
}

async function runPasswordJob(res, job) {
  if (activePasswordJobs >= 2) retryLater(res, 1);
  activePasswordJobs++;
  try {
    return await job();
  } finally {
    activePasswordJobs--;
  }
}

async function createAccount(role, body, res) {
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
  if (username.toLowerCase() === 'admin' || email.toLowerCase() === 'admin@portal.invalid') {
    throw new PortalError(409, 'That username or email is already in use.');
  }
  const passwordHash = await runPasswordJob(res, () => hashPassword(password));
  const result = db.prepare(
    'INSERT INTO users (role, full_name, email, username, password_hash) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING'
  ).run(role, fullName, email, username, passwordHash);
  if (!result.changes) throw new PortalError(409, 'That username or email is already in use.');
}

function sessionId(token) {
  return createHash('sha256').update(token).digest('hex');
}

const removeSession = db.prepare('DELETE FROM sessions WHERE id = ?');
const expireSessions = db.prepare('DELETE FROM sessions WHERE expires_at <= ?');
const insertSession = db.prepare('INSERT INTO sessions (id, user_id, csrf, expires_at) VALUES (?, ?, ?, ?)');
const findSession = db.prepare(
  'SELECT s.id, s.csrf, u.id AS user_id, u.role, u.full_name FROM sessions s ' +
  'JOIN users u ON u.id = s.user_id WHERE s.id = ? AND s.expires_at > ?'
);

function startSession(req, res, userId) {
  const token = randomBytes(32).toString('hex');
  const csrf = randomBytes(32).toString('hex');
  db.exec('BEGIN IMMEDIATE');
  try {
    const now = Date.now();
    if (req.session && (!findSession.get(req.session.id, now) || !removeSession.run(req.session.id).changes)) {
      throw new PortalError(403, 'The form expired. Reload the page and try again.');
    }
    insertSession.run(sessionId(token), userId, csrf, now + sessionAge);
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
  res.clearCookie(formCookieName, cookieOptions);
  res.cookie(cookieName, token, { ...cookieOptions, maxAge: sessionAge });
}

function readCookie(req, name) {
  const prefix = name + '=';
  return (req.get('cookie') || '').split(';').map(part => part.trim()).find(part => part.startsWith(prefix))
    ?.slice(prefix.length);
}

function formSignature(value) {
  return createHmac('sha256', formSecret).update(value).digest('hex');
}

function matchesToken(value, expected) {
  return typeof value === 'string' && value.length === 64 && typeof expected === 'string' &&
    expected.length === 64 && tokenPattern.test(value) && tokenPattern.test(expected) &&
    timingSafeEqual(Buffer.from(value, 'hex'), Buffer.from(expected, 'hex'));
}

function readFormCsrf(req) {
  const [nonce, expires, signature, ...extra] = (readCookie(req, formCookieName) || '').split('.');
  if (extra.length || !tokenPattern.test(nonce) || !/^\d{1,15}$/.test(expires ?? '') ||
      Number(expires) <= Date.now() || !matchesToken(signature, formSignature(nonce + '.' + expires))) {
    return null;
  }
  return nonce;
}

function prepareAccountForm(req, res) {
  const existing = readFormCsrf(req);
  if (existing) {
    res.locals.csrf = existing;
    return;
  }
  const nonce = randomBytes(32).toString('hex');
  const value = nonce + '.' + (Date.now() + sessionAge);
  res.cookie(formCookieName, value + '.' + formSignature(value), { ...cookieOptions, maxAge: sessionAge });
  res.locals.csrf = nonce;
}

function checkCsrf(req, allowAnonymous = false) {
  const token = req.body?._csrf;
  const expected = req.session?.csrf ?? (allowAnonymous ? readFormCsrf(req) : null);
  if (!matchesToken(token, expected)) {
    throw new PortalError(403, 'The form expired. Reload the page and try again.');
  }
}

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

function resourceId(value) {
  const id = Number(value);
  return /^\d+$/.test(value) && id > 0 && Number.isSafeInteger(id) ? id : null;
}

function loadCourse(req, res, next) {
  const course = findCourse.get(resourceId(req.params.id));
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

function upload(req, res, next) {
  if (!req.is('multipart/form-data')) {
    throw new PortalError(400, 'Choose a file to upload.');
  }
  if (activeUploads >= 4) retryLater(res, 1);
  activeUploads++;
  uploadFile(req, res, error => {
    activeUploads--;
    if (error?.storageErrors?.length) console.error('Failed to clean up an incomplete upload.');
    if (error && /^(Multipart: Boundary not found|Malformed part header|Unexpected end of form)$/.test(error.message)) {
      return next(new PortalError(400, 'The upload was incomplete or malformed.'));
    }
    next(error);
  });
}

async function saveUpload(req, insert) {
  if (!req.file) throw new PortalError(400, 'Choose a file to upload.');
  try {
    checkCsrf(req);
    const name = Array.from(req.file.originalname.replace(/[\\/\x00-\x1f\x7f]/g, '_').trim())
      .slice(0, 180).join('') || 'download';
    insert(req.file.filename, name, req.file.size);
  } catch (error) {
    try {
      await rm(req.file.path, { force: true });
    } catch (cleanupError) {
      console.error('Failed to clean up an uncommitted upload.', cleanupError.code);
    }
    throw error;
  }
}

function download(file, res, next) {
  if (!file || !/^[a-f0-9]{32}$/.test(file.disk_name)) throw new PortalError(404, 'File unavailable.');
  res.type('application/octet-stream');
  res.download(file.disk_name, file.original_name, { root: uploadDir, dotfiles: 'deny' }, error => {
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
    'X-Frame-Options': 'DENY',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Referrer-Policy': 'same-origin'
  });
  if (publicOrigin) res.set('Strict-Transport-Security', 'max-age=31536000');
  res.locals.user = null;
  res.locals.csrf = '';

  const host = (req.get('host') || '').toLowerCase();
  const port = req.socket.localPort;
  const localHosts = [`127.0.0.1:${port}`, `localhost:${port}`];
  if (port === 80) localHosts.push('127.0.0.1', 'localhost');
  if (publicOrigin ? host !== publicOrigin.host : !localHosts.includes(host)) {
    throw new PortalError(400, 'Invalid request host.');
  }
  const origin = req.get('origin');
  if (req.method === 'POST' && (req.get('sec-fetch-site') === 'cross-site' ||
      (origin !== undefined && origin !== (publicOrigin?.origin ?? new URL('http://' + host).origin)))) {
    throw new PortalError(403, 'Open the portal directly and try again.');
  }
  next();
});
app.get('/static/style.css', (req, res) => {
  res.sendFile(path.join(__dirname, 'static', 'style.css'));
});
app.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  const token = readCookie(req, cookieName);
  const row = token && tokenPattern.test(token) ? findSession.get(sessionId(token), Date.now()) : null;
  req.session = row;
  req.user = row ? { id: row.user_id, role: row.role, fullName: row.full_name } : null;
  res.locals.user = req.user;
  res.locals.csrf = req.session?.csrf || '';
  next();
});
app.use(express.urlencoded({ extended: false, inflate: false, limit: '64kb', parameterLimit: 8 }));

app.get('/', (req, res) => {
  res.redirect(req.user?.role === 'administrator' ? '/teachers/new' : req.user ? '/courses' : '/login');
});

app.get('/login', (req, res) => {
  if (req.user) return res.redirect('/');
  prepareAccountForm(req, res);
  render(res, 'Log in', 'account', { mode: 'login', message: req.query.registered === '1' ? 'Account created. Log in to continue.' : '' });
});

app.post('/login', async (req, res) => {
  checkCsrf(req, true);
  const username = text(req.body.username);
  const password = req.body.password;
  if (!/^[a-z0-9_.-]{3,40}$/i.test(username) || typeof password !== 'string' || password.length > 128) {
    throw new PortalError(401, 'Invalid username or password.');
  }
  await runPasswordJob(res, async () => {
    const attempt = reserveAttempt([['login:ip:' + req.ip, 40], ['login:user:' + username.toLowerCase(), 10]]);
    if (attempt.retryAfter) retryLater(res, attempt.retryAfter);
    const user = db.prepare('SELECT id, password_hash FROM users WHERE username = ?').get(username);
    const result = await verifyPassword(password, user?.password_hash);
    if (!result.valid) throw new PortalError(401, 'Invalid username or password.');
    if (result.replacement) {
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?')
        .run(result.replacement, user.id, user.password_hash);
    }
    startSession(req, res, user.id);
    attempt.complete();
  });
  res.redirect(303, '/');
});

app.get('/register', (req, res) => {
  if (req.user) return res.redirect('/');
  prepareAccountForm(req, res);
  render(res, 'Student registration', 'account', { mode: 'register' });
});

app.post('/register', async (req, res) => {
  checkCsrf(req, true);
  const attempt = reserveAttempt([['register:ip:' + req.ip, 12]]);
  if (attempt.retryAfter) retryLater(res, attempt.retryAfter);
  await createAccount('student', req.body, res);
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
  await createAccount('teacher', req.body, res);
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
  ).get(resourceId(req.params.id), req.user.role, req.user.id, req.user.role, req.user.id);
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
  ).get(resourceId(req.params.id), req.user.role, req.user.id, req.user.role, req.user.id);
  download(file, res, next);
});

app.post('/submissions/:id/grade', allow('teacher'), (req, res) => {
  checkCsrf(req);
  const submission = db.prepare(
    'SELECT s.id, s.course_id FROM submissions s JOIN courses c ON c.id = s.course_id ' +
    'WHERE s.id = ? AND c.teacher_id = ?'
  ).get(resourceId(req.params.id), req.user.id);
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
  let status = Number.isInteger(error.status) && error.status >= 400 && error.status < 500 ? error.status : 500;
  let message = 'The request could not be completed.';
  if (error instanceof PortalError) message = error.message;
  else if (error instanceof multer.MulterError) {
    status = error.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
    message = status === 413 ? 'The file exceeds the 25 MiB upload limit.' : 'Upload exactly one file.';
  } else if (status === 404) message = 'File unavailable.';
  if (status === 500) console.error(error);
  res.set('Cache-Control', 'no-store');
  res.removeHeader('Content-Disposition');
  res.status(status).type('html');
  render(res, 'Request unsuccessful', null, { message });
});

function initialPassword(filename) {
  const password = randomBytes(24).toString('base64url');
  try {
    writeFileSync(filename, password + '\n', { flag: 'wx', mode: 0o600, flush: true });
    return password;
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
    return readFileSync(filename, 'utf8').trim();
  }
}

async function provisionAdministrator() {
  const findAdmin = db.prepare("SELECT 1 FROM users WHERE role = 'administrator'");
  if (findAdmin.get()) return;

  const configuredPassword = process.env.ADMIN_PASSWORD;
  const passwordFile = path.join(dataDir, 'admin-password.txt');
  db.exec('BEGIN IMMEDIATE');
  try {
    if (findAdmin.get()) {
      db.exec('COMMIT');
      return;
    }
    if (db.prepare('SELECT 1 FROM users WHERE username = ? OR email = ?').get('admin', 'admin@portal.invalid')) {
      throw new Error('The reserved administrator username or email is already in use.');
    }
    const password = configuredPassword ?? initialPassword(passwordFile);
    if (password.length < 12 || password.length > 128) {
      throw new Error('The initial administrator password must be 12–128 characters.');
    }
    db.prepare(
      "INSERT INTO users (role, full_name, email, username, password_hash) VALUES ('administrator', ?, ?, ?, ?)"
    ).run('Portal Administrator', 'admin@portal.invalid', 'admin', await hashPassword(password));
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
  if (configuredPassword === undefined) console.log('Initial administrator password saved in ' + passwordFile);
}

async function start() {
  await provisionAdministrator();
  expireSessions.run(Date.now());
  setInterval(() => {
    try {
      expireSessions.run(Date.now());
    } catch (error) {
      console.error('Failed to remove expired sessions.', error.code);
    }
  }, 60 * 60 * 1000).unref();
  const server = createServer({ headersTimeout: 10_000, requestTimeout: 300_000, connectionsCheckingInterval: 5_000 }, app);
  server.setTimeout(60_000);
  server.listen(Number(process.env.PORT ?? 3000), '127.0.0.1', () => {
    console.log('Student University Portal: ' + (publicOrigin?.origin ?? 'http://127.0.0.1:' + server.address().port));
  });
}

start().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
