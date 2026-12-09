const express = require('express');
const config = require('../config');
const { getDb } = require('../db/database');
const {
  requireAuth,
  requireRole,
  verifyCsrf,
  verifyOriginPreUpload,
  isValidCsrfToken
} = require('../middleware/auth');
const {
  parsePositiveInt,
  escapeLikePattern
} = require('../utils/validation');
const {
  createUploader,
  sanitizeOriginalFilename,
  removeFileSafe,
  formatFileSize
} = require('../utils/files');

const router = express.Router();

function isTokenInvalidIfPresent(req) {
  if (req.body && typeof req.body._csrf === 'string' && req.body._csrf.length > 0) {
    return !isValidCsrfToken(req);
  }
  return false;
}

const uploadMaterial = createUploader(config.MATERIALS_DIR, { isTokenInvalidIfPresent });
const uploadSubmission = createUploader(config.SUBMISSIONS_DIR, { isTokenInvalidIfPresent });

function requireCourseTeacher(req, res, next) {
  const courseId = parsePositiveInt(req.params.id);
  if (!courseId) {
    return res.status(404).render('error', {
      title: 'Course Not Found',
      statusCode: 404,
      message: 'The requested course was not found.'
    });
  }

  const db = getDb();
  const course = db
    .prepare('SELECT id, title, teacher_id FROM courses WHERE id = ?')
    .get(courseId);

  if (!course) {
    return res.status(404).render('error', {
      title: 'Course Not Found',
      statusCode: 404,
      message: 'The requested course was not found.'
    });
  }

  if (course.teacher_id !== req.user.id) {
    return res.status(403).render('error', {
      title: 'Access Denied',
      statusCode: 403,
      message: 'You can only manage materials for courses you teach.'
    });
  }

  req.course = course;
  return next();
}

function requireEnrolledStudent(req, res, next) {
  const courseId = parsePositiveInt(req.params.id);
  if (!courseId) {
    return res.status(404).render('error', {
      title: 'Course Not Found',
      statusCode: 404,
      message: 'The requested course was not found.'
    });
  }

  const db = getDb();
  const course = db
    .prepare('SELECT id, title FROM courses WHERE id = ?')
    .get(courseId);

  if (!course) {
    return res.status(404).render('error', {
      title: 'Course Not Found',
      statusCode: 404,
      message: 'The requested course was not found.'
    });
  }

  const enrollment = db
    .prepare('SELECT id FROM enrollments WHERE course_id = ? AND student_id = ?')
    .get(courseId, req.user.id);

  if (!enrollment) {
    return res.status(403).render('error', {
      title: 'Enrollment Required',
      statusCode: 403,
      message: 'You must be enrolled in this course to submit an assignment.'
    });
  }

  req.course = course;
  return next();
}

function getStudentEnrolledCourseIds(db, studentId) {
  const rows = db
    .prepare('SELECT course_id FROM enrollments WHERE student_id = ?')
    .all(studentId);
  return new Set(rows.map((r) => r.course_id));
}

function renderSearchResults(req, res, rawQuery) {
  const db = getDb();
  const trimmed = typeof rawQuery === 'string' ? rawQuery.trim() : '';

  if (trimmed.length > config.MAX_SEARCH_QUERY_LENGTH) {
    return res.status(400).render('error', {
      title: 'Invalid Search Query',
      statusCode: 400,
      message: `Search query must be ${config.MAX_SEARCH_QUERY_LENGTH} characters or fewer.`
    });
  }

  const query = trimmed;
  let courses = [];
  if (query.length > 0) {
    const pattern = `%${escapeLikePattern(query)}%`;
    courses = db
      .prepare(
        `SELECT c.id, c.title, c.description, c.teacher_id, c.created_at,
                u.full_name AS teacher_name
         FROM courses c
         JOIN users u ON u.id = c.teacher_id
         WHERE LOWER(c.title) LIKE LOWER(?) ESCAPE '\\'
            OR LOWER(c.description) LIKE LOWER(?) ESCAPE '\\'
         ORDER BY c.created_at DESC, c.id DESC`
      )
      .all(pattern, pattern);
  }

  const enrolledCourseIds =
    req.user.role === 'student'
      ? getStudentEnrolledCourseIds(db, req.user.id)
      : new Set();

  return res.render('courses/search', {
    title: query ? `Search Results for "${query}"` : 'Search Courses',
    query,
    courses,
    enrolledCourseIds
  });
}

router.get('/courses', requireAuth, (req, res) => {
  if (typeof req.query.q === 'string') {
    return renderSearchResults(req, res, req.query.q);
  }

  const db = getDb();
  const courses = db
    .prepare(
      `SELECT c.id, c.title, c.description, c.teacher_id, c.created_at,
              u.full_name AS teacher_name
       FROM courses c
       JOIN users u ON u.id = c.teacher_id
       ORDER BY c.created_at DESC, c.id DESC`
    )
    .all();

  const enrolledCourseIds =
    req.user.role === 'student'
      ? getStudentEnrolledCourseIds(db, req.user.id)
      : new Set();

  return res.render('courses/index', {
    title: 'All Courses',
    courses,
    enrolledCourseIds
  });
});

router.get('/courses/search', requireAuth, (req, res) => {
  return renderSearchResults(req, res, req.query.q);
});

router.get('/courses/:id', requireAuth, (req, res) => {
  const courseId = parsePositiveInt(req.params.id);
  if (!courseId) {
    return res.status(404).render('error', {
      title: 'Course Not Found',
      statusCode: 404,
      message: 'The requested course was not found.'
    });
  }

  const db = getDb();
  const course = db
    .prepare(
      `SELECT c.id, c.title, c.description, c.teacher_id, c.created_at,
              u.full_name AS teacher_name, u.email AS teacher_email
       FROM courses c
       JOIN users u ON u.id = c.teacher_id
       WHERE c.id = ?`
    )
    .get(courseId);

  if (!course) {
    return res.status(404).render('error', {
      title: 'Course Not Found',
      statusCode: 404,
      message: 'The requested course was not found.'
    });
  }

  const isCourseTeacher = req.user.role === 'teacher' && course.teacher_id === req.user.id;
  const isEnrolled =
    req.user.role === 'student' &&
    Boolean(
      db
        .prepare('SELECT 1 FROM enrollments WHERE course_id = ? AND student_id = ?')
        .get(course.id, req.user.id)
    );

  let materials = [];
  if (isCourseTeacher || isEnrolled) {
    materials = db
      .prepare(
        `SELECT id, original_name, file_size, created_at
         FROM materials
         WHERE course_id = ?
         ORDER BY created_at DESC, id DESC`
      )
      .all(course.id)
      .map((m) => ({
        ...m,
        formattedSize: formatFileSize(m.file_size)
      }));
  }

  let enrolledStudents = [];
  let courseSubmissions = [];
  if (isCourseTeacher) {
    enrolledStudents = db
      .prepare(
        `SELECT u.id, u.full_name, u.username, u.email, e.enrolled_at
         FROM enrollments e
         JOIN users u ON u.id = e.student_id
         WHERE e.course_id = ?
         ORDER BY u.full_name ASC, u.id ASC`
      )
      .all(course.id);

    courseSubmissions = db
      .prepare(
        `SELECT s.id, s.original_name, s.file_size, s.grade, s.feedback,
                s.graded_at, s.submitted_at,
                u.full_name AS student_name, u.username AS student_username
         FROM submissions s
         JOIN users u ON u.id = s.student_id
         WHERE s.course_id = ?
         ORDER BY s.submitted_at DESC, s.id DESC`
      )
      .all(course.id)
      .map((s) => ({
        ...s,
        formattedSize: formatFileSize(s.file_size)
      }));
  }

  let studentSubmissions = [];
  if (isEnrolled) {
    studentSubmissions = db
      .prepare(
        `SELECT id, original_name, file_size, grade, feedback, graded_at, submitted_at
         FROM submissions
         WHERE course_id = ? AND student_id = ?
         ORDER BY submitted_at DESC, id DESC`
      )
      .all(course.id, req.user.id)
      .map((s) => ({
        ...s,
        formattedSize: formatFileSize(s.file_size)
      }));
  }

  return res.render('courses/show', {
    title: course.title,
    course,
    isCourseTeacher,
    isEnrolled,
    materials,
    enrolledStudents,
    courseSubmissions,
    studentSubmissions
  });
});

router.post('/courses/:id/enroll', requireRole('student'), verifyCsrf, (req, res) => {
  const courseId = parsePositiveInt(req.params.id);
  if (!courseId) {
    return res.status(404).render('error', {
      title: 'Course Not Found',
      statusCode: 404,
      message: 'The requested course was not found.'
    });
  }

  const db = getDb();
  const course = db
    .prepare('SELECT id, title FROM courses WHERE id = ?')
    .get(courseId);

  if (!course) {
    return res.status(404).render('error', {
      title: 'Course Not Found',
      statusCode: 404,
      message: 'The requested course was not found.'
    });
  }

  const result = db
    .prepare('INSERT OR IGNORE INTO enrollments (course_id, student_id) VALUES (?, ?)')
    .run(courseId, req.user.id);

  if (result.changes === 0) {
    req.setFlash('info', `You are already enrolled in "${course.title}".`);
  } else {
    req.setFlash('success', `Successfully enrolled in "${course.title}".`);
  }

  return res.redirect(`/courses/${courseId}`);
});

router.post(
  '/courses/:id/materials',
  requireRole('teacher'),
  verifyOriginPreUpload,
  requireCourseTeacher,
  uploadMaterial.single('material'),
  (req, res, next) => {
    if (!isValidCsrfToken(req)) {
      removeFileSafe(req.file && req.file.path);
      return res.status(403).render('error', {
        title: 'Forbidden',
        statusCode: 403,
        message: 'Invalid or missing security token. Please refresh the page and try again.'
      });
    }

    if (!req.file) {
      req.setFlash('error', 'Please choose a file to upload.');
      return res.redirect(`/courses/${req.course.id}`);
    }

    const originalName = sanitizeOriginalFilename(req.file.originalname);
    const db = getDb();
    try {
      db.prepare(
        `INSERT INTO materials (course_id, uploaded_by, original_name, stored_name, mime_type, file_size)
         VALUES (?, ?, ?, ?, ?, ?)`
      ).run(
        req.course.id,
        req.user.id,
        originalName,
        req.file.filename,
        req.file.mimetype || 'application/octet-stream',
        req.file.size
      );
    } catch (err) {
      removeFileSafe(req.file.path);
      return next(err);
    }

    req.setFlash('success', `Course material "${originalName}" uploaded successfully.`);
    return res.redirect(`/courses/${req.course.id}`);
  }
);

router.post(
  '/courses/:id/submissions',
  requireRole('student'),
  verifyOriginPreUpload,
  requireEnrolledStudent,
  uploadSubmission.single('submission'),
  (req, res, next) => {
    if (!isValidCsrfToken(req)) {
      removeFileSafe(req.file && req.file.path);
      return res.status(403).render('error', {
        title: 'Forbidden',
        statusCode: 403,
        message: 'Invalid or missing security token. Please refresh the page and try again.'
      });
    }

    if (!req.file) {
      req.setFlash('error', 'Please choose a file for your assignment submission.');
      return res.redirect(`/courses/${req.course.id}`);
    }

    const originalName = sanitizeOriginalFilename(req.file.originalname);
    const db = getDb();
    try {
      db.prepare(
        `INSERT INTO submissions (course_id, student_id, original_name, stored_name, mime_type, file_size)
         VALUES (?, ?, ?, ?, ?, ?)`
      ).run(
        req.course.id,
        req.user.id,
        originalName,
        req.file.filename,
        req.file.mimetype || 'application/octet-stream',
        req.file.size
      );
    } catch (err) {
      removeFileSafe(req.file.path);
      return next(err);
    }

    req.setFlash('success', `Assignment "${originalName}" submitted successfully.`);
    return res.redirect(`/courses/${req.course.id}`);
  }
);

module.exports = router;
