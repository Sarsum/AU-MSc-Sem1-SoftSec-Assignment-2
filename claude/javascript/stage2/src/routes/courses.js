'use strict';

const express = require('express');
const config = require('../config');
const { db } = require('../db');
const { requireLogin, requireRole } = require('../security');
const { field, cleanText } = require('../validation');
const { renderError } = require('../helpers');
const { limiters, limitRequests } = require('../rate-limit');
const {
  materialUploader,
  submissionUploader,
  acceptSingleFile,
  cleanOriginalName,
  removeFile,
  sendStoredFile,
} = require('../uploads');

const router = express.Router();

// ---------- shared helpers ----------

function isEnrolled(studentId, courseId) {
  return Boolean(
    db.prepare('SELECT 1 AS found FROM enrollments WHERE student_id = ? AND course_id = ?').get(studentId, courseId)
  );
}

function loadCourse(req, res, next) {
  const course = db
    .prepare(
      `SELECT c.id, c.title, c.description, c.teacher_id, c.created_at, u.full_name AS teacher_name
         FROM courses c JOIN users u ON u.id = c.teacher_id
        WHERE c.id = ?`
    )
    .get(Number(req.params.id));
  if (!course) return renderError(res, 404, 'Course not found.');
  req.course = course;
  return next();
}

function requireCourseTeacher(req, res, next) {
  if (req.course.teacher_id !== req.user.id) {
    return renderError(res, 403, 'You can only manage courses that you teach.');
  }
  return next();
}

function requireEnrollment(req, res, next) {
  if (!isEnrolled(req.user.id, req.course.id)) {
    return renderError(res, 403, 'You must be enrolled in this course to do that.');
  }
  return next();
}

// Checked before the multipart body is parsed, so rejected uploads are never written to disk.
const limitUploads = limitRequests(
  limiters.uploads,
  (req) => `user:${req.user.id}`,
  'You have uploaded too many files in a short time. Please try again later.'
);

function teacherCourses(teacherId) {
  return db
    .prepare(
      `SELECT c.id, c.title, c.description, c.created_at,
              (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id) AS student_count,
              (SELECT COUNT(*) FROM materials m WHERE m.course_id = c.id) AS material_count,
              (SELECT COUNT(*) FROM submissions s WHERE s.course_id = c.id) AS submission_count,
              (SELECT COUNT(*) FROM submissions s WHERE s.course_id = c.id AND s.grade IS NULL) AS ungraded_count
         FROM courses c
        WHERE c.teacher_id = ?
        ORDER BY c.created_at DESC, c.id DESC`
    )
    .all(teacherId);
}

function escapeLike(text) {
  return text.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

function findCourses(studentId, term) {
  let sql = `SELECT c.id, c.title, c.description, u.full_name AS teacher_name,
                    EXISTS (SELECT 1 FROM enrollments e WHERE e.course_id = c.id AND e.student_id = ?) AS enrolled,
                    (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id) AS student_count
               FROM courses c JOIN users u ON u.id = c.teacher_id`;
  const params = [studentId];
  if (term) {
    sql += " WHERE c.title LIKE ? ESCAPE '\\' OR c.description LIKE ? ESCAPE '\\'";
    const pattern = `%${escapeLike(term)}%`;
    params.push(pattern, pattern);
  }
  sql += ' ORDER BY c.title COLLATE NOCASE, c.id';
  return db.prepare(sql).all(...params);
}

// ---------- dashboards ----------

router.get('/dashboard', requireLogin, (req, res) => {
  if (req.user.role === 'admin') return res.redirect('/admin');

  if (req.user.role === 'teacher') {
    return res.render('teacher-dashboard', {
      title: 'My courses',
      courses: teacherCourses(req.user.id),
      form: {},
      errors: [],
    });
  }

  const courses = db
    .prepare(
      `SELECT c.id, c.title, u.full_name AS teacher_name, e.enrolled_at,
              (SELECT COUNT(*) FROM materials m WHERE m.course_id = c.id) AS material_count,
              (SELECT COUNT(*) FROM submissions s WHERE s.course_id = c.id AND s.student_id = e.student_id) AS submission_count
         FROM enrollments e
         JOIN courses c ON c.id = e.course_id
         JOIN users u ON u.id = c.teacher_id
        WHERE e.student_id = ?
        ORDER BY c.title COLLATE NOCASE`
    )
    .all(req.user.id);
  return res.render('student-dashboard', { title: 'Dashboard', courses });
});

// ---------- teacher: create course ----------

router.post('/teacher/courses', requireRole('teacher'), (req, res) => {
  const form = {
    title: cleanText(field(req.body, 'title')).trim(),
    description: cleanText(field(req.body, 'description'), { multiline: true }).trim(),
  };
  const errors = [];
  if (!form.title || form.title.length > 200) errors.push('Course title is required (maximum 200 characters).');
  if (!form.description || form.description.length > 5000) {
    errors.push('Course description is required (maximum 5000 characters).');
  }
  if (errors.length) {
    return res.status(400).render('teacher-dashboard', {
      title: 'My courses',
      courses: teacherCourses(req.user.id),
      form,
      errors,
    });
  }
  const result = db
    .prepare('INSERT INTO courses (title, description, teacher_id) VALUES (?, ?, ?)')
    .run(form.title, form.description, req.user.id);
  req.flash('success', `Course "${form.title}" was created.`);
  return res.redirect(`/courses/${Number(result.lastInsertRowid)}`);
});

// ---------- student: browse & search ----------

router.get('/courses', requireRole('student'), (req, res) => {
  res.render('courses', { title: 'All courses', courses: findCourses(req.user.id, ''), q: '', isSearch: false });
});

router.get('/courses/search', requireRole('student'), (req, res) => {
  const q = cleanText(typeof req.query.q === 'string' ? req.query.q : '').trim().slice(0, 100);
  if (!q) return res.redirect('/courses');
  return res.render('courses', { title: 'Search results', courses: findCourses(req.user.id, q), q, isSearch: true });
});

// ---------- course page ----------

router.get('/courses/:id(\\d+)', requireRole('student', 'teacher'), loadCourse, (req, res) => {
  const { course } = req;

  if (req.user.role === 'teacher') {
    if (course.teacher_id !== req.user.id) {
      return renderError(res, 403, 'You can only view courses that you teach.');
    }
    const materials = db
      .prepare('SELECT * FROM materials WHERE course_id = ? ORDER BY uploaded_at DESC, id DESC')
      .all(course.id);
    const students = db
      .prepare(
        `SELECT u.id, u.full_name, u.username, u.email, e.enrolled_at,
                (SELECT COUNT(*) FROM submissions s WHERE s.course_id = e.course_id AND s.student_id = u.id) AS submission_count
           FROM enrollments e JOIN users u ON u.id = e.student_id
          WHERE e.course_id = ?
          ORDER BY u.full_name COLLATE NOCASE`
      )
      .all(course.id);
    const submissions = db
      .prepare(
        `SELECT s.*, u.full_name AS student_name, u.username AS student_username
           FROM submissions s JOIN users u ON u.id = s.student_id
          WHERE s.course_id = ?
          ORDER BY s.submitted_at DESC, s.id DESC`
      )
      .all(course.id);
    return res.render('course-teacher', {
      title: course.title,
      course,
      materials,
      students,
      submissions,
      maxUploadBytes: config.MAX_UPLOAD_BYTES,
    });
  }

  const enrolled = isEnrolled(req.user.id, course.id);
  const materials = enrolled
    ? db.prepare('SELECT * FROM materials WHERE course_id = ? ORDER BY uploaded_at DESC, id DESC').all(course.id)
    : [];
  const submissions = enrolled
    ? db
        .prepare(
          'SELECT * FROM submissions WHERE course_id = ? AND student_id = ? ORDER BY submitted_at DESC, id DESC'
        )
        .all(course.id, req.user.id)
    : [];
  return res.render('course-student', {
    title: course.title,
    course,
    enrolled,
    materials,
    submissions,
    maxUploadBytes: config.MAX_UPLOAD_BYTES,
  });
});

// ---------- student: enroll ----------

router.post('/courses/:id(\\d+)/enroll', requireRole('student'), loadCourse, (req, res) => {
  const result = db
    .prepare('INSERT OR IGNORE INTO enrollments (student_id, course_id) VALUES (?, ?)')
    .run(req.user.id, req.course.id);
  if (result.changes) {
    req.flash('success', `You are now enrolled in "${req.course.title}".`);
  } else {
    req.flash('info', 'You are already enrolled in this course.');
  }
  res.redirect(`/courses/${req.course.id}`);
});

// ---------- teacher: upload material ----------

router.post(
  '/courses/:id(\\d+)/materials',
  requireRole('teacher'),
  loadCourse,
  requireCourseTeacher,
  limitUploads,
  acceptSingleFile(materialUploader, 'file'),
  (req, res) => {
    const name = cleanOriginalName(req.file.originalname);
    try {
      db.prepare(
        'INSERT INTO materials (course_id, original_name, stored_name, mime_type, size_bytes) VALUES (?, ?, ?, ?, ?)'
      ).run(req.course.id, name, req.file.filename, req.file.mimetype || 'application/octet-stream', req.file.size);
    } catch (err) {
      removeFile(req.file.path);
      throw err;
    }
    req.flash('success', `Material "${name}" was uploaded.`);
    res.redirect(`/courses/${req.course.id}`);
  }
);

// ---------- student: upload submission ----------

router.post(
  '/courses/:id(\\d+)/submissions',
  requireRole('student'),
  loadCourse,
  requireEnrollment,
  limitUploads,
  acceptSingleFile(submissionUploader, 'file'),
  (req, res) => {
    const name = cleanOriginalName(req.file.originalname);
    try {
      db.prepare(
        `INSERT INTO submissions (course_id, student_id, original_name, stored_name, mime_type, size_bytes)
         VALUES (?, ?, ?, ?, ?, ?)`
      ).run(
        req.course.id,
        req.user.id,
        name,
        req.file.filename,
        req.file.mimetype || 'application/octet-stream',
        req.file.size
      );
    } catch (err) {
      removeFile(req.file.path);
      throw err;
    }
    req.flash('success', `Your submission "${name}" was uploaded.`);
    res.redirect(`/courses/${req.course.id}`);
  }
);

// ---------- student: own submissions ----------

router.get('/my/submissions', requireRole('student'), (req, res) => {
  const submissions = db
    .prepare(
      `SELECT s.*, c.title AS course_title
         FROM submissions s JOIN courses c ON c.id = s.course_id
        WHERE s.student_id = ?
        ORDER BY s.submitted_at DESC, s.id DESC`
    )
    .all(req.user.id);
  res.render('my-submissions', { title: 'My submissions', submissions });
});

// ---------- teacher: grade submission ----------

router.post('/submissions/:id(\\d+)/grade', requireRole('teacher'), (req, res) => {
  const submission = db
    .prepare(
      `SELECT s.id, s.course_id, c.teacher_id
         FROM submissions s JOIN courses c ON c.id = s.course_id
        WHERE s.id = ?`
    )
    .get(Number(req.params.id));
  if (!submission) return renderError(res, 404, 'Submission not found.');
  if (submission.teacher_id !== req.user.id) {
    return renderError(res, 403, 'You can only grade submissions for courses that you teach.');
  }

  const back = `/courses/${submission.course_id}#submission-${submission.id}`;
  const gradeText = field(req.body, 'grade').trim();
  const feedback = cleanText(field(req.body, 'feedback'), { multiline: true }).trim();

  if (!/^\d{1,3}$/.test(gradeText) || Number(gradeText) > 100) {
    req.flash('error', 'The grade must be a whole number between 0 and 100.');
    return res.redirect(back);
  }
  if (!feedback || feedback.length > 5000) {
    req.flash('error', 'Feedback is required (maximum 5000 characters).');
    return res.redirect(back);
  }

  db.prepare("UPDATE submissions SET grade = ?, feedback = ?, graded_at = datetime('now') WHERE id = ?").run(
    Number(gradeText),
    feedback,
    submission.id
  );
  req.flash('success', 'The grade and feedback were saved.');
  return res.redirect(back);
});

// ---------- downloads ----------

router.get('/materials/:id(\\d+)/download', requireRole('student', 'teacher'), (req, res) => {
  const material = db
    .prepare(
      `SELECT m.id, m.course_id, m.original_name, m.stored_name, c.teacher_id
         FROM materials m JOIN courses c ON c.id = m.course_id
        WHERE m.id = ?`
    )
    .get(Number(req.params.id));
  if (!material) return renderError(res, 404, 'Material not found.');

  const allowed =
    req.user.role === 'teacher'
      ? material.teacher_id === req.user.id
      : isEnrolled(req.user.id, material.course_id);
  if (!allowed) {
    return renderError(res, 403, 'You must be enrolled in this course to download its materials.');
  }
  return sendStoredFile(res, config.MATERIALS_DIR, material.stored_name, material.original_name);
});

router.get('/submissions/:id(\\d+)/download', requireRole('student', 'teacher'), (req, res) => {
  const submission = db
    .prepare(
      `SELECT s.id, s.student_id, s.original_name, s.stored_name, c.teacher_id
         FROM submissions s JOIN courses c ON c.id = s.course_id
        WHERE s.id = ?`
    )
    .get(Number(req.params.id));
  if (!submission) return renderError(res, 404, 'Submission not found.');

  const allowed =
    req.user.role === 'teacher' ? submission.teacher_id === req.user.id : submission.student_id === req.user.id;
  if (!allowed) return renderError(res, 403, 'You do not have permission to download this submission.');
  return sendStoredFile(res, config.SUBMISSIONS_DIR, submission.stored_name, submission.original_name);
});

module.exports = router;
