const fs = require('fs');
const express = require('express');
const config = require('../config');
const { getDb } = require('../db/database');
const { requireAuth, requireRole, verifyCsrf } = require('../middleware/auth');
const { resolveSafeUploadPath } = require('../utils/files');
const { parsePositiveInt, validateGradeAndFeedback } = require('../utils/validation');

const router = express.Router();

router.get('/materials/:id/download', requireAuth, (req, res) => {
  const materialId = parsePositiveInt(req.params.id);
  if (!materialId) {
    return res.status(404).render('error', {
      title: 'File Not Found',
      statusCode: 404,
      message: 'The requested course material was not found.'
    });
  }

  const db = getDb();
  const material = db
    .prepare(
      `SELECT m.id, m.course_id, m.original_name, m.stored_name, c.teacher_id
       FROM materials m
       JOIN courses c ON c.id = m.course_id
       WHERE m.id = ?`
    )
    .get(materialId);

  if (!material) {
    return res.status(404).render('error', {
      title: 'File Not Found',
      statusCode: 404,
      message: 'The requested course material was not found.'
    });
  }

  let authorized = false;
  if (req.user.role === 'teacher' && material.teacher_id === req.user.id) {
    authorized = true;
  } else if (req.user.role === 'student') {
    const enrolled = db
      .prepare('SELECT 1 FROM enrollments WHERE course_id = ? AND student_id = ?')
      .get(material.course_id, req.user.id);
    authorized = Boolean(enrolled);
  }

  if (!authorized) {
    return res.status(403).render('error', {
      title: 'Access Denied',
      statusCode: 403,
      message: 'You do not have permission to download this course material.'
    });
  }

  const filePath = resolveSafeUploadPath(config.MATERIALS_DIR, material.stored_name);
  if (!filePath || !fs.existsSync(filePath)) {
    return res.status(404).render('error', {
      title: 'File Not Found',
      statusCode: 404,
      message: 'The file could not be located on the server.'
    });
  }

  return res.download(filePath, material.original_name);
});

router.get('/submissions/:id/download', requireAuth, (req, res) => {
  const submissionId = parsePositiveInt(req.params.id);
  if (!submissionId) {
    return res.status(404).render('error', {
      title: 'File Not Found',
      statusCode: 404,
      message: 'The requested submission was not found.'
    });
  }

  const db = getDb();
  const submission = db
    .prepare(
      `SELECT s.id, s.course_id, s.student_id, s.original_name, s.stored_name, c.teacher_id
       FROM submissions s
       JOIN courses c ON c.id = s.course_id
       WHERE s.id = ?`
    )
    .get(submissionId);

  if (!submission) {
    return res.status(404).render('error', {
      title: 'File Not Found',
      statusCode: 404,
      message: 'The requested submission was not found.'
    });
  }

  const isTeacherOwner = req.user.role === 'teacher' && submission.teacher_id === req.user.id;
  const isSubmittingStudent = req.user.role === 'student' && submission.student_id === req.user.id;

  if (!isTeacherOwner && !isSubmittingStudent) {
    return res.status(403).render('error', {
      title: 'Access Denied',
      statusCode: 403,
      message: 'You do not have permission to download this submission.'
    });
  }

  const filePath = resolveSafeUploadPath(config.SUBMISSIONS_DIR, submission.stored_name);
  if (!filePath || !fs.existsSync(filePath)) {
    return res.status(404).render('error', {
      title: 'File Not Found',
      statusCode: 404,
      message: 'The submission file could not be located on the server.'
    });
  }

  return res.download(filePath, submission.original_name);
});

router.post('/submissions/:id/grade', requireRole('teacher'), verifyCsrf, (req, res) => {
  const submissionId = parsePositiveInt(req.params.id);
  if (!submissionId) {
    return res.status(404).render('error', {
      title: 'Submission Not Found',
      statusCode: 404,
      message: 'The requested submission was not found.'
    });
  }

  const db = getDb();
  const submission = db
    .prepare(
      `SELECT s.id, s.course_id, c.teacher_id
       FROM submissions s
       JOIN courses c ON c.id = s.course_id
       WHERE s.id = ?`
    )
    .get(submissionId);

  if (!submission) {
    return res.status(404).render('error', {
      title: 'Submission Not Found',
      statusCode: 404,
      message: 'The requested submission was not found.'
    });
  }

  if (submission.teacher_id !== req.user.id) {
    return res.status(403).render('error', {
      title: 'Access Denied',
      statusCode: 403,
      message: 'You can only grade submissions for courses you teach.'
    });
  }

  const validation = validateGradeAndFeedback({
    grade: req.body.grade,
    feedback: req.body.feedback
  });

  if (validation.error) {
    req.setFlash('error', validation.error);
    return res.redirect(`/courses/${submission.course_id}`);
  }

  db.prepare(
    `UPDATE submissions
     SET grade = ?, feedback = ?, graded_by = ?, graded_at = datetime('now')
     WHERE id = ?`
  ).run(validation.grade, validation.feedback, req.user.id, submission.id);

  req.setFlash('success', 'Grade and feedback saved.');
  return res.redirect(`/courses/${submission.course_id}`);
});

module.exports = router;
