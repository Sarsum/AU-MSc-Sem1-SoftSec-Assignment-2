const express = require('express');
const { getDb } = require('../db/database');
const { requireRole } = require('../middleware/auth');
const { formatFileSize } = require('../utils/files');

const router = express.Router();

router.get('/student', requireRole('student'), (req, res) => {
  const db = getDb();

  const enrolledCourses = db
    .prepare(
      `SELECT c.id, c.title, c.description, u.full_name AS teacher_name, e.enrolled_at,
              (SELECT COUNT(*) FROM materials m WHERE m.course_id = c.id) AS material_count
       FROM enrollments e
       JOIN courses c ON c.id = e.course_id
       JOIN users u ON u.id = c.teacher_id
       WHERE e.student_id = ?
       ORDER BY e.enrolled_at DESC, c.id DESC`
    )
    .all(req.user.id);

  const submissions = db
    .prepare(
      `SELECT s.id, s.course_id, c.title AS course_title, s.original_name, s.file_size,
              s.grade, s.feedback, s.graded_at, s.submitted_at
       FROM submissions s
       JOIN courses c ON c.id = s.course_id
       WHERE s.student_id = ?
       ORDER BY s.submitted_at DESC, s.id DESC`
    )
    .all(req.user.id)
    .map((sub) => ({
      ...sub,
      formattedSize: formatFileSize(sub.file_size)
    }));

  return res.render('student/dashboard', {
    title: 'Student Dashboard',
    enrolledCourses,
    submissions
  });
});

module.exports = router;
