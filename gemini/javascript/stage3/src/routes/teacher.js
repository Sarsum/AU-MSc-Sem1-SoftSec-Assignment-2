const express = require('express');
const { getDb } = require('../db/database');
const { requireRole, verifyCsrf } = require('../middleware/auth');
const { validateCourseFields } = require('../utils/validation');

const router = express.Router();

function loadTeacherCourses(db, teacherId) {
  return db
    .prepare(
      `SELECT c.id, c.title, c.description, c.created_at,
              (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id) AS student_count,
              (SELECT COUNT(*) FROM materials m WHERE m.course_id = c.id) AS material_count,
              (SELECT COUNT(*) FROM submissions s WHERE s.course_id = c.id) AS submission_count
       FROM courses c
       WHERE c.teacher_id = ?
       ORDER BY c.created_at DESC, c.id DESC`
    )
    .all(teacherId);
}

router.get('/teacher', requireRole('teacher'), (req, res) => {
  const db = getDb();
  const courses = loadTeacherCourses(db, req.user.id);

  return res.render('teacher/dashboard', {
    title: 'Teacher Dashboard',
    courses,
    errors: [],
    form: {
      title: '',
      description: ''
    }
  });
});

router.post('/courses', requireRole('teacher'), verifyCsrf, (req, res) => {
  const db = getDb();
  const { errors, values } = validateCourseFields({
    title: req.body.title,
    description: req.body.description
  });

  if (errors.length > 0) {
    const courses = loadTeacherCourses(db, req.user.id);
    return res.status(400).render('teacher/dashboard', {
      title: 'Teacher Dashboard',
      courses,
      errors,
      form: {
        title: values.title,
        description: values.description
      }
    });
  }

  const result = db
    .prepare('INSERT INTO courses (title, description, teacher_id) VALUES (?, ?, ?)')
    .run(values.title, values.description, req.user.id);

  req.setFlash('success', `Course "${values.title}" created successfully.`);
  return res.redirect(`/courses/${result.lastInsertRowid}`);
});

module.exports = router;
