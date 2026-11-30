const express = require('express');
const bcrypt = require('bcryptjs');
const { getDb } = require('../db/database');
const { requireRole, verifyCsrf } = require('../middleware/auth');
const { validateUserFields } = require('../utils/validation');

const router = express.Router();

function loadAdminDashboardData(db) {
  const teachers = db
    .prepare(
      `SELECT u.id, u.full_name, u.email, u.username, u.created_at,
              COUNT(c.id) AS course_count
       FROM users u
       LEFT JOIN courses c ON c.teacher_id = u.id
       WHERE u.role = 'teacher'
       GROUP BY u.id
       ORDER BY u.created_at DESC, u.id DESC`
    )
    .all();

  const counts = db
    .prepare(
      `SELECT
        (SELECT COUNT(*) FROM users WHERE role = 'teacher') AS teacherCount,
        (SELECT COUNT(*) FROM users WHERE role = 'student') AS studentCount,
        (SELECT COUNT(*) FROM courses) AS courseCount`
    )
    .get();

  return { teachers, counts };
}

router.get('/admin', requireRole('administrator'), (req, res) => {
  const db = getDb();
  const { teachers, counts } = loadAdminDashboardData(db);

  return res.render('admin/dashboard', {
    title: 'Administrator Dashboard',
    teachers,
    counts,
    errors: [],
    form: {
      fullName: '',
      email: '',
      username: ''
    }
  });
});

router.post('/admin/teachers', requireRole('administrator'), verifyCsrf, (req, res) => {
  const db = getDb();
  const { errors, values } = validateUserFields({
    fullName: req.body.full_name,
    email: req.body.email,
    username: req.body.username,
    password: req.body.password
  });

  const form = {
    fullName: values.fullName,
    email: values.email,
    username: values.username
  };

  if (errors.length > 0) {
    const { teachers, counts } = loadAdminDashboardData(db);
    return res.status(400).render('admin/dashboard', {
      title: 'Administrator Dashboard',
      teachers,
      counts,
      errors,
      form
    });
  }

  const existing = db
    .prepare('SELECT id, username, email FROM users WHERE username = ? OR email = ? LIMIT 1')
    .get(values.username, values.email);

  if (existing) {
    const conflictMessage =
      existing.username === values.username
        ? 'That username is already in use.'
        : 'That email address is already in use.';
    const { teachers, counts } = loadAdminDashboardData(db);
    return res.status(409).render('admin/dashboard', {
      title: 'Administrator Dashboard',
      teachers,
      counts,
      errors: [conflictMessage],
      form
    });
  }

  const passwordHash = bcrypt.hashSync(values.password, 10);
  db.prepare(
    `INSERT INTO users (full_name, email, username, password_hash, role)
     VALUES (?, ?, ?, ?, 'teacher')`
  ).run(values.fullName, values.email, values.username, passwordHash);

  req.setFlash('success', `Teacher account "${values.username}" created successfully.`);
  return res.redirect('/admin');
});

module.exports = router;
