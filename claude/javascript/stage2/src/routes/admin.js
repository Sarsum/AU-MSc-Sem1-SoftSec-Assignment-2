'use strict';

const express = require('express');
const { db } = require('../db');
const { requireRole } = require('../security');
const { validateNewAccount } = require('../validation');
const { createUser } = require('../users');
const { asyncHandler } = require('../helpers');

const router = express.Router();

function listTeachers() {
  return db
    .prepare(
      `SELECT u.id, u.full_name, u.email, u.username, u.created_at,
              (SELECT COUNT(*) FROM courses c WHERE c.teacher_id = u.id) AS course_count
         FROM users u
        WHERE u.role = 'teacher'
        ORDER BY u.full_name COLLATE NOCASE`
    )
    .all();
}

router.get('/admin', requireRole('admin'), (req, res) => {
  res.render('admin-dashboard', { title: 'Administration', teachers: listTeachers(), form: {}, errors: [] });
});

router.post(
  '/admin/teachers',
  requireRole('admin'),
  asyncHandler(async (req, res) => {
    const { values, password, errors } = validateNewAccount(req.body);
    // The administrator knows the initial password, so the teacher must replace it at first login.
    const result = errors.length
      ? { errors }
      : await createUser({ ...values, password, role: 'teacher', mustChangePassword: true });
    if (result.errors) {
      return res.status(400).render('admin-dashboard', {
        title: 'Administration',
        teachers: listTeachers(),
        form: values,
        errors: result.errors,
      });
    }
    req.flash(
      'success',
      `Teacher account "${values.username}" was created. The teacher will be asked to choose a new password at first login.`
    );
    return res.redirect('/admin');
  })
);

module.exports = router;
