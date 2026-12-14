'use strict';

const express = require('express');
const { db } = require('../db');
const { requireRole } = require('../security');
const { validateNewAccount } = require('../validation');
const { createUser } = require('../users');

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

router.post('/admin/teachers', requireRole('admin'), (req, res) => {
  const { values, password, errors } = validateNewAccount(req.body);
  const result = errors.length ? { errors } : createUser({ ...values, password, role: 'teacher' });
  if (result.errors) {
    return res.status(400).render('admin-dashboard', {
      title: 'Administration',
      teachers: listTeachers(),
      form: values,
      errors: result.errors,
    });
  }
  req.flash('success', `Teacher account "${values.username}" was created.`);
  return res.redirect('/admin');
});

module.exports = router;
