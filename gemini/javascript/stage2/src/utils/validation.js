const COMMON_WEAK_PASSWORDS = new Set([
  'password',
  'password1',
  '12345678',
  '123456789',
  '1234567890',
  'qwerty123',
  'qwertyui',
  'letmein1',
  'welcome1',
  'admin123',
  'iloveyou',
  'sunshine1'
]);

function parsePositiveInt(value) {
  if (typeof value !== 'string' && typeof value !== 'number') {
    return null;
  }
  const str = String(value).trim();
  if (!/^\d+$/.test(str)) {
    return null;
  }
  const num = Number.parseInt(str, 10);
  return Number.isSafeInteger(num) && num > 0 ? num : null;
}

function escapeLikePattern(input) {
  return input.replace(/[\\%_]/g, '\\$&');
}

function hasControlChars(str, allowNewlines = false) {
  if (allowNewlines) {
    return /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(str);
  }
  return /[\x00-\x1f\x7f]/.test(str);
}

function validatePasswordStrength(rawPassword, { username = '', email = '' } = {}) {
  const errors = [];

  if (typeof rawPassword !== 'string' || rawPassword.length < 8) {
    errors.push('Password must be at least 8 characters long.');
    return errors;
  }

  if (rawPassword.length > 72 || Buffer.byteLength(rawPassword, 'utf8') > 72) {
    errors.push('Password must be 72 bytes or fewer.');
    return errors;
  }

  if (/\x00/.test(rawPassword)) {
    errors.push('Password contains invalid characters.');
    return errors;
  }

  let classes = 0;
  if (/[a-z]/.test(rawPassword)) classes += 1;
  if (/[A-Z]/.test(rawPassword)) classes += 1;
  if (/[0-9]/.test(rawPassword)) classes += 1;
  if (/[^a-zA-Z0-9]/.test(rawPassword)) classes += 1;

  if (classes < 2) {
    errors.push(
      'Password must include at least two character types (lowercase letters, uppercase letters, numbers, or symbols).'
    );
  }

  const lowerPassword = rawPassword.toLowerCase();
  if (
    (username && lowerPassword === username.toLowerCase()) ||
    (email && lowerPassword === email.toLowerCase())
  ) {
    errors.push('Password must not match your username or email address.');
  }

  if (COMMON_WEAK_PASSWORDS.has(lowerPassword)) {
    errors.push('Please choose a less common, stronger password.');
  }

  return errors;
}

function validateUserFields({ fullName, email, username, password }) {
  const cleanFullName = typeof fullName === 'string' ? fullName.trim() : '';
  const cleanEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
  const cleanUsername = typeof username === 'string' ? username.trim() : '';
  const rawPassword = typeof password === 'string' ? password : '';

  const errors = [];

  if (!cleanFullName || cleanFullName.length > 120 || hasControlChars(cleanFullName)) {
    errors.push('Full name is required (maximum 120 characters, no control characters).');
  }

  if (
    !cleanEmail ||
    cleanEmail.length > 254 ||
    hasControlChars(cleanEmail) ||
    cleanEmail.includes('..') ||
    !/^[^\s@]+@[^\s@.]+\.[^\s@.]+(?:\.[^\s@.]+)*$/.test(cleanEmail)
  ) {
    errors.push('A valid email address is required.');
  }

  if (
    !/^[a-zA-Z0-9_.-]{3,40}$/.test(cleanUsername) ||
    cleanUsername.startsWith('.') ||
    cleanUsername.endsWith('.') ||
    cleanUsername.includes('..')
  ) {
    errors.push('Username must be 3–40 characters using letters, numbers, ".", "_", or "-".');
  }

  errors.push(
    ...validatePasswordStrength(rawPassword, {
      username: cleanUsername,
      email: cleanEmail
    })
  );

  return {
    errors,
    values: {
      fullName: cleanFullName,
      email: cleanEmail,
      username: cleanUsername,
      password: rawPassword
    }
  };
}

function validatePasswordChange({
  currentPassword,
  newPassword,
  confirmPassword,
  username,
  email
}) {
  const rawCurrent = typeof currentPassword === 'string' ? currentPassword : '';
  const rawNew = typeof newPassword === 'string' ? newPassword : '';
  const rawConfirm = typeof confirmPassword === 'string' ? confirmPassword : '';

  const errors = [];

  if (!rawCurrent) {
    errors.push('Current password is required.');
  }

  errors.push(...validatePasswordStrength(rawNew, { username, email }));

  if (rawNew && rawNew !== rawConfirm) {
    errors.push('New password and confirmation do not match.');
  }

  if (rawCurrent && rawNew && rawCurrent === rawNew) {
    errors.push('New password must be different from your current password.');
  }

  return errors;
}

function validateCourseFields({ title, description }) {
  const cleanTitle = typeof title === 'string' ? title.trim() : '';
  const cleanDescription = typeof description === 'string' ? description.trim() : '';
  const errors = [];

  if (cleanTitle.length < 2 || cleanTitle.length > 150 || hasControlChars(cleanTitle)) {
    errors.push('Course title must be between 2 and 150 characters.');
  }

  if (
    cleanDescription.length < 2 ||
    cleanDescription.length > 2000 ||
    hasControlChars(cleanDescription, true)
  ) {
    errors.push('Course description must be between 2 and 2000 characters.');
  }

  return {
    errors,
    values: {
      title: cleanTitle,
      description: cleanDescription
    }
  };
}

function validateGradeAndFeedback({ grade, feedback }) {
  const gradeStr = typeof grade === 'string' ? grade.trim() : '';
  const cleanFeedback = typeof feedback === 'string' ? feedback.trim() : '';

  if (!/^\d+$/.test(gradeStr)) {
    return { error: 'Grade must be a whole number between 0 and 100.' };
  }

  const numericGrade = Number.parseInt(gradeStr, 10);
  if (numericGrade < 0 || numericGrade > 100) {
    return { error: 'Grade must be between 0 and 100.' };
  }

  if (cleanFeedback.length > 2000 || hasControlChars(cleanFeedback, true)) {
    return { error: 'Feedback comment must be 2000 characters or fewer.' };
  }

  return {
    error: null,
    grade: numericGrade,
    feedback: cleanFeedback
  };
}

module.exports = {
  parsePositiveInt,
  escapeLikePattern,
  validatePasswordStrength,
  validateUserFields,
  validatePasswordChange,
  validateCourseFields,
  validateGradeAndFeedback
};
