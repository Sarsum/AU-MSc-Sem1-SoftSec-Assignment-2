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

function validateUserFields({ fullName, email, username, password }) {
  const cleanFullName = typeof fullName === 'string' ? fullName.trim() : '';
  const cleanEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
  const cleanUsername = typeof username === 'string' ? username.trim() : '';
  const rawPassword = typeof password === 'string' ? password : '';

  const errors = [];

  if (!cleanFullName || cleanFullName.length > 120) {
    errors.push('Full name is required (maximum 120 characters).');
  }

  if (!cleanEmail || cleanEmail.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    errors.push('A valid email address is required.');
  }

  if (!/^[a-zA-Z0-9_.-]{3,40}$/.test(cleanUsername)) {
    errors.push('Username must be 3–40 characters using letters, numbers, ".", "_", or "-".');
  }

  if (rawPassword.length < 6 || rawPassword.length > 128) {
    errors.push('Password must be between 6 and 128 characters.');
  }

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

function validateCourseFields({ title, description }) {
  const cleanTitle = typeof title === 'string' ? title.trim() : '';
  const cleanDescription = typeof description === 'string' ? description.trim() : '';
  const errors = [];

  if (cleanTitle.length < 2 || cleanTitle.length > 150) {
    errors.push('Course title must be between 2 and 150 characters.');
  }

  if (cleanDescription.length < 2 || cleanDescription.length > 2000) {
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

  if (cleanFeedback.length > 2000) {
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
  validateUserFields,
  validateCourseFields,
  validateGradeAndFeedback
};
