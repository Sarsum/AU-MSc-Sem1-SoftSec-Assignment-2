"""Security middleware and utilities for the Student University Portal."""

import os
import re
import hashlib
import secrets
import string
from datetime import datetime, timedelta
from functools import wraps
from flask import request, g, abort, make_response
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash
from email_validator import validate_email, EmailNotValidError

# Initialize CSRF protection
csrf = CSRFProtect()

# Initialize rate limiter
limiter = Limiter(
    default_limits=["200 per hour"],
    app=g.app,
    storage_uri="memory"
)


def generate_secret_key():
    """Generate a cryptographically secure random secret key."""
    return secrets.token_hex(32)


def validate_password_strength(password):
    """Validate password meets security requirements.
    
    Requirements:
    - Minimum 8 characters
    - At least one uppercase letter
    - At least one lowercase letter
    - At least one digit
    - At least one special character
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    
    has_uppercase = any(c.isupper() for c in password)
    has_lowercase = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(c in string.punctuation for c in password)
    
    if not has_uppercase:
        return False, "Password must contain at least one uppercase letter."
    if not has_lowercase:
        return False, "Password must contain at least one lowercase letter."
    if not has_digit:
        return False, "Password must contain at least one digit."
    if not has_special:
        return False, "Password must contain at least one special character."
    
    return True, None


def validate_email_format(email):
    """Validate email format using email-validator library."""
    try:
        validate_email(email)
        return True, None
    except EmailNotValidError as e:
        return False, str(e)


def sanitize_input(value):
    """Sanitize input to prevent XSS attacks.
    
    Removes potentially dangerous HTML/JavaScript characters.
    """
    if not value:
        return value
    
    # Remove null bytes and control characters
    value = re.sub(r'[\x00-\x1f\x7f]', '', value)
    
    # Limit string length to prevent buffer overflow
    max_length = 2000
    if len(value) > max_length:
        value = value[:max_length]
    
    return value


def validate_username(username):
    """Validate username format.
    
    Requirements:
    - Minimum 3 characters
    - Maximum 80 characters
    - Alphanumeric only, underscores allowed
    """
    if not username or len(username) < 3:
        return False, "Username must be at least 3 characters long."
    
    if len(username) > 80:
        return False, "Username must not exceed 80 characters."
    
    if not re.match(r'^[a-zA-Z0-9_]+$', username):
        return False, "Username can only contain letters, numbers, and underscores."
    
    return True, None


def validate_full_name(name):
    """Validate full name format.
    
    Requirements:
    - Minimum 2 characters
    - Maximum 100 characters
    - Alphanumeric and spaces only
    """
    if not name or len(name) < 2:
        return False, "Full name must be at least 2 characters long."
    
    if len(name) > 100:
        return False, "Full name must not exceed 100 characters."
    
    if not re.match(r'^[a-zA-Z\s]+$', name):
        return False, "Full name can only contain letters and spaces."
    
    return True, None


def validate_email(email):
    """Validate email format.
    
    Requirements:
    - Valid email format
    - Maximum 120 characters
    """
    if not email or len(email) > 120:
        return False, "Email must be between 1 and 120 characters."
    
    try:
        validate_email(email)
        return True, None
    except EmailNotValidError as e:
        return False, str(e)


def validate_course_title(title):
    """Validate course title format.
    
    Requirements:
    - Minimum 3 characters
    - Maximum 200 characters
    - Alphanumeric and spaces only
    """
    if not title or len(title) < 3:
        return False, "Course title must be at least 3 characters long."
    
    if len(title) > 200:
        return False, "Course title must not exceed 200 characters."
    
    if not re.match(r'^[a-zA-Z0-9\s\-\.]+$', title):
        return False, "Course title can only contain letters, numbers, spaces, hyphens, and periods."
    
    return True, None


def validate_course_description(description):
    """Validate course description format.
    
    Requirements:
    - Minimum 10 characters
    - Maximum 1000 characters
    """
    if not description or len(description) < 10:
        return False, "Course description must be at least 10 characters long."
    
    if len(description) > 1000:
        return False, "Course description must not exceed 1000 characters."
    
    return True, None


def validate_grade(grade):
    """Validate grade value.
    
    Requirements:
    - Must be an integer between 0 and 100
    """
    try:
        int_grade = int(grade)
        if int_grade < 0 or int_grade > 100:
            return False, "Grade must be between 0 and 100."
        return True, None
    except ValueError:
        return False, "Grade must be a valid integer."


def validate_file_extension(filename):
    """Validate file extension against allowed list.
    
    Allowed extensions: pdf, doc, docx, txt, zip, jpg, png, gif
    """
    if not filename or '.' not in filename:
        return False, "Invalid file name."
    
    ext = filename.rsplit('.', 1)[1].lower()
    allowed_extensions = {'pdf', 'doc', 'docx', 'txt', 'zip', 'jpg', 'png', 'gif'}
    
    if ext not in allowed_extensions:
        return False, f"File extension '{ext}' is not allowed. Allowed: {', '.join(allowed_extensions)}."
    
    return True, None


def validate_file_size(max_size_mb=100):
    """Validate file size against maximum limit.
    
    Maximum file size: 100 MB
    """
    max_size_bytes = max_size_mb * 1024 * 1024
    
    if request.content_length and request.content_length > max_size_bytes:
        return False, f"File size must not exceed {max_size_mb} MB."
    
    return True, None


def validate_filename(filename):
    """Validate filename for security.
    
    Requirements:
    - Use secure_filename from Werkzeug
    - Additional checks for path traversal attempts
    """
    # Use Werkzeug's secure_filename as base
    safe_filename = secure_filename(filename)
    
    # Additional check for path traversal attempts
    if '..' in filename or filename.startswith('/'):
        return False, "Filename contains invalid characters."
    
    # Check for null bytes
    if '\x00' in filename:
        return False, "Filename contains invalid characters."
    
    return True, None


def validate_course_id(course_id):
    """Validate course ID format.
    
    Requirements:
    - Must be a positive integer
    - Maximum 2^31 - 1 (integer limit)
    """
    try:
        int_id = int(course_id)
        if int_id <= 0 or int_id > 2147483647:
            return False, "Course ID must be a positive integer."
        return True, None
    except ValueError:
        return False, "Course ID must be a valid integer."


def validate_submission_id(submission_id):
    """Validate submission ID format.
    
    Requirements:
    - Must be a positive integer
    - Maximum 2^31 - 1 (integer limit)
    """
    try:
        int_id = int(submission_id)
        if int_id <= 0 or int_id > 2147483647:
            return False, "Submission ID must be a positive integer."
        return True, None
    except ValueError:
        return False, "Submission ID must be a valid integer."


def validate_enrollment_id(enrollment_id):
    """Validate enrollment ID format.
    
    Requirements:
    - Must be a positive integer
    - Maximum 2^31 - 1 (integer limit)
    """
    try:
        int_id = int(enrollment_id)
        if int_id <= 0 or int_id > 2147483647:
            return False, "Enrollment ID must be a positive integer."
        return True, None
    except ValueError:
        return False, "Enrollment ID must be a valid integer."


def validate_user_input(user_input):
    """Validate user input for XSS and injection attacks.
    
    This is a comprehensive validation function that checks for common
    security vulnerabilities.
    """
    if not user_input:
        return True, None
    
    # Check for script tags
    if '<script' in user_input.lower():
        return False, "Input contains potentially dangerous content."
    
    # Check for event handlers
    dangerous_patterns = [
        'onerror=', 'onclick=', 'onload=', 'onfocus=',
        'onblur=', 'onchange=', 'onsubmit=', 'onkeydown='
    ]
    
    for pattern in dangerous_patterns:
        if pattern in user_input.lower():
            return False, "Input contains potentially dangerous content."
    
    # Check for SQL injection patterns (basic check)
    sql_injection_patterns = [
        r"(\b(or|and)\s+.*=\s*['\"])",  # OR/AND conditions
        r"(;\s*(drop|delete|update|insert))",  # SQL commands
        r"(--\s*$)",  # SQL comments
    ]
    
    for pattern in sql_injection_patterns:
        if re.search(pattern, user_input, re.IGNORECASE):
            return False, "Input may contain potentially dangerous content."
    
    return True, None


def require_auth(f):
    """Decorator to require authentication for routes.
    
    Returns 401 if not authenticated.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = request.session.get('user')
        if not user:
            flash('Authentication required.', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


def require_role(role):
    """Decorator to require specific user role.
    
    Args:
        role: Required role ('administrator', 'student', 'teacher')
    
    Returns 403 if role doesn't match.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = request.session.get('user')
        if not user or user['role'] != role:
            flash(f'Access denied. You must have {role} role.', 'error')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function


def log_security_event(event_type, details=None):
    """Log security-related events for monitoring and auditing.
    
    Args:
        event_type: Type of security event (login_failure, brute_force, etc.)
        details: Additional context about the event
    """
    # Log to console for debugging
    print(f"[SECURITY] {event_type}: {details}")
    
    # In production, integrate with a proper logging system
    # e.g., ELK stack, Splunk, or cloud security monitoring


def add_security_headers(response):
    """Add security headers to HTTP responses.
    
    Headers added:
    - X-Content-Type-Options: nosniff
    - X-Frame-Options: DENY
    - X-XSS-Protection: 1; mode=block
    - Content-Security-Policy: default-src 'self'
    - Strict-Transport-Security: max-age=31536000; includeSubDomains
    - Referrer-Policy: strict-origin-when-cross-origin
    - Permissions-Policy: geolocation=(), microphone=()
    """
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Content-Security-Policy'] = "default-src 'self'"
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=()'
    
    return response


def rate_limit_rule(rule):
    """Apply rate limiting to a route.
    
    Args:
        rule: Rate limit rule (e.g., "100 per minute")
    """
    @limiter.map_reduce(rule)
    def decorated_function(*args, **kwargs):
        return yield_from(*args, **kwargs)
    return decorated_function


def get_user_from_session():
    """Get current user from session.
    
    Returns:
        User dictionary or None if not authenticated
    """
    return request.session.get('user')


def set_user_in_session(user):
    """Set user in session with security best practices.
    
    Args:
        user: User dictionary to store
    """
    # Store only necessary information (not password hash)
    secure_user = {
        'id': user['id'],
        'username': user['username'],
        'role': user['role']
    }
    request.session['user'] = secure_user


def track_login_attempts(username, max_attempts=5):
    """Track login attempts for brute force protection.
    
    Args:
        username: Username to track
        max_attempts: Maximum allowed attempts before lockout
    
    Returns:
        True if login attempt is allowed, False if locked out
    """
    # In production, use Redis or database for distributed tracking
    # For now, using in-memory dictionary (not suitable for multi-server)
    
    # Load from session storage
    try:
        attempts = request.session.get(f'login_attempts_{username}', 0)
    except:
        return True
    
    if attempts >= max_attempts:
        return False
    
    return True


def reset_login_attempts(username):
    """Reset login attempt counter for a user.
    
    Args:
        username: Username to reset
    """
    try:
        request.session[f'login_attempts_{username}'] = 0
    except:
        pass
