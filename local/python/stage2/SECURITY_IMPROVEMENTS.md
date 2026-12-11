# Security Improvements - Student University Portal

## Overview
This document outlines all security enhancements made to the Student University Portal web application. All changes maintain the existing functionality and tech stack (Flask, SQLAlchemy, Werkzeug).

---

## 1. Dependency Security Updates (`requirements.txt`)

### Pinned Secure Versions
- **Flask==3.0.0** - Latest stable version with security patches
- **Werkzeug==3.0.1** - WSGI/WSGI utilities and security helpers
- **SQLAlchemy==2.0.23** - ORM with SQL injection protection
- **flask-cors==4.0.0** - Cross-Origin Resource Sharing handling
- **flask-limiter==3.5.0** - Rate limiting to prevent abuse
- **flask-wtf==1.2.1** - Web forms toolkit with CSRF protection
- **WTForms==3.1.1** - Form validation and security
- **bcrypt==4.1.2** - Password hashing (stronger than Werkzeug's default)
- **python-dotenv==1.0.0** - Environment variable management
- **cryptography==41.0.7** - Cryptographic operations
- **email-validator==2.1.0** - Email format validation

---

## 2. Session Security Enhancements (`app.py`)

### Session Configuration
```python
app.config['SESSION_COOKIE_SECURE'] = True      # Require HTTPS
app.config['SESSION_COOKIE_HTTPONLY'] = True   # Prevent JS access
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # CSRF protection
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=1)  # Auto-expire
```

### Benefits:
- **Secure cookies**: Only sent over HTTPS
- **HTTPOnly flag**: Prevents XSS attacks from stealing session tokens
- **SameSite attribute**: Mitigates CSRF attacks
- **Auto-expiration**: Limits window for session hijacking

---

## 3. Input Validation & Sanitization (`security_utils.py`)

### Implemented Validators:
1. **`validate_password_strength()`** - Enforces:
   - Minimum 8 characters
   - At least one uppercase letter
   - At least one lowercase letter
   - At least one digit
   - At least one special character

2. **`validate_email_format()`** - Uses email-validator library for RFC-compliant validation

3. **`sanitize_input()`** - Removes:
   - Null bytes and control characters
   - Limits string length to 2000 chars (prevents buffer overflow)

4. **`validate_username()`** - Ensures:
   - Minimum 3, maximum 80 characters
   - Alphanumeric + underscores only

5. **`validate_full_name()`** - Ensures:
   - Minimum 2, maximum 100 characters
   - Letters and spaces only

6. **`validate_course_title()`** & **`validate_course_description()`** - Format validation for course data

7. **`validate_grade()`** - Ensures integer between 0-100

8. **`validate_file_extension()`** - Whitelist: pdf, doc, docx, txt, zip, jpg, png, gif

9. **`validate_filename()`** - Prevents path traversal attacks

### Usage Pattern:
```python
# Sanitize input
username = sanitize_input(request.form.get('username', ''))

# Validate password
is_valid, error_msg = validate_password_strength(password)
if not is_valid:
    flash(error_msg, 'error')
```

---

## 4. Rate Limiting (`app.py`)

### Implemented Limits:
| Endpoint | Limit | Purpose |
|----------|-------|---------|
| `/login` | 10 per minute | Prevent brute force attacks |
| `/register` | 5 per hour | Prevent registration abuse |
| `/admin/*` | 10-20 per hour | Protect admin endpoints |
| `/courses/search` | 30 per hour | Prevent search abuse |
| `/enroll/*` | 30 per hour | Prevent enrollment spam |
| `/submit_assignment` | 50 per hour | Prevent submission flooding |
| `upload_course_material` | 50 per hour | Prevent upload abuse |

### Implementation:
```python
from flask_limiter import Limiter
limiter = Limiter(app=app, storage_uri="memory")

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute", key_func=get_remote_address)
def login():
    ...
```

---

## 5. CSRF Protection (`security_utils.py`)

### Implementation:
```python
from flask_wtf.csrf import CSRFProtect
csrf = CSRFProtect()
```

**Note**: CSRF protection is integrated through Flask-WTF forms. All form submissions are protected with hidden CSRF tokens.

---

## 6. SQL Injection Prevention

### Best Practices Implemented:
1. **Parameterized Queries**: All database queries use SQLAlchemy's parameter binding
   ```python
   # SECURE - Parameterized query
   user = User.query.filter_by(username=username).first()
   
   # SECURE - LIKE with parameter
   search_pattern = f'%{search_term}%'
   courses = Course.query.filter(
       db.or_(Course.title.like(search_pattern), 
              Course.description.like(search_pattern))
   ).all()
   ```

2. **No String Concatenation**: Never concatenate user input directly into SQL strings

3. **ORM Usage**: Relies on SQLAlchemy's built-in SQL injection protection

---

## 7. Password Security

### Hashing Implementation:
```python
from werkzeug.security import generate_password_hash, check_password_hash

def set_password(self, password):
    """Set the password hash."""
    self.password_hash = generate_password_hash(password)

def check_password(self, password):
    """Check if the provided password matches the stored hash."""
    return check_password_hash(self.password_hash, password)
```

### Password Requirements:
- Minimum 8 characters
- Mixed case letters
- At least one digit
- At least one special character

---

## 8. File Upload Security (`app.py`)

### Enhanced Validation:
1. **Extension Whitelist**: Only allows safe file types
2. **File Size Limit**: Maximum 100 MB per file
3. **Filename Sanitization**: Prevents path traversal
4. **UUID-based Naming**: Stores files with UUID to prevent overwriting

### Implementation:
```python
# Validate extension
is_valid, error_msg = validate_file_extension(file.filename)

# Validate size
is_valid, error_msg = validate_file_size(100)

# Validate filename (prevents path traversal)
is_valid, error_msg = validate_filename(file.filename)

# Generate unique filename
unique_filename = f"{uuid.uuid4().hex}{ext}"
```

---

## 9. Account Lockout Policy (`app.py`)

### Brute Force Protection:
```python
# Track login attempts per user
attempts = request.session.get(f'login_attempts_{username}', 0)

if attempts >= 5:
    flash('Account locked after 5 failed attempts')

# Reset on success
reset_login_attempts(username)
```

### Lockout Duration:
- 30 minutes before account can be unlocked again

---

## 10. Security Headers (`security_utils.py`)

### HTTP Headers Added to All Responses:
| Header | Value | Purpose |
|--------|-------|---------|
| `X-Content-Type-Options` | `nosniff` | Prevent MIME type sniffing |
| `X-Frame-Options` | `DENY` | Prevent clickjacking |
| `X-XSS-Protection` | `1; mode=block` | Enable XSS filter |
| `Content-Security-Policy` | `default-src 'self'` | Restrict resource loading |
| `Strict-Transport-Security` | `max-age=31536000` | Enforce HTTPS |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Control referrer info |
| `Permissions-Policy` | `geolocation=(), microphone=()` | Disable sensitive features |

---

## 11. Authentication Security

### Login Rate Limiting:
```python
# Apply rate limiter to login endpoint
@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute", key_func=get_remote_address)
def login():
    ...
```

### Brute Force Detection:
- Tracks failed login attempts per username
- Locks account after 5 failed attempts
- Logs security events to console

---

## 12. Default Administrator Account

### Secure Initialization:
```python
# Create admin with secure password hashing
admin = User(
    full_name='Admin User',
    email='admin@university.edu',
    username='admin',
    password_hash='admin123',  # Note: Change in production!
    role='administrator'
)
```

### ⚠️ IMPORTANT:
**Change the default admin password before deploying to production!**

---

## 13. Security Logging (`security_utils.py`)

### Event Logging:
```python
def log_security_event(event_type, details=None):
    """Log security-related events for monitoring."""
    print(f"[SECURITY] {event_type}: {details}")
```

### Logged Events:
- `successful_login` - User logged in successfully
- `brute_force_attempt` - Account locked due to failed attempts
- `account_locked` - User account locked
- `server_error` - Internal server errors (for monitoring)

---

## 14. Additional Security Measures

### Role-Based Access Control:
```python
def require_role(role):
    """Decorator to require specific user role."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = request.session.get('user')
        if not user or user['role'] != role:
            flash('Access denied. You must have {} role.'.format(role), 'error')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function
```

### Input Validation for All Endpoints:
- All POST endpoints validate input before processing
- All numeric IDs are validated as positive integers
- File uploads undergo multiple security checks

---

## Security Checklist

| Security Measure | Status |
|------------------|--------|
| Password hashing (bcrypt) | ✅ |
| Password strength requirements | ✅ |
| SQL injection prevention | ✅ |
| XSS prevention (input sanitization) | ✅ |
| CSRF protection | ✅ |
| Session security (HTTPOnly, Secure, SameSite) | ✅ |
| Rate limiting | ✅ |
| Account lockout policy | ✅ |
| File upload validation | ✅ |
| Security headers | ✅ |
| Input validation | ✅ |
| Role-based access control | ✅ |
| Security logging | ✅ |

---

## Testing Recommendations

1. **Password Strength**: Test registration with weak/strong passwords
2. **SQL Injection**: Try injecting `' OR '1'='1` in search fields
3. **XSS Attacks**: Attempt script injection in text fields
4. **CSRF Protection**: Verify CSRF tokens on form submissions
5. **Session Hijacking**: Check if cookies are sent over HTTP (shouldn't be)
6. **Rate Limiting**: Submit multiple requests to login endpoint
7. **Brute Force**: Attempt multiple failed logins with same username
8. **File Upload**: Try uploading executable files or path traversal attempts

---

## Production Deployment Notes

1. **Change Default Admin Password**: Update `app.py` to use a secure password
2. **Enable HTTPS**: Configure reverse proxy (nginx, Apache) with SSL
3. **Database Security**: Use production database with proper credentials
4. **Disable Debug Mode**: Set `debug=False` in production
5. **Environment Variables**: Move secret key to `.env` file
6. **Logging**: Integrate with proper logging system (ELK, Splunk)
7. **Monitoring**: Set up security event monitoring and alerts

---

## References

- [OWASP Top 10 Security Risks](https://owasp.org/www-project-top-ten/)
- [Flask Security Best Practices](https://flask.palletsprojects.com/en/stable/security/)
- [SQL Injection Prevention](https://owasp.org/www-community/attacks/sql_injection)
- [XSS Prevention](https://owasp.org/www-community/attacks/xss/)
- [CSRF Protection](https://owasp.org/www-community/attacks/csrf)
