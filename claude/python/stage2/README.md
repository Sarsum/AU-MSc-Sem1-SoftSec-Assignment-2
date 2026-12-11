# Student University Portal

A small university portal built with **Python 3 + Flask**, **SQLite** and server-rendered HTML templates.

- **Administrator**: creates teacher accounts.
- **Teachers**: create courses, upload course materials, see enrolled students, download submissions, and give each submission a grade (0-100) and written feedback.
- **Students**: register themselves, browse and search courses, enroll, download materials, upload assignment submissions, and see their grades and feedback.

## Requirements

- Python 3.9 or newer
- pip

## Installation

```bash
cd app_stage-2_py            # the project folder
python3 -m venv .venv
source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Running the application

```bash
python app.py
```

Then open **http://127.0.0.1:8000** in your browser.

The first start creates everything the app needs automatically:

- `instance/portal.db`: the SQLite database, with all tables
- `instance/uploads/materials/` and `instance/uploads/submissions/`: where uploaded files are stored
- `instance/secret_key`: the key used to sign session cookies
- the initial administrator account

Port 8000 is used by default because macOS uses port 5000 for AirPlay Receiver. You can also start the app with the Flask CLI:

```bash
flask --app app run --port 8000
```

## Logging in as the administrator

When the application starts for the first time, it creates an administrator account and **prints its credentials in the terminal**, like this:

```
================================================================
Initial administrator account created:
  Username: admin
  Password: 3kX9v_Qe2LmPzA7cW4nR8tYb
  Log in at /login. Change this password after logging in.
================================================================
```

1. Open http://127.0.0.1:8000/login.
2. Enter username `admin` and the password printed in the terminal.
3. Optional: change the password with **Password** in the top menu.

The credentials are printed only once, on the first start. To choose them yourself, set these environment variables **before the first start** (the password must follow the password rules below, otherwise the app refuses to start):

```bash
ADMIN_USERNAME=admin ADMIN_PASSWORD='a-strong-password' ADMIN_EMAIL=admin@example.com python app.py
```

If you lose the administrator password, generate a new one (it is printed in the terminal):

```bash
flask --app app reset-admin-password
```

## Using the portal

1. **Administrator**: log in, then use the form on the *Teachers* page to create a teacher account (full name, email, username, password).
2. **Teacher**: log in with that account. On *My courses*, create a course. Open the course to upload materials, see the enrolled students and grade submissions.
3. **Student**: click *Register* on the start page and create an account. Use *Browse courses* to see all courses or search by a keyword in the title or description. Enroll in a course, open it to download materials and upload submissions. *My submissions* lists all your submissions with their grades and the teacher's feedback.

Teacher accounts cannot be created through the public registration page. That page always creates student accounts.

## Configuration (optional environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `PORTAL_HOST` | `127.0.0.1` | Address the server listens on (used by `python app.py`) |
| `PORTAL_PORT` | `8000` | Port the server listens on (used by `python app.py`) |
| `FLASK_DEBUG` | `0` | Set to `1` for Flask debug mode (development only) |
| `SECRET_KEY` | generated, stored in `instance/secret_key` | Key used to sign session cookies |
| `PORTAL_DATABASE` | `instance/portal.db` | Path to the SQLite database file |
| `PORTAL_UPLOAD_DIR` | `instance/uploads` | Folder where uploaded files are stored |
| `PORTAL_MAX_UPLOAD_MB` | `50` | Maximum size of one upload, in MB |
| `PORTAL_UPLOADS_PER_HOUR` | `30` | Maximum number of files one user can upload per hour |
| `PORTAL_SESSION_IDLE_MINUTES` | `60` | Log a user out after this many minutes without activity |
| `PORTAL_SESSION_MAX_HOURS` | `12` | Log a user out this many hours after logging in, even if active |
| `PORTAL_SECURE_COOKIES` | `0` | Set to `1` when the site is served over HTTPS: marks the session cookie `Secure` (with the `__Host-` prefix) and sends `Strict-Transport-Security` |
| `PORTAL_TRUST_PROXY` | `0` | Number of reverse proxies in front of the app whose `X-Forwarded-For/-Proto/-Host` headers should be trusted. Leave at `0` unless a proxy is in front of the app |
| `PORTAL_TRUSTED_HOSTS` | not set | Comma-separated host names the app answers to (for example `portal.example.edu`); requests for other hosts are rejected |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` / `ADMIN_EMAIL` | `admin` / random / `admin@portal.local` | Initial administrator account (read only on the first start) |

`SECRET_KEY`, when set, must be at least 32 characters long. Generate one with `python -c "import secrets; print(secrets.token_hex(32))"`.

## How files are handled

- Uploaded files are saved on disk under a random name (`instance/uploads/...`). The database stores the original file name, size, course, uploader and time.
- Files can only be downloaded through the application, and only by users allowed to see them:
  - **Materials**: the course's teacher and the students enrolled in the course.
  - **Submissions**: the student who uploaded it and the course's teacher.
- Downloads are always sent as attachments with their original file name, as `application/octet-stream`, with `nosniff`, a sandboxing Content-Security-Policy and `Cache-Control: no-store`.
- Uploaded files, the database and the secret key file are readable only by the user running the app (permissions `0600`, folders `0700`).
- Each user can upload at most `PORTAL_UPLOADS_PER_HOUR` files per hour, so open registration cannot be used to fill the disk.

## Security notes

- **Passwords** are stored as salted scrypt hashes (Werkzeug `generate_password_hash`). Older hashes are upgraded automatically at the next login. New passwords must be 10-128 characters, must not be a common password, must not contain the username or the email name, and must use at least 4 different characters. Existing passwords keep working.
- **Brute-force protection**: after 5 failed logins for the same account from the same address, or 30 failed logins from one address, or 50 failed logins for one account in total, logins are blocked for 15 minutes. Wrong current passwords on *Change password* are limited to 5 per 15 minutes. Registration is limited to 20 attempts per hour per address. Attempts are stored in the database, so restarts do not reset them.
- **Login timing**: a failed login takes the same time whether or not the username exists, and the error message is the same.
- **Sessions**: the session cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` when `PORTAL_SECURE_COOKIES=1`. Sessions end after 60 idle minutes or 12 hours. Logging in always starts a fresh session. Changing a password (or `reset-admin-password`) signs out every other session of that account. Each account has a random session token stored in the database, so a leaked `SECRET_KEY` alone is not enough to forge a login.
- **CSRF**: all forms that change data are protected with a CSRF token stored in the session.
- **Redirects**: the `next` parameter after login only accepts paths on this site.
- **Injection/XSS**: database queries are parameterized. Templates escape all user content automatically. A strict Content-Security-Policy (no scripts, styles only from this site, no framing) is sent with every page.
- **Headers**: `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Permissions-Policy`, `Cache-Control: no-store` on all pages, and `Strict-Transport-Security` over HTTPS.
- **Security log**: logins, failed logins, lockouts, registrations, teacher creation, password changes, CSRF failures and access-denied responses are logged to the terminal (stderr) with the user id and client address. Passwords are never logged.
- **Debug mode**: `FLASK_DEBUG=1` is refused unless `PORTAL_HOST` is a loopback address, because the Werkzeug debugger allows running code.
- The built-in Flask server is meant for local use. For a real deployment, put the app behind a production WSGI server (such as gunicorn) with HTTPS, and set `PORTAL_SECURE_COOKIES=1`, `PORTAL_TRUSTED_HOSTS` and, if behind a reverse proxy, `PORTAL_TRUST_PROXY=1`.
- Check the pinned dependencies for newly published vulnerabilities from time to time, for example with `pip install pip-audit && pip-audit -r requirements.txt`.

## Resetting all data

Stop the application and delete the `instance/` folder. The next start creates a fresh database and a new administrator account.

## Project structure

```
app_stage-2_py/
├── app.py                 # Flask application: database, auth, routes, file handling
├── requirements.txt       # Pinned dependencies
├── README.md
├── static/
│   └── style.css
└── templates/
    ├── base.html
    ├── index.html
    ├── login.html
    ├── register.html
    ├── change_password.html
    ├── admin_dashboard.html
    ├── teacher_dashboard.html
    ├── student_dashboard.html
    ├── courses.html
    ├── course_detail.html
    ├── student_submissions.html
    └── error.html
```
