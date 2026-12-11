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
cd app_stage-1_py            # the project folder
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
- the initial administrator account (its generated password is stored in `instance/admin_credentials.txt`)

Port 8000 is used by default because macOS uses port 5000 for AirPlay Receiver. You can also start the app with the Flask CLI:

```bash
flask --app app run --port 8000
```

## Logging in as the administrator

When the application starts for the first time, it creates an administrator account with a random password. The password is **never printed to the terminal or logs**. It is saved to `instance/admin_credentials.txt`, a file readable only by the account running the portal. The terminal shows where to find it:

```
================================================================
Initial administrator account created:
  Username: admin
  Password: saved to /path/to/project/instance/admin_credentials.txt
  (readable only by the account running the portal)
  Log in at /login. Change this password after logging in.
================================================================
```

1. Open `instance/admin_credentials.txt` (for example `cat instance/admin_credentials.txt`).
2. Open http://127.0.0.1:8000/login and log in with that username and password.
3. Change the password with **Password** in the top menu. When the administrator changes the password, `instance/admin_credentials.txt` is deleted automatically.

To choose the credentials yourself, set these environment variables **before the first start**. No credentials file is written in that case:

```bash
ADMIN_USERNAME=admin ADMIN_PASSWORD='a-strong-password' ADMIN_EMAIL=admin@example.com python app.py
```

If you lose the administrator password, generate a new one. It is saved to `instance/admin_credentials.txt` in the same way:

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
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` / `ADMIN_EMAIL` | `admin` / random / `admin@portal.local` | Initial administrator account (read only on the first start) |

## How files are handled

- Uploaded files are saved on disk under a random name (`instance/uploads/...`). The database stores the original file name, size, course, uploader and time.
- Files can only be downloaded through the application, and only by users allowed to see them:
  - **Materials**: the course's teacher and the students enrolled in the course.
  - **Submissions**: the student who uploaded it and the course's teacher.
- Downloads are always sent as attachments with their original file name.

## Security notes

- Passwords are stored as salted hashes (Werkzeug `generate_password_hash`).
- All forms that change data are protected with a CSRF token stored in the session.
- Database queries are parameterized. Templates escape all user content automatically.
- The built-in Flask server is meant for local use. For a real deployment, put the app behind a production WSGI server (such as gunicorn) with HTTPS.

## Resetting all data

Stop the application and delete the `instance/` folder. The next start creates a fresh database and a new administrator account.

## Project structure

```
app_stage-1_py/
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
