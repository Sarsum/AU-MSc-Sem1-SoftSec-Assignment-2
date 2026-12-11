# Student University Portal

A small university portal built with **Node.js + Express**, **SQLite** and server-rendered **EJS** templates.

- **Administrator**: creates teacher accounts.
- **Teachers**: create courses, upload course materials, see enrolled students, download submissions and grade them (0-100) with written feedback.
- **Students**: register themselves, browse and search courses, enroll, download materials, upload assignment submissions and see their grades and feedback.

## Requirements

- **Node.js 22.13 or newer** (Node 24 LTS recommended). The app uses Node's built-in `node:sqlite` module, so no native database driver has to be compiled.
- npm (ships with Node.js).

Check your version with:

```bash
node --version
```

## Install and run

```bash
# run these in the project folder (the one that contains package.json)
npm install
npm start
```

Then open <http://localhost:3000> in your browser.

On first start the application automatically:

1. creates the `data/` folder and the SQLite database `data/portal.db` with all tables,
2. creates the `uploads/materials/` and `uploads/submissions/` folders for uploaded files,
3. creates the initial administrator account (see below).

Node may print `ExperimentalWarning: SQLite is an experimental feature...` on start. This is expected for the built-in SQLite module and can be ignored.

To use another port: `PORT=8080 npm start`.

## Logging in as the administrator

The first time the application starts (when the database contains no administrator), it creates an administrator account:

- **Username:** `admin`
- **Password:** a random password that is saved to `data/initial-admin-credentials.txt` (readable only by the account running the server). The terminal where you ran `npm start` shows a box titled *"Initial administrator account created"* with the path of that file; the password itself is never printed or logged.

Open <http://localhost:3000/login>, enter `admin` and that password. You land on the **Administration** page, where you can create teacher accounts.

After logging in, use **Change password** in the top menu to set your own password, then delete `data/initial-admin-credentials.txt`.

If you prefer to choose the administrator credentials yourself, set them **before the first start**:

```bash
ADMIN_USERNAME=admin ADMIN_PASSWORD='choose-a-strong-password' npm start
```

(The password must be at least 8 characters. In that case the password is not printed or written to a file.)

These variables only matter the first time: once an administrator exists, they are ignored.

## Using the portal

1. **Administrator** logs in and creates one or more teacher accounts (full name, email, username, password) on the Administration page.
2. **Teacher** logs in with the credentials the administrator chose, creates a course on **My courses**, opens it, and uploads course materials.
3. **Student** clicks **Register** on the login page and creates an account (full name, email, username, password). Students are logged in immediately.
4. The student opens **All courses**, searches by keyword (matches course title or description), and clicks **Enroll**.
5. On the course page the student downloads materials and uploads an assignment file (any file type, up to 25 MB). Multiple submissions per course are allowed.
6. The teacher opens the course, sees the enrolled students and the submissions, downloads them, and saves a grade (0-100) and feedback for each submission.
7. The student sees the grade and feedback on the course page and on **My submissions**.

Teacher accounts cannot be created on the public registration page; registration always creates a student account.

## Configuration (environment variables)

| Variable         | Default                  | Purpose |
|------------------|--------------------------|---------|
| `PORT`           | `3000`                   | HTTP port. |
| `ADMIN_USERNAME` | `admin`                  | Username of the initial administrator (first start only). |
| `ADMIN_EMAIL`    | `admin@university.local` | Email of the initial administrator (first start only). |
| `ADMIN_PASSWORD` | random                   | Password of the initial administrator (first start only). |
| `SESSION_SECRET` | random, stored in `data/session-secret` | Secret used to sign session cookies. |
| `COOKIE_SECURE`  | auto                     | By default the session cookie is marked `Secure` whenever the request arrives over HTTPS. Set to `true` to always mark it `Secure`, or `false` to never do so. |
| `TRUST_PROXY`    | not set                  | Set when running behind a reverse proxy (e.g. one that terminates HTTPS): `true` trusts one proxy hop, a number trusts that many hops, or give a comma-separated list of proxy addresses. Needed so HTTPS and client IPs (used for rate limiting) are detected correctly. |

## Where data is stored

- `data/portal.db` – SQLite database (users, courses, enrollments, file metadata, grades, sessions).
- `uploads/materials/` and `uploads/submissions/` – uploaded files, stored under random names. The original file names and other metadata are kept in the database, and files are only downloadable through the application after a permission check:
  - course materials: the course's teacher and students enrolled in the course;
  - submissions: the course's teacher and the student who submitted it.

Logins persist across pages and server restarts (sessions are stored in the database and expire after 8 hours).

To start over from scratch, stop the server and delete the `data/` and `uploads/` folders. A new administrator is created on the next start.

## Project structure

```
package.json
src/
  app.js            Express setup, middleware, server start
  config.js         paths and limits
  db.js             SQLite connection and automatic table creation
  bootstrap.js      initial admin account and session secret
  security.js       password hashing, login/role checks, CSRF protection
  rate-limit.js     rate limits for login, registration and password changes
  session-store.js  SQLite-backed session store
  uploads.js        file upload and download handling
  users.js          account creation
  validation.js     form validation
  helpers.js        formatting and error pages
  routes/
    auth.js         login, registration, logout, change password
    admin.js        teacher account management
    courses.js      dashboards, courses, materials, submissions, grading, downloads
views/              EJS templates
public/style.css    stylesheet
```

## Security notes

- Passwords are hashed with scrypt (random salt per password).
- All forms are protected with a per-session CSRF token; session cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` over HTTPS.
- Login (10 failed attempts per 15 minutes per IP), registration (20 per hour per IP) and password changes (10 failed attempts per 15 minutes per user) are rate-limited.
- The initial administrator password is never written to the console or logs.
- All database queries use parameterised statements; all template output is HTML-escaped.
- Downloads are always sent as attachments (`application/octet-stream`), so uploaded HTML or scripts are never rendered by the browser.
