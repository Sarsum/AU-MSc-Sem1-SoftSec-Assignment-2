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
- **Password:** a random password that is
  - printed in the terminal where you ran `npm start`, in a box titled *"Initial administrator account created"*, and
  - saved to `data/initial-admin-credentials.txt`.

Open <http://localhost:3000/login> and enter `admin` and that password. Because the generated password was shown in the terminal and written to a file, you are asked to choose your own password right away. When you change it, `data/initial-admin-credentials.txt` is deleted automatically. You then land on the **Administration** page, where you can create teacher accounts.

If you prefer to choose the administrator credentials yourself, set them **before the first start**:

```bash
ADMIN_USERNAME=admin ADMIN_PASSWORD='choose-a-strong-password' npm start
```

(The password must follow the password rules below. In that case the password is not printed or written to a file, and no password change is forced.)

These variables only matter the first time: once an administrator exists, they are ignored.

## Using the portal

1. **Administrator** logs in and creates one or more teacher accounts (full name, email, username, password) on the Administration page.
2. **Teacher** logs in with the credentials the administrator chose and is asked to replace that password with their own on first login. The teacher then creates a course on **My courses**, opens it, and uploads course materials.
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
| `SESSION_SECRET` | random, stored in `data/session-secret` | Secret used to sign session cookies (at least 32 characters; the app refuses to start with a shorter one). |
| `COOKIE_SECURE`  | `false`                  | Set to `true` when the app is served over HTTPS. This also enables HSTS and the `__Host-` cookie prefix. |
| `TRUST_PROXY`    | `false`                  | Set it only when the app runs behind a reverse proxy (for example `1` for one proxy hop, or `loopback`). It is needed for correct client IPs in rate limiting, and for `COOKIE_SECURE` when TLS ends at the proxy. Never enable it without a proxy, because clients could then spoof their IP address. |

### Password rules

Passwords must be 8-200 characters long. They must not be a commonly used password, a single repeated character, or contain the account's username or email address.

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
  security.js       password hashing, login/role checks, CSRF protection, security headers
  rate-limit.js     in-memory rate limiting (logins, registration, password changes, uploads)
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

- **Passwords** are hashed with scrypt (N=2^15, r=8, p=3, random salt per password). Hashing runs off the main event loop. Hashes from earlier versions are upgraded automatically at the user's next login. Weak passwords are rejected (see *Password rules*).
- **Brute-force protection**: failed logins are limited per client address (50 per 15 minutes) and per username (10 per 15 minutes). There are also limits on registrations (20 per hour per address), wrong current passwords on *Change password* (10 per 15 minutes), uploads (60 per hour per user), and overall requests (1200 per minute per address). The counters are kept in memory and reset when the server restarts.
- **Accounts with a password set by someone else** (the generated administrator password, teacher accounts created by the administrator) must choose their own password at first login.
- **Changing a password** issues a new session and logs the account out on all other devices.
- **Sessions**: cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` with the `__Host-` prefix when `COOKIE_SECURE=true`. Sessions are regenerated at login and expire after 8 hours. Anonymous visitors get a session only on the login and registration pages, and it lasts at most 1 hour.
- **CSRF**: every form carries a per-session token. In addition, state-changing requests marked as cross-site by the browser (`Sec-Fetch-Site`/`Origin`) are rejected.
- **Headers**: strict Content-Security-Policy (no scripts at all), `X-Frame-Options: DENY`, `nosniff`, COOP/CORP, Permissions-Policy, and HSTS over HTTPS. Dynamic pages are sent with `Cache-Control: no-store`, so grades and personal data are not left in browser caches.
- All database queries use parameterised statements, and all template output is HTML-escaped. Query strings are parsed flat (no nested objects).
- Control characters and Unicode bidirectional-override characters are removed from names, course texts, feedback and uploaded file names. This stops tricks like a file that looks like `report.pdf` but is really `.exe`. On the public registration page, the "already in use" message does not reveal whether the username or the email address is taken.
- **Uploads** are stored under random names, outside the web root, in folders readable only by the app's user. Downloads are always sent as attachments (`application/octet-stream`) with a sandboxing CSP, so uploaded HTML or scripts are never rendered by the browser.
- The `data/` folder (database, session secret) is created with owner-only permissions.
- For production, serve the portal over HTTPS (typically behind a reverse proxy) and set `COOKIE_SECURE=true` and `TRUST_PROXY`.
