# Student University Portal

A server-rendered web application for managing university courses, course materials, student enrollments, assignment submissions, and grading.

## Tech Stack

- **Backend:** Node.js with Express
- **Database:** SQLite (`better-sqlite3`)
- **Frontend:** Server-rendered HTML with EJS templates and minimal CSS

## Prerequisites

- Node.js 22 or newer
- npm

## Installation & Running Locally

1. Install dependencies:
   ```bash
   npm install
   ```

2. Start the server:
   ```bash
   npm start
   ```

3. Open your browser and visit:
   ```
   http://localhost:3000
   ```

On the first start, the application automatically creates:
- The SQLite database (`data/portal.db`) and all required tables (`users`, `courses`, `enrollments`, `materials`, `submissions`, `sessions`)
- The upload directories (`uploads/materials` and `uploads/submissions`)
- The initial administrator account (if no administrator account exists yet)

## Logging In as the Administrator

When the application starts for the first time, an initial administrator account is created automatically with the following default credentials:

- **URL:** `http://localhost:3000/login`
- **Username:** `admin`
- **Password:** `admin123`

After logging in, you are directed to the **Administrator Dashboard** (`/admin`), where you can create teacher accounts.

### Optional Environment Variables

You can customize the default configuration using environment variables before starting the application for the first time:

- `PORT` — HTTP port (default: `3000`)
- `DB_PATH` — Path to the SQLite database file (default: `data/portal.db`)
- `SESSION_SECRET` — Session signing secret (if omitted, a random secret is generated and saved to `data/.session_secret`)
- `ADMIN_USERNAME` — Initial administrator username (default: `admin`)
- `ADMIN_PASSWORD` — Initial administrator password (default: `admin123`)
- `ADMIN_EMAIL` — Initial administrator email (default: `admin@university.edu`)
- `ADMIN_FULL_NAME` — Initial administrator full name (default: `Portal Administrator`)

## User Roles & Features

- **Administrator**
  - Logs in with username and password
  - Creates teacher accounts (full name, email, username, password)
- **Teacher**
  - Logs in using an account created by the administrator
  - Creates courses (title, description) and views courses they teach
  - Uploads course materials (files) to their own courses
  - Views students enrolled in their courses
  - Downloads student assignment submissions and assigns a grade (`0–100`) and written feedback comment
- **Student**
  - Registers publicly with full name, email, username, and password
  - Browses all courses and searches courses by keyword (matching title or description)
  - Enrolls in courses
  - Downloads course materials for enrolled courses
  - Uploads assignment submissions (any file) for enrolled courses
  - Views their own submissions, grades, and teacher feedback
