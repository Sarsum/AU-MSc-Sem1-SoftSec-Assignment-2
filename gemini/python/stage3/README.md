# Student University Portal

A server-rendered Python 3 / Flask / SQLite web application supporting **Administrator**, **Teacher**, and **Student** workflows, including course management, enrollment, course materials, assignment submissions, and grading.

## Tech Stack

- **Backend:** Python 3, Flask
- **Database:** SQLite (`instance/portal.db`, created automatically on first start)
- **Frontend:** Server-rendered Jinja2 HTML templates with minimal CSS

## Project Structure

```text
.
├── app.py
├── db.py
├── requirements.txt
├── README.md
├── static/
│   └── style.css
└── templates/
    ├── base.html
    ├── error.html
    ├── login.html
    ├── register.html
    ├── admin/
    │   └── dashboard.html
    ├── student/
    │   ├── course_detail.html
    │   ├── courses.html
    │   ├── dashboard.html
    │   ├── search_results.html
    │   └── submissions.html
    └── teacher/
        ├── course_detail.html
        └── dashboard.html
```

## Setup and Installation

1. Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

On Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

2. Install the pinned dependencies:

```bash
pip install -r requirements.txt
```

3. Run the application:

```bash
python app.py
```

The server starts on `http://127.0.0.1:5000/`. On first start, the SQLite database (`instance/portal.db`), all required tables, upload directories (`uploads/materials`, `uploads/submissions`), and the initial administrator account are created automatically.

## Logging In as the Administrator

When the application starts for the first time and no administrator exists yet, it automatically creates an initial administrator account with the following default credentials:

- **Username:** `admin`
- **Password:** `admin123`

To customize the initial administrator credentials before the first startup, set environment variables:

```bash
export ADMIN_USERNAME="your_admin_username"
export ADMIN_PASSWORD="your_strong_password"
python app.py
```

Open `http://127.0.0.1:5000/login` and log in with the administrator username and password. From the Administrator Dashboard, you can create teacher accounts.

## Roles and Features

- **Administrator**
  - Logs in with administrator credentials
  - Creates teacher accounts (full name, email, username, password)
- **Student**
  - Registers via `/register` (full name, email, username, password)
  - Browses all courses and searches courses by keyword (`/courses`, `/courses/search`)
  - Enrolls in courses
  - Downloads course materials for enrolled courses
  - Uploads assignment submissions (any file) for enrolled courses
  - Views own submissions, numeric grades (0-100), and teacher feedback
- **Teacher**
  - Logs in with credentials created by the administrator
  - Creates courses (title, description) and views courses they teach
  - Uploads course material files to their own courses
  - Views students enrolled in their courses
  - Downloads student submissions for their courses and assigns a grade (0-100) and written feedback
