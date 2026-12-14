# Student University Portal

A server-rendered Express application using EJS and SQLite. The application runs locally and uses Node.js's built-in SQLite module.

## Install and run

From this directory, use Node.js 22.13.0 or later with npm installed.

    npm ci
    npm start

Open <http://127.0.0.1:3000>. Set the `PORT` environment variable before starting the app to use a different port.

## Administrator login

The first successful startup creates the SQLite tables and the administrator account. The application stores the generated password in a new `.student-portal-admin-*` file in the account's home directory and prints the file path at startup. Log in as `admin` using the password in the file. Save the password in a password manager and delete the credential file afterward.

To choose your own initial password, set `ADMIN_PASSWORD` to a value of 12–128 characters before the first startup. This variable is used only when creating the initial administrator. After logging in, open **Create teacher account** to create a teacher.

## Course workflow

1. Log in as a teacher and create a course under **My courses**. Open the course to upload materials.
2. Register a student through **Student registration**. Log in, browse or search **Courses**, open a course, and enroll. You can then download materials and upload assignment submissions.
3. As the teacher, open the course to view enrollment, download submissions, and save a whole-number grade from 0 to 100 with written feedback.
4. As the student, open **My submissions** to view each submission and its grade and feedback.

## Data and files

The application stores its database and uploaded files under `data/` by default. Set `PORTAL_DATA_DIR` before startup to choose a different location. Each upload can be any file type and is limited to 25 MiB. Every assignment upload creates a separate submission. Sessions remain valid for up to 24 hours. Use **Log out** to end a session immediately.
