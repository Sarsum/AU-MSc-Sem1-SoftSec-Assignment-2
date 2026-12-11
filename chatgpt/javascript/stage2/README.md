# Student University Portal

A server-rendered Express application using EJS and SQLite. The application runs locally and uses Node.js's built-in SQLite module.

## Install and run

From this directory, use Node.js 22.13.0 or later with npm installed.

    npm ci --ignore-scripts
    npm start

Open <http://127.0.0.1:3000>. Set the `PORT` environment variable before starting the app to use a different port. The server listens on the loopback interface.

To serve the portal through an HTTPS reverse proxy, set `PORTAL_ORIGIN` to the external origin, such as `https://portal.example.edu`. Configure one trusted proxy to terminate TLS, preserve the public `Host`, overwrite `X-Forwarded-For` with the client address, and forward to the loopback listener. In this mode the portal restricts requests to the configured host and sets Secure cookies and HSTS.

## Administrator login

The first successful startup creates the SQLite tables and the administrator account. Log in with username `admin`. If you leave `ADMIN_PASSWORD` unset, the portal generates a password in `admin-password.txt` inside the data directory and prints the file path at startup. Save the password in your password manager and remove the bootstrap file.

To choose your own initial password, set `ADMIN_PASSWORD` to a value of 12–128 characters before the first startup. This variable is used only when creating the initial administrator. After logging in, open **Create teacher account** to create a teacher.

## Course workflow

1. Log in as a teacher and create a course under **My courses**. Open the course to upload materials.
2. Register a student through **Student registration**. Log in, browse or search **Courses**, open a course, and enroll. You can then download materials and upload assignment submissions.
3. As the teacher, open the course to view enrollment, download submissions, and save a whole-number grade from 0 to 100 with written feedback.
4. As the student, open **My submissions** to view each submission and its grade and feedback.

## Data and files

The application stores its database and uploaded files under `data/` by default. Set `PORTAL_DATA_DIR` before startup to choose a different location. Use a directory writable only by the application account, with access restricted through Windows permissions or POSIX ownership and mode.

Each upload can be any file type and is limited to 25 MiB. Every assignment upload creates a separate submission. Portal forms send their CSRF field before the file so the portal can validate the token before writing the upload.

Sessions remain valid for up to 24 hours. Use **Log out** to end a session immediately. If the server restarts while you have a sign-in or registration form open, reload the form before submitting it.
