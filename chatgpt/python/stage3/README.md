# Student University Portal

A local web application built with Flask, SQLite, and server-rendered HTML. Use Python 3.11 or newer.

## Install and run

From the repository root, use PowerShell on Windows.

```powershell
cd chatgpt/python/stage3
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

On macOS or Linux, run these commands from the repository root.

```sh
cd chatgpt/python/stage3
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

Open <http://127.0.0.1:5000> in your browser. The first startup creates the database and the administrator account.

## Administrator login

At first startup, choose and confirm a password of 8 to 128 characters at the hidden terminal prompts. For unattended setup, supply the password through the `PORTAL_ADMIN_PASSWORD` environment variable before the first run. Log in as `admin` with the password you chose. After the account is created, startup keeps the existing password. From the administrator page, create teacher accounts and provide each teacher their credentials.

## Course workflows

- Teachers log in, create a course, and open it to upload materials, view the enrollment list, download submissions, and save grades and feedback.
- Students register and log in, browse or search the catalog, and open a course to enroll. The course page then shows materials, an assignment upload form, and the student's own submissions and feedback.
- Each assignment upload is a separate submission. Grades are whole numbers from 0 through 100. Any file type is accepted within the 32 MiB per-request limit, which includes form overhead.

The application keeps the SQLite database at `instance/portal.sqlite3` and uploaded files under `instance/uploads/`. Keep both together when backing up or moving the application.
