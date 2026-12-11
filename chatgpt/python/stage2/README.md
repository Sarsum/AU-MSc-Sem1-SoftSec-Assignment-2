# Student University Portal

A local web application built with Flask, SQLite, and server-rendered HTML. Use Python 3.11 or newer.

## Install and run

From the repository root, use PowerShell on Windows.

```powershell
cd chatgpt/python/stage2
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

On macOS or Linux, run these commands from the repository root.

```sh
cd chatgpt/python/stage2
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

Open <http://127.0.0.1:5000> in your browser. The first startup creates the database and the administrator account.

## Administrator login

Enter `admin` as the username and use the generated password printed in the startup terminal. The application prints this password once, when it creates the account. Save it somewhere private.

To choose your own initial password, set the environment variable `PORTAL_ADMIN_PASSWORD` to a value of 8 to 128 characters before the first run. After the account is created, startup keeps the existing password. From the administrator page, create teacher accounts and provide each teacher their credentials.

## Course workflows

- Teachers log in, create a course, and open it to upload materials, view the enrollment list, download submissions, and save grades and feedback.
- Students register and log in, browse or search the catalog, and open a course to enroll. The course page then shows materials, an assignment upload form, and the student's own submissions and feedback.
- Each assignment upload is a separate submission. Grades are whole numbers from 0 through 100. Any file type is accepted within the 32 MiB per-request limit, which includes form overhead.

The application keeps the SQLite database at `instance/portal.sqlite3` and uploaded files under `instance/uploads/`. Keep both together when backing up or moving the application.

## Security settings

On upgrade, the portal creates its session and rate-limit tables in the existing database. Users sign in again after the upgrade, and the portal strengthens older password hashes during successful logins. Sessions expire 12 hours after login, and logging out revokes the current session on the server.

The portal accepts up to 60 login attempts per client network and 10 attempts per username on that network within five minutes. It accepts up to 10 student registration attempts per network within ten minutes. IPv6 clients are grouped by /64. When a limit is reached, the response includes a `Retry-After` header.

The built-in server listens on localhost for local use. For a hosted deployment, serve the Flask app with a production WSGI server behind HTTPS. Redirect HTTP to HTTPS at the proxy and configure these environment variables before startup.

| Variable | Setting |
| --- | --- |
| `PORTAL_TRUSTED_HOSTS` | Comma-separated hostnames served by the portal. The default allows localhost and 127.0.0.1. |
| `PORTAL_HTTPS` | Set to `1` to require HTTPS and enable Secure session cookies and HSTS. |
| `PORTAL_TRUST_PROXY` | Set to `1` only when exactly one trusted reverse proxy can reach the app and overwrites `X-Forwarded-For` and `X-Forwarded-Proto`. This lets the portal see the client address and HTTPS scheme behind that proxy. |

Set `PORTAL_ADMIN_PASSWORD` before first startup when startup output goes to shared logs. Restrict access to the instance directory and its backups to the service account and authorized operators.
