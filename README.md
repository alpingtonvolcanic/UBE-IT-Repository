# UBE IT REPOSITORY

A small Flask application for technicians to sign in, view their personal details and gain access to a small repository of approved scripts which can be copied into Microsoft PowerShell to be used.
Scripts can only be amended by Admin/Super users. The purpose of this is to introduce version control and bring consistency across the team on scripts being used for daily operations such as:
User Creation (On Prem)
User Deletion
Creating a 365-Only User
Custom Script #1
Custom Script #2

Custom Script #1/#2 are currently left empty for future additions.

Flask-SQLAlchemy models used for user accounts, technician profiles,
programme details, technician notes, and the shared script library. The local
database is created from the technician schema, all scripts can be amended via the admin portal and these are default/same for all technicians.

## Security

- Passwords use Werkzeug's password hashing; usernames are stored as keyed
  hashes.
- SQLite statements use bound parameters to prevent SQL injection.
- Every state-changing form is protected by a session-bound CSRF token.
- Sessions use HTTP-only, same-site cookies and rotate on successful sign-in.
- Responses include a restrictive Content Security Policy, frame protections,
  content-type protections, and no-store caching for application pages.
- GitHub Actions runs Ruff, Bandit, dependency auditing, tests with coverage,
  and an OWASP ZAP baseline scan.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>. Create an account and sign in to reach the
dashboard. Set `SECRET_KEY` to a persistent, randomly generated value before
deployment. Set `DATABASE_PATH` to choose another SQLite file, or set
`DATABASE_URL` to use PostgreSQL. Set `SESSION_COOKIE_SECURE=true` when serving
the application over HTTPS.

## Accounts

There are no hard-coded user accounts, in order to view the pre-approved scripts, please create a technician account.
There is a hardcoded admin account: admin admin123


## Routes

| Method | Route | Description | Access |
| --- | --- | --- | --- |
| `GET` | `/` | Redirect to sign-in or the dashboard. | Public |
| `GET`, `POST` | `/login` | Authenticate a technician. | Public |
| `GET`, `POST` | `/signup` | Create a technician account and profile. | Public |
| `GET` | `/dashboard` | View the signed-in technician's personal details and scripts. | Authenticated |
| `POST` | `/technician-notes` | Add a technician note. | Authenticated |
| `POST` | `/update-personal` | Update name, email, and phone. | Authenticated |
| `POST` | `/logout` | End the current session. | Authenticated |
| `GET` | `/admin` | Display administrator sign-in. | Public |
| `POST` | `/admin/login` | Authenticate the administrator. | Public |
| `GET` | `/admin/dashboard` | Edit approved scripts and view the technician roster. | Administrator |
| `POST` | `/admin/scripts/<script_id>` | Update an approved script. | Administrator |
| `POST` | `/admin/technicians/<technician_id>/notes` | Update technician notes. | Administrator |
| `POST` | `/admin/logout` | End the administrator session. | Administrator |

Admin sign-in defaults to `admin` / `admin123` for local demonstration. This
hardcoded fallback is not suitable for production; configure unique
`ADMIN_USERNAME` and `ADMIN_PASSWORD` environment values before deployment.

## Test

```bash
python -m pytest
```

GitHub Actions runs the security and test pipeline on pushes and pull requests
using `.github/workflows/ci.yml`.
