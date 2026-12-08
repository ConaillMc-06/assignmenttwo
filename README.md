# MarkIt Task Management System

MarkIt is a small cloud-hosted task manager for people who want a simplified place to keep track of any tasks they may have.
Each account has its own task list which allows them to: Add, Complete or Delete their tasks.

## Purpose and Target Users?

The prototype is intended for an individual or a small team member who needs a
simple daily task list rather than a full project-planning suite. It keeps the
core workflow short: sign in, capture a task, and mark it complete. Task lists
are private to the account that created them.

## Requirements

### Functional
- Simply sign up an account with an email address and a password of at least 12 characters.
- You can choose to Sign in and sign out.
- You can add tasks up to 120 characters, mark tasks complete and delete tasks.
- Display only the signed-in user's tasks.

### Security and Quality
- Hash passwords with Werkzeug's password-hashing implementation; never store plaintext passwords.
- Require a session-bound CSRF token for every state-changing form.
- Use parameterized SQL and ownership-scoped task updates/deletions.
- Escape rendered task text using Jinja's autoescaping.
- Protect cookies with `HttpOnly`, `SameSite=Lax`, and `Secure` in production.
- Set a restrictive Content Security Policy and common browser security headers.
- Store the production signing secret in the hosting platform's environment, not in source control.
- Run behind a production WSGI server and persist the database on cloud storage.

## Development and Hosting choices

- **Language/framework:** Python 3.11+ and Flask 3.
- **Local database:** SQLite, chosen for a compact prototype with no separate database service to operate.
- **Cloud host:** Render Web Service, with a persistent disk mounted at `/var/data`. The included [`render.yaml`](./render.yaml) configures the app,
  generated secret, and persistent database path. The starter instance and
  persistent disk are suitable for a demonstration, single-instance prototype;
  a multi-instance production service should move data to managed PostgreSQL.
- **Server:** Gunicorn.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
flask --app app run --debug
```

Open <http://127.0.0.1:5000>. Local development creates the SQLite database
under Flask's `instance/` directory. Do not expose Flask's debug server to the
public internet.

## Test

```bash
pytest
```

## Secure programming demonstration

The prototype demonstrates defense-in-depth in practical places in the code:

1. Passwords are stored as slow password hashes, and the signup endpoint enforces
   a minimum length and a maximum input size.
2. All POST routes check a random session CSRF token using a constant-time
   comparison. Logout is a POST action rather than a state-changing link.
3. Every task query is parameterized; task mutations include both the task ID
   and the authenticated user's ID, preventing cross-account task access.
4. Jinja autoescapes user-supplied task titles; input length is also bounded.
5. Session cookies and response headers are hardened. Production mode refuses
   to start without `SECRET_KEY`, and Render generates that secret for the
   deployment.
6. SQLite foreign keys and database checks enforce ownership references and
   valid task state at the storage layer.

This is an educational prototype, not a fully audited service. Before handling
real or sensitive data, add operational monitoring, backup/restore procedures,
login rate limiting, account recovery, and a managed database with appropriate
access controls.