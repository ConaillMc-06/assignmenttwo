import hmac
import os
import secrets
import sqlite3
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.environ.get(
            "DATABASE_PATH", str(Path(app.instance_path) / "tasks.sqlite")
        ),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("APP_ENV") == "production",
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    if test_config:
        app.config.update(test_config)
    if os.environ.get("APP_ENV") == "production" and not os.environ.get("SECRET_KEY"):
        raise RuntimeError("SECRET_KEY must be configured in production")

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    init_db(app)
    app.teardown_appcontext(close_db)

    @app.before_request
    def protect_post_requests():
        if request.method == "POST":
            submitted_token = request.form.get("csrf_token", "")
            expected_token = session.get("csrf_token", "")
            if not expected_token or not hmac.compare_digest(
                submitted_token, expected_token
            ):
                abort(400, description="Invalid or missing CSRF token.")

    @app.after_request
    def set_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Referrer-Policy", "strict-origin-when-cross-origin"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; form-action 'self'; "
            "base-uri 'self'; frame-ancestors 'none'",
        )
        return response

    @app.context_processor
    def inject_csrf_token():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return {"csrf_token": session["csrf_token"]}

    @app.get("/")
    def index():
        if g.get("user") is None:
            return render_template("welcome.html")
        tasks = get_db().execute(
            "SELECT id, title, completed, created_at FROM tasks "
            "WHERE user_id = ? ORDER BY completed, created_at DESC",
            (g.user["id"],),
        ).fetchall()
        return render_template("dashboard.html", tasks=tasks)

    @app.get("/register")
    def register():
        return render_template("register.html")

    @app.post("/register")
    def create_account():
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(email) > 254 or not valid_email(email):
            flash("Enter a valid email address.", "error")
            return render_template("register.html"), 400
        if not 12 <= len(password) <= 128:
            flash("Password must be between 12 and 128 characters.", "error")
            return render_template("register.html"), 400

        try:
            cursor = get_db().execute(
                "INSERT INTO users (email, password_hash) VALUES (?, ?)",
                (email, generate_password_hash(password)),
            )
            get_db().commit()
        except sqlite3.IntegrityError:
            flash("An account with that email already exists.", "error")
            return render_template("register.html"), 409

        session.clear()
        session["user_id"] = cursor.lastrowid
        return redirect(url_for("index"))

    @app.get("/login")
    def login():
        return render_template("login.html")

    @app.post("/login")
    def authenticate():
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT id, email, password_hash FROM users WHERE email = ?", (email,)
        ).fetchone()
        if user is None or not check_password_hash(user["password_hash"], password):
            flash("Email or password is incorrect.", "error")
            return render_template("login.html"), 401

        session.clear()
        session["user_id"] = user["id"]
        return redirect(url_for("index"))

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("index"))

    @app.post("/tasks")
    @login_required
    def create_task():
        title = request.form.get("title", "").strip()
        if not title or len(title) > 120:
            flash("Task title must be between 1 and 120 characters.", "error")
            return redirect(url_for("index"))
        get_db().execute(
            "INSERT INTO tasks (user_id, title) VALUES (?, ?)",
            (g.user["id"], title),
        )
        get_db().commit()
        flash("Task added.", "success")
        return redirect(url_for("index"))

    @app.post("/tasks/<int:task_id>/toggle")
    @login_required
    def toggle_task(task_id):
        cursor = get_db().execute(
            "UPDATE tasks SET completed = CASE completed WHEN 0 THEN 1 ELSE 0 END "
            "WHERE id = ? AND user_id = ?",
            (task_id, g.user["id"]),
        )
        get_db().commit()
        if cursor.rowcount == 0:
            abort(404)
        return redirect(url_for("index"))

    @app.post("/tasks/<int:task_id>/delete")
    @login_required
    def delete_task(task_id):
        cursor = get_db().execute(
            "DELETE FROM tasks WHERE id = ? AND user_id = ?",
            (task_id, g.user["id"]),
        )
        get_db().commit()
        if cursor.rowcount == 0:
            abort(404)
        flash("Task deleted.", "success")
        return redirect(url_for("index"))

    @app.before_request
    def load_logged_in_user():
        user_id = session.get("user_id")
        g.user = (
            get_db()
            .execute("SELECT id, email FROM users WHERE id = ?", (user_id,))
            .fetchone()
            if user_id is not None
            else None
        )

    return app


def valid_email(email):
    if not email or any(character.isspace() for character in email):
        return False
    local, separator, domain = email.partition("@")
    return bool(separator and local and "." in domain and not domain.startswith("."))


def login_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        return view(**kwargs)

    return wrapped_view


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def init_db(app):
    database = app.config["DATABASE"]
    Path(database).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database)
    try:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 120),
                completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN (0, 1)),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            """
        )
        connection.commit()
    finally:
        connection.close()


def close_db(_error=None):
    connection = g.pop("db", None)
    if connection is not None:
        if _error is not None:
            connection.rollback()
        connection.close()


app = create_app()
