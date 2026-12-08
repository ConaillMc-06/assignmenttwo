import re
import sqlite3
from html import unescape

import pytest

from app import create_app


@pytest.fixture
def app(tmp_path):
    return create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-key-not-for-production",
            "DATABASE": str(tmp_path / "test.sqlite"),
        }
    )


@pytest.fixture
def client(app):
    return app.test_client()


def csrf_token(client, path="/"):
    response = client.get(path)
    match = re.search(
        r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True)
    )
    if match is None:
        raise AssertionError(f"No CSRF token found on {path}")
    return unescape(match.group(1))


def create_account(client, email="person@example.com"):
    token = csrf_token(client, "/register")
    return client.post(
        "/register",
        data={
            "csrf_token": token,
            "email": email,
            "password": "a-secure-passphrase",
        },
        follow_redirects=True,
    )


def add_task(client, title):
    return client.post(
        "/tasks",
        data={"csrf_token": csrf_token(client), "title": title},
        follow_redirects=True,
    )


def test_registration_hashes_password_and_sets_hardened_cookie(client, app):
    response = create_account(client)

    assert response.status_code == 200
    assert b"One step at a time." in response.data
    cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie

    with sqlite3.connect(app.config["DATABASE"]) as database:
        password_hash = database.execute(
            "SELECT password_hash FROM users WHERE email = ?",
            ("person@example.com",),
        ).fetchone()[0]
    assert password_hash != "a-secure-passphrase"


def test_mutations_require_csrf_token(client):
    response = client.post("/register", data={"email": "person@example.com"})

    assert response.status_code == 400


def test_users_cannot_view_or_change_another_users_tasks(client, app):
    create_account(client, "owner@example.com")
    add_task(client, "Private task")
    with sqlite3.connect(app.config["DATABASE"]) as database:
        task_id = database.execute(
            "SELECT id FROM tasks WHERE title = ?", ("Private task",)
        ).fetchone()[0]

    other_client = app.test_client()
    create_account(other_client, "other@example.com")
    assert b"Private task" not in other_client.get("/").data

    response = other_client.post(
        f"/tasks/{task_id}/delete",
        data={"csrf_token": csrf_token(other_client)},
    )

    assert response.status_code == 404
    with sqlite3.connect(app.config["DATABASE"]) as database:
        assert database.execute(
            "SELECT COUNT(*) FROM tasks WHERE id = ?", (task_id,)
        ).fetchone()[0] == 1


def test_task_can_be_completed_and_deleted(client, app):
    create_account(client)
    response = add_task(client, "Prepare the demo")
    assert b"Prepare the demo" in response.data

    with sqlite3.connect(app.config["DATABASE"]) as database:
        task_id = database.execute(
            "SELECT id FROM tasks WHERE title = ?", ("Prepare the demo",)
        ).fetchone()[0]

    response = client.post(
        f"/tasks/{task_id}/toggle",
        data={"csrf_token": csrf_token(client)},
        follow_redirects=True,
    )
    assert b'class="task completed"' in response.data

    response = client.post(
        f"/tasks/{task_id}/delete",
        data={"csrf_token": csrf_token(client)},
        follow_redirects=True,
    )
    assert b"Prepare the demo" not in response.data


def test_task_title_is_bounded_and_html_is_escaped(client):
    create_account(client)
    assert add_task(client, "x" * 121).status_code == 200
    response = add_task(client, "<script>alert(1)</script>")

    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in response.data
    assert b"<script>alert(1)</script>" not in response.data


def test_security_headers_are_present(client):
    response = client.get("/")

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
