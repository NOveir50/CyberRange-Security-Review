"""CR-01: a player must not be able to change their own role through /profile."""
import sqlite3

import pytest

from app import app as flask_app


@pytest.fixture
def client(tmp_path):
    # Fresh database for this test, so it never depends on or changes instance/cyberrange.sqlite
    flask_app.config.update(TESTING=True, DATABASE=str(tmp_path / "test.sqlite"))
    return flask_app.test_client()


def role_of(username):
    con = sqlite3.connect(flask_app.config["DATABASE"])
    role = con.execute("SELECT role FROM users WHERE username=?", (username,)).fetchone()[0]
    con.close()
    return role


def test_player_cannot_escalate_role_via_profile(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    assert role_of("maya") == "player"

    client.post("/profile", data={"email": "maya@cyberrange.local", "role": "admin"})

    # The role in the database must not change...
    assert role_of("maya") == "player"
    # ...and the admin-only page must still be forbidden.
    assert client.get("/manage").status_code == 403


def test_profile_still_updates_email(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})

    client.post("/profile", data={"email": "maya.new@cyberrange.local"})

    con = sqlite3.connect(flask_app.config["DATABASE"])
    email = con.execute("SELECT email FROM users WHERE username='maya'").fetchone()[0]
    con.close()
    assert email == "maya.new@cyberrange.local"
