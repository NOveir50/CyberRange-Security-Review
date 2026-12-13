"""CR-02: a team must get a challenge's points only once, no matter how many times the flag is submitted."""
import sqlite3

import pytest

from app import app as flask_app


@pytest.fixture
def client(tmp_path):
    # Fresh database for this test, so it never depends on or changes instance/cyberrange.sqlite
    flask_app.config.update(TESTING=True, DATABASE=str(tmp_path / "test.sqlite"))
    return flask_app.test_client()


def team_score(team_id):
    con = sqlite3.connect(flask_app.config["DATABASE"])
    score = con.execute("SELECT COALESCE(SUM(points_awarded),0) FROM solves WHERE team_id=?", (team_id,)).fetchone()[0]
    con.close()
    return score


def test_same_flag_twice_awards_points_once(client):
    # maya is captain of team 1 (NullPointers); challenge 1 is "Cookie Crumbs", worth 100 points
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})

    client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})

    assert team_score(1) == 100


def test_database_rejects_duplicate_solve(client):
    # The guarantee must live in the database, so that simultaneous requests cannot slip through.
    client.get("/login")  # triggers setup() so the schema exists
    con = sqlite3.connect(flask_app.config["DATABASE"])
    con.execute("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(1,1,100)")
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(1,1,100)")
    con.close()
