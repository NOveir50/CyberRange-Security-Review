"""Regression test for Path Traversal on /challenge-file/<path:filename>."""
import pytest
from app import app as flask_app


@pytest.fixture
def client(tmp_path):
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()

    secret_file = outside_dir / "secret.txt"
    secret_file.write_text("TOP_SECRET_OUTSIDE_UPLOAD", encoding="utf-8")

    valid_file = uploads_dir / "evidence.txt"
    valid_file.write_text("SAFE_CHALLENGE_DATA", encoding="utf-8")

    flask_app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test.sqlite"),
        UPLOAD_FOLDER=str(uploads_dir),
    )
    return flask_app.test_client()


def test_path_traversal_outside_upload_folder_is_blocked(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})

    res = client.get("/challenge-file/../outside/secret.txt")
    assert res.status_code in (400, 403, 404)
    assert b"TOP_SECRET_OUTSIDE_UPLOAD" not in res.data


def test_valid_challenge_file_download_still_works(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})

    res = client.get("/challenge-file/evidence.txt")
    assert res.status_code == 200
    assert b"SAFE_CHALLENGE_DATA" in res.data