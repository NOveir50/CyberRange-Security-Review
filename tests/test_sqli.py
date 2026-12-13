from app import app, setup


def test_login_sqli_blocked(tmp_path):
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test_sqli.sqlite"),
    )
    with app.app_context():
        setup()

    client = app.test_client()

    # 1. Quote-break payload ('a) must not trigger a 500 SQLite OperationalError
    res_quote = client.post(
        "/login",
        data={"identity": "'a", "password": "123"},
        follow_redirects=True,
    )
    assert res_quote.status_code == 200
    assert b"Invalid credentials." in res_quote.data
    assert b"OperationalError" not in res_quote.data

    # 2. Classic authentication bypass payload (' OR 1=1 --) must fail
    res_bypass = client.post(
        "/login",
        data={"identity": "' OR 1=1 --", "password": "wrongpassword"},
        follow_redirects=True,
    )
    assert res_bypass.status_code == 200
    assert b"Invalid credentials." in res_bypass.data
    assert b"CyberRange Operations Hub" not in res_bypass.data

    # 3. Legitimate user login must still succeed
    res_valid = client.post(
        "/login",
        data={"identity": "omar", "password": "OmarPass!2026"},
        follow_redirects=True,
    )
    assert res_valid.status_code == 200
    assert b"CyberRange Operations Hub" in res_valid.data