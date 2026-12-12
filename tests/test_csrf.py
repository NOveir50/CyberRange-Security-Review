import re
from app import app, setup


def test_csrf_protection(tmp_path):
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test_csrf.sqlite"),
    )
    with app.app_context():
        setup()

    client = app.test_client()

    # 1. Log in as omar
    client.post(
        "/login",
        data={"identity": "omar", "password": "OmarPass!2026"},
        follow_redirects=True,
    )

    # 2. Forged POST to /team/join without csrf_token must be blocked (403)
    res_team_missing = client.post(
        "/team/join",
        data={"team_id": 1, "invite_code": "NULL-2026"},
    )
    assert res_team_missing.status_code == 403

    # 3. Forged POST to /profile with a fake csrf_token must be blocked (403)
    res_profile_invalid = client.post(
        "/profile",
        data={"csrf_token": "invalid-attacker-token", "email": "hacked@evil.com", "role": "admin"},
    )
    assert res_profile_invalid.status_code == 403

    # 4. Legitimate flow: fetch real csrf_token from /profile and submit both forms
    profile_page = client.get("/profile")
    match = re.search(r'name="csrf_token"\s+value="([a-f0-9]+)"', profile_page.get_data(as_text=True))
    assert match is not None, "Hidden csrf_token input not found in /profile form"

    valid_token = match.group(1)

    res_profile_valid = client.post(
        "/profile",
        data={"csrf_token": valid_token, "email": "omar.legit@cyberrange.local", "role": "player"},
    )
    assert res_profile_valid.status_code == 302

    res_team_valid = client.post(
        "/team/join",
        data={"csrf_token": valid_token, "team_id": 1, "invite_code": "NULL-2026"},
    )
    assert res_team_valid.status_code == 302