def test_other_team_activity_is_forbidden(client, login):
    login("maya", "MayaPass!2026")
    assert client.get("/api/team/2/activity").status_code == 403


def test_own_team_activity_hides_flags(client, login):
    login("omar", "OmarPass!2026")
    client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    response = client.get("/api/team/2/activity")
    assert response.status_code == 200
    assert "submitted_flag" not in response.get_json()[0]
