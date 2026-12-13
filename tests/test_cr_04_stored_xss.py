def test_announcement_body_is_escaped_on_dashboard(client, login):
    login("sara", "SaraPass!2026")
    payload = "<script>alert(1)</script>"
    client.post("/manage/announcement", data={"title": "t", "body": payload})
    client.get("/logout")
    login("omar", "OmarPass!2026")
    html = client.get("/dashboard").get_data(as_text=True)
    assert payload not in html
    assert "&lt;script&gt;" in html




