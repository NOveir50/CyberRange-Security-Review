import pytest
from app import app


@pytest.fixture
def client(tmp_path):
    app.config.update(TESTING=True, SECRET_KEY="test-only-secret",
                      DATABASE=str(tmp_path / "test.sqlite"))
    return app.test_client()


@pytest.fixture
def login(client):
    def _login(user, password):
        client.post("/login", data={"identity": user, "password": password})
    return _login
