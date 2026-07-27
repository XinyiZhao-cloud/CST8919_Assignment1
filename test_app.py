import json

import pytest

from app import app


@pytest.fixture()
def client():
    app.config.update(TESTING=True, SECRET_KEY="test-secret")
    return app.test_client()


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json == {"status": "ok"}


def test_unauthorized_access_is_logged(client, caplog):
    response = client.get("/protected")
    assert response.status_code == 302
    record = json.loads(caplog.records[-1].message)
    assert record["event"] == "unauthorized_attempt"
    assert record["path"] == "/protected"


def test_authenticated_access_is_logged(client, caplog):
    with client.session_transaction() as session:
        session["user"] = {
            "userinfo": {"sub": "auth0|test-user", "email": "student@example.com"}
        }
    response = client.get("/protected")
    assert response.status_code == 200
    record = json.loads(caplog.records[-1].message)
    assert record["event"] == "protected_access"
    assert record["user_id"] == "auth0|test-user"
