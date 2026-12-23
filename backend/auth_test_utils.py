"""Shared ephemeral test-authentication helper for FlagLens backend test suites."""

from __future__ import annotations

import secrets
from typing import Any

from fastapi.testclient import TestClient

TEST_AUTH_SECRET = "flaglens-test-secret-key-minimum-32-chars!"


def register_user_headers(
    client: TestClient,
    *,
    username: str | None = None,
    password: str | None = None,
) -> tuple[dict[str, str], dict[str, Any]]:
    """Register an isolated ephemeral user on TestClient and return Authorization headers."""
    uname = username or f"user_{secrets.token_hex(4)}"
    pw = password or f"Pw_{secrets.token_urlsafe(12)}"
    reg = client.post("/auth/register", json={"username": uname, "password": pw})
    if reg.status_code == 201:
        payload = reg.json()
        return {"Authorization": f"Bearer {payload['access_token']}"}, payload

    login = client.post("/auth/login", json={"username": uname, "password": pw})
    assert login.status_code == 200, f"Test auth failed: {reg.text} / {login.text}"
    payload = login.json()
    return {"Authorization": f"Bearer {payload['access_token']}"}, payload


def authenticated_client(
    app: Any,
    *,
    username: str | None = None,
    password: str | None = None,
) -> TestClient:
    """Wrap a FastAPI app in a TestClient pre-authenticated as a newly registered test user."""
    client = TestClient(app)
    headers, _ = register_user_headers(client, username=username, password=password)
    client.headers.update(headers)
    return client
