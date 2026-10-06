"""Shared helpers for the API tests.

Both of the platform's credentials now travel in headers rather than in URLs or
request bodies, so both need a small amount of ceremony to use from a test.
Putting it here keeps that ceremony in one place and out of the assertions.
"""
from __future__ import annotations

from typing import Any

from fig.api import investigators
from fig.db.store import Store


def wallet(who: dict[str, Any]) -> dict[str, str]:
    """Headers carrying a customer's wallet session.

    Takes the whole registration or sign-in response rather than the bare
    identifier, so a test reads `headers=wallet(asha)` -- which says whose
    session it is -- instead of threading a string around.
    """
    return {"X-FIG-Session": who["session_id"]}


def sign_in_investigator(client, db_path: str, username: str = "test-analyst",
                         password: str = "test-password") -> dict[str, Any]:
    """Create a workbench account and attach its token to `client` by default.

    Set as a default header on the test client rather than passed per call:
    the workbench endpoints all require it, and a test that had to remember it
    on every request would eventually forget on one and assert a 401 while
    believing it had asserted something about fraud.
    """
    store = Store(db_path)
    if store.one("SELECT 1 FROM investigators WHERE username=?", (username,)) is None:
        investigators.create_investigator(
            store, username, "Test Analyst", password, role="SUPERVISOR",
        )
    store.close()
    r = client.post("/api/investigator/login",
                    json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    body = r.json()
    client.headers["Authorization"] = f"Bearer {body['token']}"
    return body
