"""The protections on the platform's own front door.

Everything else in this suite tests what the platform says about payments.
This file tests what it says about *itself*: who may ask, how often, and what
is written down when the answer is no.

These properties are worth pinning in tests for the same reason the fraud
properties are. A control that is not exercised is a control that quietly
stops working, and the failure mode here is silent -- an endpoint that
accidentally stops requiring a session does not raise, it simply answers.
"""
from __future__ import annotations

import time

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from fig.api import investigators, security, server  # noqa: E402
from fig.db.store import Store  # noqa: E402


@pytest.fixture()
def db(tmp_path):
    path = tmp_path / "sec.db"
    store = Store(path)
    store.reset()
    store.close()
    server.configure(str(path))
    return str(path)


@pytest.fixture()
def client(db):
    with TestClient(server.app) as c:
        c.db_path = db                          # type: ignore[attr-defined]
        yield c


@pytest.fixture()
def analyst(client, db):
    store = Store(db)
    made = investigators.create_investigator(
        store, "analyst", "Test Analyst", "a-long-enough-password",
        role="INVESTIGATOR",
    )
    store.close()
    return made


def token_for(client, username="analyst", password="a-long-enough-password"):
    r = client.post("/api/investigator/login",
                    json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["token"]


# ------------------------------------------------------------ the rate limiter
class TestRateLimiter:
    """The suite disables throttling globally (see conftest); this class is
    where it is deliberately switched back on, so the protection is exercised
    on purpose rather than tripped over by accident elsewhere."""

    @pytest.fixture(autouse=True)
    def _enabled(self, monkeypatch):
        monkeypatch.setenv("FIG_RATE_LIMIT_ENABLED", "1")

    def test_allows_up_to_the_limit_then_refuses(self):
        lim = security.RateLimiter(limit=3, window_seconds=60)
        assert [lim.hit("a").allowed for _ in range(3)] == [True, True, True]
        assert lim.hit("a").allowed is False

    def test_keys_do_not_share_an_allowance(self):
        lim = security.RateLimiter(limit=1, window_seconds=60)
        assert lim.hit("a").allowed is True
        assert lim.hit("a").allowed is False
        assert lim.hit("b").allowed is True, (
            "one caller exhausting its allowance must not refuse another"
        )

    def test_the_window_slides(self):
        lim = security.RateLimiter(limit=2, window_seconds=1)
        assert lim.hit("a").allowed and lim.hit("a").allowed
        assert lim.hit("a").allowed is False
        time.sleep(1.05)
        assert lim.hit("a").allowed is True, "the oldest hits must age out"

    def test_a_refusal_says_when_to_come_back(self):
        lim = security.RateLimiter(limit=1, window_seconds=30)
        lim.hit("a")
        verdict = lim.hit("a")
        assert verdict.allowed is False
        assert 0 < verdict.retry_after <= 31, (
            "a client told only 'no' retries immediately and makes it worse"
        )

    def test_only_the_first_refusal_in_a_burst_is_flagged(self):
        """So a flood is recorded once, not once per rejected request."""
        lim = security.RateLimiter(limit=1, window_seconds=60)
        lim.hit("a")
        assert lim.hit("a").first_block is True
        assert [lim.hit("a").first_block for _ in range(5)] == [False] * 5

    def test_inactive_keys_are_evicted(self):
        """Otherwise the table retains an entry for every address ever seen."""
        lim = security.RateLimiter(limit=5, window_seconds=1)
        lim.MAX_TRACKED_KEYS = 4
        for i in range(4):
            lim.hit(f"old-{i}")
        time.sleep(1.05)
        for i in range(6):
            lim.hit(f"new-{i}")
        assert len(lim._hits) <= 8
        assert all(f"old-{i}" not in lim._hits for i in range(4))

    def test_disabling_is_explicit_and_opt_out(self, monkeypatch):
        monkeypatch.setenv("FIG_RATE_LIMIT_ENABLED", "0")
        lim = security.RateLimiter(limit=1, window_seconds=60)
        assert all(lim.hit("a").allowed for _ in range(10))
        monkeypatch.setenv("FIG_RATE_LIMIT_ENABLED", "1")
        assert lim.hit("a").allowed is True
        assert lim.hit("a").allowed is False


def test_credential_endpoints_throttle_and_record_it(client, monkeypatch):
    """Guessing is refused, and the refusal is written down once.

    `auth_attempts` already made a stuffing run visible. Visibility is not a
    defence: answering every request in the run while writing it down produces
    an excellent account of how the attacker succeeded.
    """
    monkeypatch.setenv("FIG_RATE_LIMIT_ENABLED", "1")
    monkeypatch.setenv("FIG_RATE_LIMIT_CREDENTIAL", "3")
    security.reset_limiters()

    device = {"fingerprint": "fp-security-test-handset"}
    codes = [
        client.post("/api/live/login", json={
            "phone": "9111111111", "pin": "0000", "device": device,
        }).status_code
        for _ in range(8)
    ]
    assert codes[:3] == [401, 401, 401], "real attempts are answered"
    assert codes[3:] == [429] * 5, "the rest are refused without being tried"

    last = client.post("/api/live/login", json={
        "phone": "9111111111", "pin": "0000", "device": device,
    })
    assert last.headers.get("Retry-After"), "a 429 must say when to return"

    store = Store(client.db_path)
    locked = store.query("SELECT * FROM auth_attempts WHERE auth_result='LOCKED'")
    store.close()
    assert len(locked) == 1, "one row per burst, not one per rejected request"
    assert locked[0]["account_id"] is None, (
        "a throttle event belongs to an address, not to whoever's number was "
        "being guessed -- the takeover signal must not be able to inflate it"
    )


def test_throttling_cannot_be_moved_by_the_demo_origin_header(monkeypatch):
    """The simulated-origin header changes the assessment, never the bucket."""
    monkeypatch.setenv("FIG_DEMO_MODE", "1")

    class FakeRequest:
        def __init__(self, headers):
            self.headers = headers
            self.client = type("c", (), {"host": "10.0.0.5"})()

    plain = security.client_key(FakeRequest({}))
    spoofed = security.client_key(FakeRequest({"x-demo-origin-ip": "203.0.113.9"}))
    assert plain == spoofed == "10.0.0.5", (
        "a demo that could pick its own rate-limit bucket from a dropdown "
        "would bypass the control it is demonstrating"
    )


# ------------------------------------------------------------- investigators
def test_sign_in_issues_a_token_and_the_token_is_not_stored(client, analyst, db):
    token = token_for(client)
    store = Store(db)
    rows = store.query("SELECT token_hash FROM investigator_sessions")
    store.close()
    assert len(rows) == 1
    assert token not in rows[0]["token_hash"], (
        "a database dump must not hand the reader a working session"
    )
    assert len(rows[0]["token_hash"]) == 64


def test_a_wrong_password_is_refused_and_recorded(client, analyst, db):
    r = client.post("/api/investigator/login",
                    json={"username": "analyst", "password": "not-the-password"})
    assert r.status_code == 401
    store = Store(db)
    rows = store.query(
        "SELECT result FROM investigator_auth_attempts WHERE username='analyst'")
    store.close()
    assert [row["result"] for row in rows] == ["FAILED"]


def test_an_unknown_user_and_a_wrong_password_look_the_same(client, analyst):
    missing = client.post("/api/investigator/login",
                          json={"username": "nobody", "password": "whatever-long"})
    wrong = client.post("/api/investigator/login",
                        json={"username": "analyst", "password": "whatever-long"})
    assert missing.status_code == wrong.status_code == 401
    assert missing.json()["detail"] == wrong.json()["detail"], (
        "two different answers turn the sign-in form into a staff directory"
    )


def test_investigator_failures_stay_out_of_the_takeover_signal(client, analyst, db):
    """`auth_attempts` is an input to the fraud assessor. This is not."""
    client.post("/api/investigator/login",
                json={"username": "analyst", "password": "wrong-one-here"})
    store = Store(db)
    assert store.count("investigator_auth_attempts") == 1
    assert store.count("auth_attempts") == 0
    store.close()


def test_a_disabled_account_cannot_sign_in(client, analyst, db):
    store = Store(db)
    store.execute("UPDATE investigators SET status='DISABLED' WHERE username=?",
                  ("analyst",))
    store.conn.commit()
    store.close()
    r = client.post("/api/investigator/login",
                    json={"username": "analyst", "password": "a-long-enough-password"})
    assert r.status_code == 403


def test_signing_out_revokes_the_token_on_the_server(client, analyst):
    token = token_for(client)
    head = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/summary", headers=head).status_code == 200
    client.post("/api/investigator/logout", headers=head)
    assert client.get("/api/summary", headers=head).status_code == 401, (
        "forgetting a token in the browser leaves a live session behind"
    )


def test_an_expired_session_is_refused(client, analyst, db):
    token = token_for(client)
    store = Store(db)
    store.execute("UPDATE investigator_sessions SET expires_epoch=?",
                  (int(time.time()) - 5,))
    store.conn.commit()
    store.close()
    assert client.get(
        "/api/summary", headers={"Authorization": f"Bearer {token}"}
    ).status_code == 401


def test_a_short_password_is_refused_at_every_entry_point(db):
    store = Store(db)
    with pytest.raises(ValueError):
        investigators.create_investigator(store, "shorty", "Shorty", "abc")
    store.close()


def test_only_a_supervisor_can_create_accounts(client, analyst, db):
    head = {"Authorization": f"Bearer {token_for(client)}"}
    r = client.post("/api/investigator/accounts", headers=head, json={
        "username": "new-person", "display_name": "New", "password": "long-enough-1",
    })
    assert r.status_code == 403

    store = Store(db)
    investigators.create_investigator(store, "boss", "Boss", "long-enough-boss",
                                      role="SUPERVISOR")
    store.close()
    boss = {"Authorization": f"Bearer {token_for(client, 'boss', 'long-enough-boss')}"}
    r = client.post("/api/investigator/accounts", headers=boss, json={
        "username": "new-person", "display_name": "New", "password": "long-enough-1",
    })
    assert r.status_code == 200


def test_no_default_credential_exists(db):
    """A demonstration account is generated, never shipped."""
    store = Store(db)
    assert investigators.bootstrap_needed(store) is True
    first = investigators.ensure_demo_investigator(store)
    second = investigators.ensure_demo_investigator(store)
    store.close()
    assert first is not None and len(first["password"]) >= 8
    assert second is None, "the demo account is created once, not reset"


# --------------------------------------------------------------- the gate
WORKBENCH_ENDPOINTS = [
    "/api/summary",
    "/api/queue",
    "/api/evaluate",
    "/api/intel",
    "/api/live/held",
    "/api/live/feed",
    "/api/live/status",
    "/api/live/latency",
]


@pytest.mark.parametrize("path", WORKBENCH_ENDPOINTS)
def test_case_material_needs_a_session(client, path):
    r = client.get(path)
    assert r.status_code == 401, f"{path} answered without a credential"
    assert r.headers.get("WWW-Authenticate") == "Bearer"


def test_the_gate_is_a_deny_list_not_an_allow_list():
    """A route added tomorrow is protected because nobody did anything.

    This is the property that matters more than the current contents of either
    set. A list of paths to protect fails open on the one that was forgotten;
    a list of paths to exempt fails closed on it.
    """
    from fig.api.server import _needs_investigator

    assert _needs_investigator("/api/something-nobody-has-written-yet") is True
    assert _needs_investigator("/api/health") is False
    assert _needs_investigator("/api/live/pay") is False      # wallet session
    assert _needs_investigator("/api/investigator/login") is False


def test_health_stays_open(client):
    """A container orchestrator has no credential to offer."""
    assert client.get("/api/health").status_code == 200


def test_responses_carry_the_protective_headers(client, analyst):
    head = {"Authorization": f"Bearer {token_for(client)}"}
    r = client.get("/api/summary", headers=head)
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "no-store" in r.headers["Cache-Control"], (
        "a browser holding a case file after sign-out is a copy nobody revoked"
    )


def test_cors_does_not_permit_credentials():
    """Bearer tokens are attached deliberately; cookies are attached for you.

    Permitting credentials against a pattern-matched origin is what turns any
    page on the local network into an authenticated client of this API.
    """
    from fig.api import server as srv

    cors = [m for m in srv.app.user_middleware
            if "CORSMiddleware" in str(m.cls)]
    assert cors, "the CORS middleware should still be installed"
    assert cors[0].kwargs.get("allow_credentials") is False


# ------------------------------------------------------- session in the URL
def test_a_wallet_session_is_not_accepted_from_the_query_string(client):
    """A token in a URL lands in the access log, the history and the Referer."""
    device = {"fingerprint": "fp-query-string-test-handset"}
    registered = client.post("/api/live/register", json={
        "phone": "9222222222", "display_name": "Query", "pin": "1234",
        "device": device,
    }).json()
    sid = registered["session_id"]

    assert client.get(f"/api/live/me?session_id={sid}").status_code == 401
    assert client.get("/api/live/me",
                      headers={"X-FIG-Session": sid}).status_code == 200


def test_a_payment_cannot_carry_its_own_session_in_the_body(client):
    """The field is gone from the model, so it is dropped before the handler."""
    from fig.api.live import PayRequest

    assert "session_id" not in PayRequest.model_fields


# --------------------------------------------------------- the demo roster
#
# Signing in during a demonstration should not be a memory test. Offering the
# credentials on the page is a convenience with two obvious ways to become a
# defect, so both are pinned here: it must not appear outside demonstration
# mode, and it must never name a real account.
class TestDemoRoster:
    def test_nothing_is_offered_outside_demo_mode(self, client, monkeypatch):
        monkeypatch.setenv("FIG_DEMO_MODE", "0")
        body = client.get("/api/investigator/status").json()
        assert body["demo_mode"] is False
        assert body["demo_accounts"] == []

    def test_the_roster_appears_only_under_the_flag(self, client, monkeypatch):
        monkeypatch.setenv("FIG_DEMO_MODE", "1")
        body = client.get("/api/investigator/status").json()
        assert body["demo_mode"] is True
        names = {a["username"] for a in body["demo_accounts"]}
        assert names == {"demo-analyst", "demo-supervisor"}

    def test_the_offered_credentials_actually_work(self, client, monkeypatch):
        """A hint that does not sign you in is worse than no hint."""
        monkeypatch.setenv("FIG_DEMO_MODE", "1")
        for account in client.get("/api/investigator/status").json()["demo_accounts"]:
            r = client.post("/api/investigator/login", json={
                "username": account["username"], "password": account["password"],
            })
            assert r.status_code == 200, account["username"]
            assert r.json()["role"] == account["role"]

    def test_a_real_account_is_never_listed(self, client, analyst, monkeypatch):
        """The roster is a fixed set the platform created, not a directory.

        This is the property that matters. A sign-in form that enumerates its
        users is a staff directory, and the test asserting that an unknown
        username and a wrong password are indistinguishable would mean nothing
        if the usernames were printed above the box.
        """
        monkeypatch.setenv("FIG_DEMO_MODE", "1")
        listed = {a["username"] for a in
                  client.get("/api/investigator/status").json()["demo_accounts"]}
        assert "analyst" not in listed
        assert all(u.startswith("demo-") for u in listed)

    def test_no_password_is_ever_read_back_from_the_store(self, client, analyst, db):
        """Only the platform's own choices are shown, never a stored credential.

        `analyst`'s password is a PBKDF2 hash; nothing can render it. The demo
        entries carry a password because the platform *set* it, which is a
        different act from revealing one somebody trusted it with.
        """
        store = Store(db)
        stored = store.query("SELECT password_hash FROM investigators")
        store.close()
        assert all(len(row["password_hash"]) == 64 for row in stored)
        assert not any("a-long-enough-password" in row["password_hash"]
                       for row in stored)

    def test_creating_the_roster_is_idempotent(self, db, monkeypatch):
        monkeypatch.setenv("FIG_DEMO_MODE", "1")
        store = Store(db)
        first = investigators.ensure_demo_roster(store)
        second = investigators.ensure_demo_roster(store)
        count = store.scalar(
            "SELECT COUNT(*) FROM investigators WHERE username LIKE 'demo-%'")
        store.close()
        assert first == second
        assert count == len(investigators.DEMO_ROSTER), (
            "running it twice must not duplicate or reset an account"
        )

    def test_the_roster_grants_no_extra_access(self, client, monkeypatch):
        """A demo analyst is an ordinary INVESTIGATOR, with an analyst's limits."""
        monkeypatch.setenv("FIG_DEMO_MODE", "1")
        client.get("/api/investigator/status")
        token = client.post("/api/investigator/login", json={
            "username": "demo-analyst", "password": "demo-analyst-2026",
        }).json()["token"]
        head = {"Authorization": f"Bearer {token}"}
        assert client.get("/api/summary", headers=head).status_code == 200
        assert client.post("/api/investigator/accounts", headers=head, json={
            "username": "sneaky", "display_name": "S", "password": "long-enough-1",
        }).status_code == 403
