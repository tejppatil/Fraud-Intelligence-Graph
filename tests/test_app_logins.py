"""Issuing FigPay logins for accounts that already exist in the platform.

The accounts the workbench investigates were not opened through the app, so no
phone could sign in to them. A supervisor can now issue one a login. The
account then appears on whichever phone signs in with it as `ADDED` -- which is
exactly the real-world shape of an account handed over to somebody else to
operate, and what the existing device-binding check reports.
"""
from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from fig.api import investigators, server  # noqa: E402
from fig.db.store import Store  # noqa: E402
from fig.generate import Generator, GeneratorConfig  # noqa: E402
from fig.ingest import Ingestor  # noqa: E402
from helpers import sign_in_investigator  # noqa: E402

PHONE = {"fingerprint": "fp-issued-login-handset", "os": "Android 14",
         "model_class": "handset", "app_version": "1.0.0"}


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    data = tmp_path_factory.mktemp("issue-data")
    gen = Generator(GeneratorConfig(seed=5151, n_accounts=500, n_days=10))
    gen.run()
    gen.write(data)
    db = tmp_path_factory.mktemp("issue-db") / "fig.db"
    s = Store(db)
    s.reset()
    Ingestor(s).ingest_dataset(data)
    investigators.create_investigator(s, "issue-analyst", "Analyst",
                                      "analyst-password", role="INVESTIGATOR")
    s.close()
    server.configure(str(db))
    with TestClient(server.app) as c:
        c.db_path = str(db)                          # type: ignore[attr-defined]
        sign_in_investigator(c, str(db))             # a SUPERVISOR
        yield c


def _account(client, n: int) -> str:
    s = Store(client.db_path)
    rows = s.query("SELECT account_id FROM accounts WHERE account_id LIKE 'A-%' "
                   "AND account_id NOT LIKE 'A-LIVE-%' ORDER BY account_id")
    s.close()
    return rows[n]["account_id"]


def issue(client, account_id, **kw):
    return client.post("/api/investigator/app-logins",
                       json={"account_id": account_id, **kw})


def test_supervisor_issues_a_login_and_the_pin_is_not_stored(client):
    acct = _account(client, 0)
    r = issue(client, acct)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["account_id"] == acct
    assert len(body["pin"]) == 6 and body["pin"].isdigit()
    assert body["phone"].isdigit() and len(body["phone"]) == 10
    s = Store(client.db_path)
    row = s.one("SELECT pin_hash FROM app_users WHERE account_id=?", (acct,))
    audit = s.scalar("SELECT detail FROM audit_log WHERE action='ISSUE_APP_LOGIN' "
                     "AND subject_id=?", (acct,))
    s.close()
    assert row["pin_hash"] != body["pin"]
    assert body["pin"] not in (audit or "")


def test_a_phone_signs_in_with_the_issued_login_as_an_added_account(client):
    acct = _account(client, 1)
    creds = issue(client, acct).json()
    r = client.post("/api/live/login", json={
        "phone": creds["phone"], "pin": creds["pin"], "device": PHONE})
    assert r.status_code == 200, r.text
    assert r.json()["account_id"] == acct
    assert r.json()["new_device"] is True
    s = Store(client.db_path)
    method = s.scalar("SELECT method FROM app_device_bindings WHERE account_id=?",
                      (acct,))
    s.close()
    assert method == "ADDED"


def test_issuing_twice_needs_reissue_and_revokes_the_old_pin(client):
    acct = _account(client, 2)
    first = issue(client, acct).json()
    assert issue(client, acct).status_code == 409
    second = issue(client, acct, reissue=True).json()
    assert second["reissued"] is True
    assert second["phone"] == first["phone"]
    old = client.post("/api/live/login", json={
        "phone": first["phone"], "pin": first["pin"], "device": PHONE})
    new = client.post("/api/live/login", json={
        "phone": second["phone"], "pin": second["pin"], "device": PHONE})
    if first["pin"] != second["pin"]:
        assert old.status_code == 401
    assert new.status_code == 200


def test_a_phone_number_can_be_chosen(client):
    acct = _account(client, 3)
    body = issue(client, acct, phone="9876500001").json()
    assert body["phone"] == "9876500001"


def test_an_analyst_cannot_issue_logins(client):
    login = client.post("/api/investigator/login", json={
        "username": "issue-analyst", "password": "analyst-password"}).json()
    r = client.post("/api/investigator/app-logins",
                    json={"account_id": _account(client, 4)},
                    headers={"Authorization": f"Bearer {login['token']}"})
    assert r.status_code == 403


def test_unknown_account_is_404(client):
    assert issue(client, "A-NOPE-0001").status_code == 404


def test_self_registered_account_cannot_be_issued(client):
    r = client.post("/api/live/register", json={
        "phone": "9811155501", "display_name": "Own", "pin": "1234",
        "device": PHONE})
    assert r.status_code == 200
    acct = r.json()["account_id"]
    assert issue(client, acct).status_code == 409
    assert issue(client, acct, reissue=True).status_code == 409


def test_balance_follows_the_ledger_and_never_starts_negative(client):
    s = Store(client.db_path)
    rows = s.query(
        """SELECT a.account_id,
                  COALESCE((SELECT SUM(amount_paise) FROM transactions
                            WHERE dst_account_id=a.account_id AND status='SUCCESS'),0)
                - COALESCE((SELECT SUM(amount_paise) FROM transactions
                            WHERE src_account_id=a.account_id
                              AND status IN ('SUCCESS','PENDING')),0) AS net
           FROM accounts a WHERE a.account_id NOT LIKE 'A-LIVE-%'
             AND a.account_id NOT IN (SELECT account_id FROM app_users)""")
    s.close()
    negative = next(r for r in rows if r["net"] < 0)
    positive = next(r for r in rows if r["net"] > 0)
    for row, expected in ((negative, 0), (positive, positive["net"])):
        creds = issue(client, row["account_id"]).json()
        me = client.post("/api/live/login", json={
            "phone": creds["phone"], "pin": creds["pin"], "device": PHONE}).json()
        assert me["balance_paise"] == expected


def test_listing_shows_issues_without_pins(client):
    rows = client.get("/api/investigator/app-logins").json()["rows"]
    assert rows
    assert all("pin" not in r for r in rows)
    assert {"account_id", "phone", "issued_by", "issued_at", "active"} <= set(rows[0])


def test_cli_issues_a_login_and_prints_the_pin_once(client, capsys):
    from fig import cli

    acct = _account(client, 20)
    assert cli.main(["--db", client.db_path, "app-login", "issue", acct]) == 0
    out = capsys.readouterr().out
    assert acct in out and "PIN" in out
    assert cli.main(["--db", client.db_path, "app-login", "list"]) == 0
    listing = capsys.readouterr().out
    assert acct in listing and "PIN" not in listing
