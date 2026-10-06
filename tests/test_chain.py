"""Mule chains: money that hops through several accounts on several phones.

Each hop on its own is an ordinary payment, and the existing pass-through check
only looks one hop back. The chain walk follows settled money backwards from
the paying account and names the whole path, so the payment that completes a
third hop carries the evidence of the two before it.

The chain is evidence, not a verdict. Money legitimately moves through several
accounts -- salary, rent, landlord -- so the signal is weighted and explained,
the window and ratio are settings, and on its own it can never refuse a
payment outright.
"""
from __future__ import annotations

import time

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from fig.api import server  # noqa: E402
from fig.config import ChainConfig, DecisionPolicy  # noqa: E402
from fig.db.store import Store  # noqa: E402

JIO = {"X-Demo-Origin-IP": "49.36.40.50", "X-Demo-Origin-Country": "IN"}


def phone(n: int) -> dict:
    return {"fingerprint": f"fp-chain-handset-{n:03d}", "os": "Android 14",
            "model_class": "handset", "app_version": "1.0.0"}


@pytest.fixture()
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("FIG_DEMO_MODE", "1")
    monkeypatch.setenv("FIG_TRUSTED_PROXY", "none")
    db = tmp_path / "chain.db"
    s = Store(db)
    s.reset()
    s.close()
    server.configure(str(db))
    with TestClient(server.app) as c:
        c.db_path = str(db)                          # type: ignore[attr-defined]
        c.n = 0                                      # type: ignore[attr-defined]
        yield c


def wallet(c, opening=0, device=None):
    c.n += 1
    r = c.post("/api/live/register", headers=JIO, json={
        "phone": f"98333{c.n:05d}", "display_name": f"W{c.n}", "pin": "1234",
        "device": device or phone(c.n), "opening_balance_paise": opening})
    assert r.status_code == 200, r.text
    return r.json()


def pay(c, src, dst, amount, headers=JIO):
    r = c.post("/api/live/pay", headers={"X-FIG-Session": src["session_id"],
                                         **headers},
               json={"payee": dst["vpa"], "amount_paise": amount,
                     "channel": "UPI"})
    assert r.status_code == 200, r.text
    return r.json()


def chain_check(res):
    return next(c for c in res["assessment"]["checks"] if c["code"] == "mule_chain")


def hops(c, n, amounts):
    """n+1 wallets and n payments along them; returns (wallets, results)."""
    ws = [wallet(c, opening=amounts[0] + 100_000)] + \
         [wallet(c) for _ in range(n)]
    out = []
    for i in range(n):
        out.append(pay(c, ws[i], ws[i + 1], amounts[i]))
    return ws, out


def test_two_hops_are_not_a_chain(api):
    _, res = hops(api, 2, [500_000, 480_000])
    assert chain_check(res[-1])["fired"] is False


def test_third_hop_is_held_with_the_chain_as_evidence(api):
    ws, res = hops(api, 3, [500_000, 480_000, 460_000])
    last = res[-1]
    check = chain_check(last)
    assert check["fired"] is True
    assert check["values"]["length"] == 3
    assert check["values"]["accounts"] == [w["account_id"] for w in ws]
    assert last["decision"]["outcome"] == "HELD"
    assert any(r["source"] == "txn:mule_chain" for r in last["decision"]["reasons"])


def test_a_single_ordinary_payment_is_not_held(api):
    a, b = wallet(api, opening=600_000), wallet(api)
    assert pay(api, a, b, 500_000)["decision"]["outcome"] == "AUTHORISED"


def test_forwarding_a_small_share_is_not_a_chain(api):
    ws = [wallet(api, opening=600_000), wallet(api), wallet(api), wallet(api)]
    pay(api, ws[0], ws[1], 500_000)
    pay(api, ws[1], ws[2], 150_000)          # 30% forwarded
    res = pay(api, ws[2], ws[3], 140_000)
    assert chain_check(res)["fired"] is False


def test_hops_outside_the_window_are_not_a_chain(api, monkeypatch):
    monkeypatch.setenv("FIG_CHAIN_WINDOW_HOURS", str(1 / 3600))   # one second
    ws = [wallet(api, opening=600_000), wallet(api), wallet(api), wallet(api)]
    pay(api, ws[0], ws[1], 500_000)
    pay(api, ws[1], ws[2], 480_000)
    time.sleep(2.1)
    res = pay(api, ws[2], ws[3], 460_000)
    assert chain_check(res)["fired"] is False


def test_a_held_hop_is_money_that_did_not_move(api):
    ws = [wallet(api, opening=600_000), wallet(api), wallet(api, opening=600_000),
          wallet(api)]
    pay(api, ws[0], ws[1], 500_000)
    # An address whose country cannot be established is held by the policy.
    held = pay(api, ws[1], ws[2], 480_000,
               headers={"X-Demo-Origin-IP": "41.190.2.2"})
    assert held["decision"]["outcome"] == "HELD"
    res = pay(api, ws[2], ws[3], 460_000)
    assert chain_check(res)["fired"] is False


def test_one_phone_operating_two_accounts_in_the_chain_is_noted(api):
    a = wallet(api, opening=600_000)
    b = wallet(api)
    c = wallet(api)
    d = wallet(api)
    pay(api, a, b, 500_000)
    # c's account is signed in on b's phone as well: one handset, two hops.
    c_on_b = api.post("/api/live/login", headers=JIO, json={
        "phone": "98333" + f"{3:05d}", "pin": "1234", "device": phone(2)}).json()
    pay(api, b, c, 480_000)
    res = pay(api, c_on_b, d, 460_000)
    values = chain_check(res)["values"]
    assert values["shared_phone"] is True
    assert values["added_hops"] >= 1


def test_the_chain_is_recorded(api):
    _, res = hops(api, 3, [500_000, 480_000, 460_000])
    s = Store(api.db_path)
    row = s.one("SELECT length, total_paise FROM mule_chains WHERE transaction_id=?",
                (res[-1]["transaction"]["transaction_id"],))
    s.close()
    assert row is not None
    assert row["length"] == 3
    assert row["total_paise"] == 500_000 + 480_000 + 460_000


def test_the_chain_signal_alone_cannot_decline():
    # The signal is capped below the decline threshold: evidence, not a verdict.
    assert ChainConfig().cap < DecisionPolicy().decline_at


def test_a_chain_is_held_even_when_each_hop_waited(api, monkeypatch):
    # A mule who waits before forwarding defeats the 30-minute pass-through
    # check. The chain is the same chain, and must be held on its own evidence.
    from fig.risk import transaction

    monkeypatch.setattr(transaction, "PASS_THROUGH_SECONDS", 1)
    ws = [wallet(api, opening=600_000), wallet(api), wallet(api), wallet(api)]
    pay(api, ws[0], ws[1], 500_000)
    time.sleep(2.5)          # epochs are whole seconds; clear the window
    pay(api, ws[1], ws[2], 480_000)
    time.sleep(2.5)
    res = pay(api, ws[2], ws[3], 460_000)
    fired = {c["code"] for c in res["assessment"]["checks"] if c["fired"]}
    assert "rapid_pass_through" not in fired
    assert "mule_chain" in fired
    assert res["decision"]["outcome"] == "HELD"


def test_pass_through_is_not_counted_twice_inside_a_chain(api):
    _, res = hops(api, 3, [500_000, 480_000, 460_000])
    reasons = {r["source"] for r in res[-1]["decision"]["reasons"]}
    assert "txn:mule_chain" in reasons
    assert "txn:rapid_pass_through" not in reasons
    assert res[-1]["decision"]["outcome"] == "HELD"
    check = next(c for c in res[-1]["assessment"]["checks"]
                 if c["code"] == "rapid_pass_through")
    assert check["fired"] is False
    assert "counted within the mule chain" in check["text"]
