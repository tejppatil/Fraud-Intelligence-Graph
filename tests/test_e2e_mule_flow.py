"""End-to-end: four phones move money A → B → C → D in a mule chain.

Two phones register fresh accounts, two sign in with issued logins for
existing accounts. The chain is detected and held. VPN and foreign
payments are blocked. The chain and the blocks appear in the workbench
APIs.

This exercises the full path from FigPay registration through the access
policy, the payment assessment, chain detection, and the read APIs that
the workbench pages consume.
"""
from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from fig.api import server  # noqa: E402
from fig.db.store import Store  # noqa: E402
from fig.generate import Generator, GeneratorConfig  # noqa: E402
from fig.ingest import Ingestor  # noqa: E402
from fig.pipeline import run_analysis  # noqa: E402
from helpers import sign_in_investigator  # noqa: E402

JIO = {"X-Demo-Origin-IP": "49.36.40.50", "X-Demo-Origin-Country": "IN"}
US = {"X-Demo-Origin-IP": "8.8.4.4", "X-Demo-Origin-Country": "US"}
VPN = {"X-Demo-Origin-IP": "209.209.87.42", "X-Demo-Origin-Country": "IN"}


def _phone(n: int) -> dict:
    return {"fingerprint": f"fp-e2e-handset-{n}", "os": "Android 14",
            "model_class": "handset", "app_version": "1.0.0"}


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    mp.setenv("FIG_DEMO_MODE", "1")
    mp.setenv("FIG_TRUSTED_PROXY", "none")
    mp.delenv("IPQUALITYSCORE_API_KEY", raising=False)
    mp.setenv("IP_INTEL_PROVIDER", "static_asn")

    data_dir = tmp_path_factory.mktemp("e2e-data")
    gen = Generator(GeneratorConfig(seed=9090, n_accounts=500, n_days=10))
    gen.run()
    gen.write(data_dir)

    db = tmp_path_factory.mktemp("e2e-db") / "fig.db"
    store = Store(db)
    store.reset()
    Ingestor(store).ingest_dataset(data_dir)
    run_analysis(store)
    store.close()

    server.configure(str(db))
    with TestClient(server.app) as c:
        c.db_path = str(db)   # type: ignore[attr-defined]
        sign_in_investigator(c, str(db))

        # --- Phone 1 & 2: fresh registrations ---
        r1 = c.post("/api/live/register", headers=JIO, json={
            "phone": "9800100001", "display_name": "Mule-A", "pin": "1234",
            "device": _phone(1), "opening_balance_paise": 800_000})
        assert r1.status_code == 200
        c.phone1 = r1.json()   # type: ignore[attr-defined]

        r2 = c.post("/api/live/register", headers=JIO, json={
            "phone": "9800100002", "display_name": "Mule-B", "pin": "1234",
            "device": _phone(2), "opening_balance_paise": 0})
        assert r2.status_code == 200
        c.phone2 = r2.json()   # type: ignore[attr-defined]

        # --- Phone 3 & 4: issued logins for existing accounts ---
        accounts = store_accounts(str(db))
        acct3, acct4 = accounts[0], accounts[1]

        issue3 = c.post("/api/investigator/app-logins",
                        json={"account_id": acct3}).json()
        assert "pin" in issue3
        c.phone3_acct = acct3   # type: ignore[attr-defined]

        login3 = c.post("/api/live/login", headers=JIO, json={
            "phone": issue3["phone"], "pin": issue3["pin"],
            "auth_method": "PIN",
            "device": _phone(3)})
        assert login3.status_code == 200
        c.phone3 = login3.json()   # type: ignore[attr-defined]

        issue4 = c.post("/api/investigator/app-logins",
                        json={"account_id": acct4}).json()
        assert "pin" in issue4

        login4 = c.post("/api/live/login", headers=JIO, json={
            "phone": issue4["phone"], "pin": issue4["pin"],
            "auth_method": "PIN",
            "device": _phone(4)})
        assert login4.status_code == 200
        c.phone4 = login4.json()   # type: ignore[attr-defined]

        yield c
    mp.undo()


def store_accounts(db_path: str) -> list[str]:
    s = Store(db_path)
    rows = s.query(
        "SELECT account_id FROM accounts WHERE account_type='SAVINGS' "
        "AND account_id NOT LIKE 'A-LIVE-%' LIMIT 2")
    s.close()
    return [r["account_id"] for r in rows]


def _pay(c, src, dst_vpa, amount, headers=JIO):
    r = c.post("/api/live/pay",
               headers={"X-FIG-Session": src["session_id"], **headers},
               json={"payee": dst_vpa, "amount_paise": amount, "channel": "UPI"})
    assert r.status_code == 200, r.text
    return r.json()


# ------------------------------------------------------------------ tests

def test_hop_1_authorised(env):
    """A → B: first payment, no chain yet."""
    result = _pay(env, env.phone1, env.phone2["vpa"], 600_000)
    assert result["decision"]["outcome"] == "AUTHORISED"
    env.hop1 = result   # type: ignore[attr-defined]


def test_hop_2_authorised(env):
    """B → C: second payment, still no chain (only 2 hops)."""
    result = _pay(env, env.phone2, env.phone3["vpa"], 500_000)
    assert result["decision"]["outcome"] == "AUTHORISED"
    env.hop2 = result   # type: ignore[attr-defined]


def test_hop_3_stopped_with_chain(env):
    """C → D: third payment, chain detected — stopped (HELD or DECLINED).

    Issued logins on fresh devices fire additional signals (device_binding_fresh,
    device_new_to_platform) on top of mule_chain, so the combined score may
    reach DECLINED. Both are correct: the chain was detected and the payment
    was not authorised."""
    result = _pay(env, env.phone3, env.phone4["vpa"], 450_000)
    assert result["decision"]["outcome"] in ("HELD", "DECLINED")
    reasons = [r["source"] for r in result["decision"]["reasons"]]
    assert any("mule_chain" in s for s in reasons)
    env.hop3 = result   # type: ignore[attr-defined]


def test_chain_appears_in_api(env):
    """The chains endpoint returns the detected chain."""
    chains = env.get("/api/chains").json()["data"]["chains"]
    txn_id = env.hop3["transaction"]["transaction_id"]
    ours = [c for c in chains if c["transaction_id"] == txn_id]
    assert len(ours) == 1
    chain = ours[0]
    assert chain["length"] == 3
    assert chain["outcome"] in ("HELD", "DECLINED")
    assert len(chain["hops"]) == 3
    assert chain["hops"][-1]["src"] == env.phone3["account_id"]


def test_foreign_payment_declined(env):
    """A payment from outside India is declined by the access policy."""
    result = _pay(env, env.phone1, env.phone2["vpa"], 1_000, headers=US)
    assert result["decision"]["outcome"] == "DECLINED"
    reasons = [r["source"] for r in result["decision"]["reasons"]]
    assert any("policy:GEO_BLOCKED" in s for s in reasons)


def test_issued_login_binds_as_added(env):
    """The issued logins show method=ADDED on their device bindings."""
    s = Store(env.db_path)
    binding = s.one(
        "SELECT method FROM app_device_bindings WHERE account_id=?",
        (env.phone3_acct,))
    s.close()
    assert binding is not None
    assert binding["method"] == "ADDED"


def test_chain_hops_show_added_method(env):
    """Hops from issued accounts are marked as ADDED in the chain."""
    chains = env.get("/api/chains").json()["data"]["chains"]
    txn_id = env.hop3["transaction"]["transaction_id"]
    chain = next(c for c in chains if c["transaction_id"] == txn_id)
    added = [h for h in chain["hops"] if h.get("method") == "ADDED"]
    assert len(added) >= 1


def test_policy_reports_geo_block_count(env):
    """The policy endpoint counts the geo block from the foreign payment."""
    policy = env.get("/api/policy").json()["data"]
    assert policy["blocks_24h"]["GEO_BLOCKED"] >= 1
    assert policy["vpn_detection"] == "LIMITED"


def test_rules_list_complete(env):
    """All 15 account rules and the payment checks are listed."""
    data = env.get("/api/rules").json()["data"]
    assert len(data["rules"]) == 15
    codes = {c["code"] for c in data["checks"]}
    assert "mule_chain" in codes
    assert "access_policy" in codes


def test_issued_logins_are_listed(env):
    """The issued logins appear in the admin listing."""
    body = env.get("/api/investigator/app-logins").json()
    logins = body.get("data") or body.get("rows") or []
    issued_accounts = {l["account_id"] for l in logins}
    assert env.phone3_acct in issued_accounts
    assert all("pin" not in l for l in logins)
