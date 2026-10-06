"""The read APIs behind the Rules & policy and Chains pages.

An investigator looking at a held payment is owed the rule that held it, in
words, with its thresholds -- not an identifier. These endpoints are where the
workbench gets that, so the tests check that nothing is missing: every account
rule, every payment-time check, and the policy exactly as it is configured,
including an honest statement of how well VPNs can be detected.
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
from fig.risk.transaction import WEIGHTS  # noqa: E402
from helpers import sign_in_investigator  # noqa: E402

JIO = {"X-Demo-Origin-IP": "49.36.40.50", "X-Demo-Origin-Country": "IN"}


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    mp.setenv("FIG_DEMO_MODE", "1")
    mp.setenv("FIG_TRUSTED_PROXY", "none")
    mp.delenv("IPQUALITYSCORE_API_KEY", raising=False)
    mp.setenv("IP_INTEL_PROVIDER", "static_asn")
    data = tmp_path_factory.mktemp("rules-data")
    gen = Generator(GeneratorConfig(seed=7373, n_accounts=500, n_days=10))
    gen.run()
    gen.write(data)
    db = tmp_path_factory.mktemp("rules-db") / "fig.db"
    s = Store(db)
    s.reset()
    Ingestor(s).ingest_dataset(data)
    run_analysis(s)
    s.close()
    server.configure(str(db))
    with TestClient(server.app) as c:
        c.db_path = str(db)                           # type: ignore[attr-defined]
        # A three-hop chain, so the chains endpoint has something to return.
        ws = []
        for n in range(4):
            r = c.post("/api/live/register", headers=JIO, json={
                "phone": f"98555{n:05d}", "display_name": f"C{n}", "pin": "1234",
                "device": {"fingerprint": f"fp-rules-handset-{n}"},
                "opening_balance_paise": 600_000 if n == 0 else 0})
            ws.append(r.json())
        for i, amt in enumerate((500_000, 480_000, 460_000)):
            last = c.post("/api/live/pay",
                          headers={"X-FIG-Session": ws[i]["session_id"], **JIO},
                          json={"payee": ws[i + 1]["vpa"], "amount_paise": amt,
                                "channel": "UPI"}).json()
        c.chain_txn = last["transaction"]["transaction_id"]   # type: ignore[attr-defined]
        c.chain_accounts = [w["account_id"] for w in ws]      # type: ignore[attr-defined]
        # A policy block, so the policy counts have something to count.
        c.post("/api/live/pay",
               headers={"X-FIG-Session": ws[0]["session_id"],
                        "X-Demo-Origin-IP": "8.8.4.4", "X-Demo-Origin-Country": "US"},
               json={"payee": ws[1]["vpa"], "amount_paise": 1_000, "channel": "UPI"})
        sign_in_investigator(c, str(db))
        yield c
    mp.undo()


def test_every_account_rule_is_listed_in_words(client):
    data = client.get("/api/rules").json()["data"]
    rules = data["rules"]
    assert len(rules) == 15
    for r in rules:
        assert r["name"] and r["severity"] and r["conditions"]
        assert all(isinstance(c, str) and c for c in r["conditions"])
        assert isinstance(r["fires"], int)
    r005 = next(r for r in rules if r["rule_id"] == "RULE-005")
    assert "account_age_days < 60" in r005["conditions"]
    assert any("ESCROW" in s for s in r005["suppressions"])


def test_every_payment_check_is_listed(client):
    data = client.get("/api/rules").json()["data"]
    codes = {c["code"] for c in data["checks"]}
    assert set(WEIGHTS) | {"mule_chain", "access_policy"} <= codes
    assert all(c["description"] for c in data["checks"])
    assert data["thresholds"] == {"hold_at": 61, "decline_at": 81}


def test_firing_counts_match_the_current_rule_hits(client):
    # Each analysis pass replaces every account's hits, so the table *is* the
    # current pass. `as_of_epoch` is per account (its last activity), not per
    # pass, and must not be used to pick "the latest" hits.
    s = Store(client.db_path)
    expected = {r["rule_id"]: r["n"] for r in s.query(
        "SELECT rule_id, COUNT(DISTINCT subject_id) AS n FROM rule_hits "
        "WHERE subject_type='account' AND contribution > 0 GROUP BY rule_id")}
    s.close()
    rules = client.get("/api/rules").json()["data"]["rules"]
    got = {r["rule_id"]: r["fires"] for r in rules if r["fires"]}
    assert got == expected
    assert max(expected.values()) > 1


def test_queue_filtered_by_a_rule_has_exactly_its_firing_accounts(client):
    rules = client.get("/api/rules").json()["data"]["rules"]
    firing = max(rules, key=lambda r: r["fires"])
    rows = client.get(f"/api/queue?rule={firing['rule_id']}&limit=500").json()["data"]
    assert len(rows) == min(firing["fires"], 500)


def test_policy_reports_its_settings_and_limited_vpn_detection(client):
    p = client.get("/api/policy").json()["data"]
    assert p["block_anonymisers"] is True
    assert p["allowed_countries"] == ["IN"]
    assert p["hold_unknown_country"] is True
    assert p["trusted_proxy"] == "none"
    assert p["vpn_detection"] == "LIMITED"
    assert p["provider"] == "static_asn"
    assert p["blocks_24h"]["GEO_BLOCKED"] >= 1


def test_chains_are_listed_with_their_hops(client):
    chains = client.get("/api/chains").json()["data"]["chains"]
    ours = next(c for c in chains if c["transaction_id"] == client.chain_txn)
    assert ours["length"] == 3
    assert ours["outcome"] == "HELD"
    assert [h["src"] for h in ours["hops"]] == client.chain_accounts[:3]
    assert all(h["transaction_id"] for h in ours["hops"])
    assert all(h["device_id"] for h in ours["hops"])
    assert "mule_chain" in ours["hops"][-1]["fired"]
    one = client.get(f"/api/chains/{ours['chain_id']}").json()["data"]
    assert one["chain_id"] == ours["chain_id"]


def test_unknown_chain_is_404(client):
    assert client.get("/api/chains/MC-nope").status_code == 404


@pytest.mark.parametrize("path", ["/api/rules", "/api/policy", "/api/chains"])
def test_read_apis_need_a_signed_in_investigator(client, path):
    token = client.headers.pop("Authorization")
    try:
        assert client.get(path).status_code == 401
    finally:
        client.headers["Authorization"] = token
