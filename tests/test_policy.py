"""The access policy: payments the platform refuses before scoring them.

Unlike every other control in the platform, these are not weighed. A payment
from outside the service country, or through an anonymising network, is
refused outright, because that is the operating rule the service has chosen --
not an inference about the person. The tests below pin three things: what is
refused, that nothing moves when it is, and that the platform never claims a
VPN check it could not actually perform.
"""
from __future__ import annotations

import pytest

from fig.risk import policy
from fig.risk.policy import PolicyConfig, PolicyInput

CFG = PolicyConfig(block_anonymisers=True, allowed_countries=frozenset({"IN"}),
                   hold_unknown_country=True, trusted_proxy="cloudflare")


def inp(**kw):
    base = dict(address="49.36.1.1", country="IN", country_source="cloudflare",
                is_vpn=False, is_proxy=False, is_tor=False, is_datacenter=False,
                provider="static_asn", private=False)
    base.update(kw)
    return PolicyInput(**base)


# ------------------------------------------------------------------ unit
def test_domestic_clean_address_passes():
    r = policy.evaluate(inp(), CFG)
    assert r.outcome == "PASS" and r.code is None


def test_foreign_country_is_declined():
    r = policy.evaluate(inp(country="US"), CFG)
    assert (r.outcome, r.code) == ("DECLINED", "GEO_BLOCKED")
    assert "India" in r.message


@pytest.mark.parametrize("flag", ["is_vpn", "is_proxy", "is_tor", "is_datacenter"])
def test_anonymising_networks_are_declined(flag):
    r = policy.evaluate(inp(**{flag: True}), CFG)
    assert (r.outcome, r.code) == ("DECLINED", "ANONYMISER_BLOCKED")
    assert "VPN" in r.message


def test_anonymiser_takes_precedence_over_country():
    # A VPN exit abroad is refused as a VPN: that is the actionable reason.
    r = policy.evaluate(inp(country="NL", is_vpn=True), CFG)
    assert r.code == "ANONYMISER_BLOCKED"


def test_unknown_country_is_held_not_allowed():
    r = policy.evaluate(inp(country=None, country_source=None), CFG)
    assert (r.outcome, r.code) == ("HELD", "GEO_UNKNOWN")


def test_private_address_through_the_tunnel_is_unknown_and_held():
    # In cloudflare mode every real payment arrives with a public address. A
    # private one means the request did not come through the tunnel at all.
    r = policy.evaluate(inp(address="192.168.1.20", country=None,
                            country_source=None, private=True), CFG)
    assert (r.outcome, r.code) == ("HELD", "GEO_UNKNOWN")


def test_private_address_on_a_lan_is_not_judged():
    lan = PolicyConfig(block_anonymisers=True, allowed_countries=frozenset({"IN"}),
                       hold_unknown_country=True, trusted_proxy="none")
    r = policy.evaluate(inp(address="192.168.1.20", country=None,
                            country_source=None, private=True), lan)
    assert r.outcome == "PASS"
    assert "private" in r.text.lower()


def test_each_switch_turns_its_block_off():
    off = PolicyConfig(block_anonymisers=False,
                       allowed_countries=frozenset(), hold_unknown_country=False,
                       trusted_proxy="cloudflare")
    assert policy.evaluate(inp(is_vpn=True), off).outcome == "PASS"
    assert policy.evaluate(inp(country="US"), off).outcome == "PASS"
    assert policy.evaluate(inp(country=None), off).outcome == "PASS"


def test_static_provider_is_reported_as_limited_vpn_detection():
    r = policy.evaluate(inp(provider="static_asn"), CFG)
    assert r.vpn_detection == "LIMITED"
    assert "VPN check limited" in r.text
    assert "not a VPN" not in r.text
    assert r.detection_source == "cloudflare+static_asn"


def test_ipqualityscore_is_full_vpn_detection():
    r = policy.evaluate(inp(provider="ipqualityscore"), CFG)
    assert r.vpn_detection == "FULL"
    assert "VPN check limited" not in r.text


def test_config_reads_environment(monkeypatch):
    monkeypatch.setenv("FIG_BLOCK_ANONYMISERS", "0")
    monkeypatch.setenv("FIG_ALLOWED_COUNTRIES", "in, np")
    monkeypatch.setenv("FIG_HOLD_UNKNOWN_COUNTRY", "0")
    monkeypatch.setenv("FIG_TRUSTED_PROXY", "cloudflare")
    cfg = PolicyConfig.from_env()
    assert cfg.block_anonymisers is False
    assert cfg.allowed_countries == frozenset({"IN", "NP"})
    assert cfg.hold_unknown_country is False
    assert cfg.trusted_proxy == "cloudflare"


# ------------------------------------------------------------------- API
pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from fig.api import server  # noqa: E402
from fig.db.store import Store  # noqa: E402

PHONE_A = {"fingerprint": "fp-policy-sender-handset", "os": "Android 14",
           "model_class": "handset", "app_version": "1.0.0"}
PHONE_B = {"fingerprint": "fp-policy-payee-handset", "os": "Android 13",
           "model_class": "handset", "app_version": "1.0.0"}

JIO = "49.36.20.30"            # Reliance Jio, India
NORDVPN = "37.120.130.5"       # a commercial VPN range in the bundled list


@pytest.fixture()
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("FIG_DEMO_MODE", "1")
    monkeypatch.setenv("FIG_TRUSTED_PROXY", "none")
    for key in ("FIG_BLOCK_ANONYMISERS", "FIG_ALLOWED_COUNTRIES",
                "FIG_HOLD_UNKNOWN_COUNTRY"):
        monkeypatch.delenv(key, raising=False)
    db = tmp_path / "policy.db"
    s = Store(db)
    s.reset()
    s.close()
    server.configure(str(db))
    with TestClient(server.app) as c:
        c.db_path = str(db)                       # type: ignore[attr-defined]
        yield c


def at(ip, country=None):
    h = {"X-Demo-Origin-IP": ip}
    if country:
        h["X-Demo-Origin-Country"] = country
    return h


def register(c, phone, device, ip=JIO):
    r = c.post("/api/live/register", headers=at(ip, "IN"), json={
        "phone": phone, "display_name": phone, "pin": "1234", "device": device,
        "opening_balance_paise": 1_000_000})
    assert r.status_code == 200, r.text
    return r.json()


def pay(c, who, payee, headers, amount=10_000, ref=None):
    body = {"payee": payee["vpa"], "amount_paise": amount, "channel": "UPI"}
    if ref:
        body["client_ref"] = ref
    r = c.post("/api/live/pay", json=body,
               headers={"X-FIG-Session": who["session_id"], **headers})
    assert r.status_code == 200, r.text
    return r.json()


def test_payment_from_abroad_is_declined_and_moves_nothing(api):
    a = register(api, "9822200001", PHONE_A)
    b = register(api, "9822200002", PHONE_B)
    # Signed in at home, paying from abroad: judged by where the payment is made.
    res = pay(api, a, b, at("8.8.4.4", "US"))
    assert res["decision"]["outcome"] == "DECLINED"
    assert res["decision"]["reasons"][0]["source"] == "policy:GEO_BLOCKED"
    assert "India" in res["decision"]["message"]
    assert res["balance_paise"] == 1_000_000

    s = Store(api.db_path)
    reasons = s.scalar("SELECT reasons FROM txn_decisions WHERE transaction_id=?",
                       (res["transaction"]["transaction_id"],))
    s.close()
    assert "policy:GEO_BLOCKED" in reasons


def test_payment_over_a_vpn_is_declined(api):
    a = register(api, "9822200011", PHONE_A)
    b = register(api, "9822200012", PHONE_B)
    res = pay(api, a, b, at(NORDVPN))
    assert res["decision"]["outcome"] == "DECLINED"
    assert res["decision"]["reasons"][0]["source"] == "policy:ANONYMISER_BLOCKED"
    assert res["balance_paise"] == 1_000_000


def test_domestic_payment_passes_the_policy_and_says_how_it_checked(api):
    a = register(api, "9822200021", PHONE_A)
    b = register(api, "9822200022", PHONE_B)
    res = pay(api, a, b, at(JIO, "IN"))
    assert res["decision"]["outcome"] == "AUTHORISED"
    check = next(c for c in res["assessment"]["checks"]
                 if c["code"] == "access_policy")
    assert check["fired"] is False
    assert check["values"]["vpn_detection"] == "LIMITED"
    assert "VPN check limited" in check["text"]


def test_blocked_payment_appears_in_the_live_feed(api):
    from helpers import sign_in_investigator

    a = register(api, "9822200031", PHONE_A)
    b = register(api, "9822200032", PHONE_B)
    res = pay(api, a, b, at("8.8.4.4", "US"))
    sign_in_investigator(api, api.db_path)
    feed = api.get("/api/live/feed?limit=10").json()
    ids = [r["transaction_id"] for r in feed["rows"]]
    assert res["transaction"]["transaction_id"] in ids


def test_replaying_a_blocked_payment_does_not_write_a_second_one(api):
    a = register(api, "9822200041", PHONE_A)
    b = register(api, "9822200042", PHONE_B)
    first = pay(api, a, b, at("8.8.4.4", "US"), ref="CR-policy-1")
    second = pay(api, a, b, at("8.8.4.4", "US"), ref="CR-policy-1")
    assert (first["transaction"]["transaction_id"]
            == second["transaction"]["transaction_id"])
    s = Store(api.db_path)
    n = s.scalar("SELECT COUNT(*) FROM transactions WHERE external_ref=?",
                 ("CR-policy-1",))
    s.close()
    assert n == 1


def test_repeated_blocks_count_against_later_payments(api):
    a = register(api, "9822200051", PHONE_A)
    b = register(api, "9822200052", PHONE_B)
    pay(api, a, b, at(NORDVPN))
    pay(api, a, b, at("8.8.4.4", "US"))
    res = pay(api, a, b, at(JIO, "IN"))
    fired = {c["code"] for c in res["assessment"]["checks"] if c["fired"]}
    assert "repeated_policy_blocks" in fired
