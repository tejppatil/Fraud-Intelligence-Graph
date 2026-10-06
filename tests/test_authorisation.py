"""The authorisation contract: what happens to money, and why.

These tests exist because the platform now stops payments. That is a
consequential act against a real customer, and the properties below are what
separate a defensible control from an arbitrary one:

  * a stopped payment moves no money, and the sender's balance proves it;
  * a stop always carries the reasons that produced it;
  * the rails' own rules are applied before the risk engine, so a limit breach
    never enters the fraud record as if it were a risk signal;
  * every held payment reaches a human who can release it, and the release is
    attributed and reasoned;
  * when the engine cannot answer, the failure behaviour is the one that was
    chosen, and the decision says it was degraded.
"""
from __future__ import annotations

import os

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from fig.api import server  # noqa: E402
from fig.config import DecisionPolicy  # noqa: E402
from fig.db.store import Store  # noqa: E402
from fig.generate import Generator, GeneratorConfig  # noqa: E402
from fig.ingest import Ingestor  # noqa: E402
from fig.payments import channels as rails  # noqa: E402
from fig.pipeline import run_analysis  # noqa: E402
from fig.risk.decision import (  # noqa: E402
    AUTHORISED,
    DECLINED,
    HELD,
    Authoriser,
    Decision,
)
from helpers import sign_in_investigator, wallet  # noqa: E402

PHONE = {
    "fingerprint": "fp-auth-primary",
    "os": "Android 14", "model_class": "handset", "app_version": "1.0.0",
    "attributes": {"timezone": "Asia/Kolkata", "cpu_cores": 8,
                   "touch_points": 5, "emulator_hints": []},
}
#: A second handset with weak automation tells but no failed sign-ins. This
#: lands in the HOLD band rather than the DECLINE band, which is what makes the
#: review path testable without depending on the population producing one.
SECOND_DEVICE = {
    "fingerprint": "fp-auth-second-device-clean",
    "os": "Android 13", "model_class": "handset", "app_version": "1.0.0",
    "attributes": {"platform": "Linux x86_64", "timezone": "Asia/Kolkata",
                   "cpu_cores": 2, "touch_points": 0,
                   "emulator_hints": ["Android on an x86 CPU",
                                      "only 2 CPU core(s)",
                                      "mobile user-agent with no touch support"]},
}

RIG = {
    "fingerprint": "fp-auth-attacker-rig",
    "os": "Android 11", "model_class": "handset", "app_version": "1.0.0",
    "attributes": {"platform": "Linux x86_64", "timezone": "UTC",
                   "cpu_cores": 2, "touch_points": 0,
                   "gpu_renderer": "SwiftShader",
                   "emulator_hints": ["Android on an x86 CPU",
                                      "only 2 CPU core(s)",
                                      "mobile user-agent with no touch support",
                                      "handset reporting a UTC clock"]},
}


#: Every request from a TestClient arrives from 127.0.0.1, so without this
#: each account in the module would share one address and the platform would
#: correctly raise a shared-address signal that nothing in the scenario put
#: there. Each account is therefore given its own origin, from TEST-NET-3,
#: which no bundled prefix resolves -- so the harness contributes no origin
#: signal at all rather than a misleading one.
def origin_for(phone: str) -> str:
    return f"203.0.113.{int(phone[-2:]) % 250 + 1}"


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    os.environ["FIG_DEMO_MODE"] = "1"
    data = tmp_path_factory.mktemp("auth-data")
    gen = Generator(GeneratorConfig(seed=4242, n_accounts=500, n_days=10))
    gen.run()
    gen.write(data)

    db = tmp_path_factory.mktemp("auth-db") / "fig.db"
    store = Store(db)
    store.reset()
    Ingestor(store).ingest_dataset(data)
    run_analysis(store)
    flagged = store.one(
        "SELECT subject_id, priority_score FROM risk_scores "
        "WHERE subject_type='account' ORDER BY priority_score DESC LIMIT 1"
    )
    vpa = store.scalar("SELECT vpa FROM accounts WHERE account_id=?",
                       (flagged["subject_id"],))
    store.close()

    server.configure(str(db))
    with TestClient(server.app) as c:
        c.db_path = str(db)                      # type: ignore[attr-defined]
        # The workbench endpoints require a signed-in investigator. The
        # token is attached as a default header so the assertions below
        # stay about fraud rather than about authentication.
        sign_in_investigator(c, str(db))

        c.flagged_vpa = vpa                      # type: ignore[attr-defined]
        c.flagged_id = flagged["subject_id"]     # type: ignore[attr-defined]
        yield c
    os.environ.pop("FIG_DEMO_MODE", None)


def register(client, phone, name="User", device=None, opening=500_000):
    r = client.post("/api/live/register", json={
        "phone": phone, "display_name": name, "pin": "1234",
        "opening_balance_paise": opening, "device": device or PHONE,
    }, headers={"X-Demo-Origin-IP": origin_for(phone)})
    assert r.status_code == 200, r.text
    return r.json()


def pay(client, session_id, phone, **body):
    """Submit a payment from `phone`'s own origin."""
    return client.post(
        "/api/live/pay",
        json=body,
        headers={"X-FIG-Session": session_id,
                 "X-Demo-Origin-IP": origin_for(phone)},
    )


def takeover_session(client, phone):
    """Drive the account-takeover shape and return the attacker's session."""
    for method in ("BIOMETRIC", "PIN"):
        client.post("/api/live/login", json={
            "phone": phone, "pin": "0000", "auth_method": method, "device": RIG,
        }, headers={"X-Demo-Origin-IP": origin_for(phone)})
    r = client.post("/api/live/link", json={
        "phone": phone, "otp": "999888", "device": RIG,
    }, headers={"X-Demo-Origin-IP": origin_for(phone)})
    assert r.status_code == 200, r.text
    return r.json()


# ------------------------------------------------------------- the contract
def test_an_ordinary_payment_is_authorised_and_settles(client):
    a = register(client, "9800000001", "Normal")
    b = register(client, "9800000002", "Friend", opening=0)
    r = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 25_000, "channel": "UPI",
    }, headers=wallet(a)).json()

    assert r["decision"]["outcome"] == AUTHORISED
    assert r["transaction"]["status"] == "SUCCESS"
    assert r["balance_paise"] == a["balance_paise"] - 25_000
    # the payee actually received it
    payee = client.get("/api/live/me", headers=wallet(b)).json()
    assert payee["balance_paise"] == 25_000


def test_a_stopped_payment_moves_no_money(client):
    """The whole thesis, in one assertion.

    Before authorisation existed the transaction was written first and the
    assessment merely printed afterwards, so a HOLD at priority 97 settled
    exactly like a CLEAR at 0.
    """
    a = register(client, "9800000010", "Victim")
    before = client.get("/api/live/me", headers=wallet(a)).json()["balance_paise"]

    session = takeover_session(client, "9800000010")
    r = client.post("/api/live/pay", json={"payee": client.flagged_vpa,
        "amount_paise": 300_000, "channel": "IMPS",
        "beneficiary_account": "123456789012", "ifsc": "HDFC0001234",
    }, headers=wallet(session)).json()

    assert r["decision"]["outcome"] in (HELD, DECLINED)
    assert r["transaction"]["status"] in ("PENDING", "FAILED")

    if r["decision"]["outcome"] == DECLINED:
        after = client.get("/api/live/me", headers=wallet(a)).json()["balance_paise"]
        assert after == before, "a declined payment must not touch the balance"


def test_every_stop_carries_its_reasons(client):
    """A payment stopped for reasons nobody wrote down cannot be appealed."""
    register(client, "9800000020", "Reasoned")
    session = takeover_session(client, "9800000020")
    r = client.post("/api/live/pay", json={"payee": client.flagged_vpa,
        "amount_paise": 250_000, "channel": "IMPS",
        "beneficiary_account": "123456789012", "ifsc": "HDFC0001234",
    }, headers=wallet(session)).json()

    d = r["decision"]
    if d["outcome"] == AUTHORISED:
        pytest.skip("this population did not produce a stop")
    assert d["reasons"], "a stop with no stated reason is not defensible"
    for reason in d["reasons"]:
        assert reason["text"].strip()
    assert d["policy_version"], "the operating point must be on the record"
    assert d["message"] and "fraud" not in d["message"].lower(), (
        "the customer message must not accuse anyone"
    )


def test_the_decision_is_recorded_with_the_policy_in_force(client):
    a = register(client, "9800000030", "Recorded")
    b = register(client, "9800000031", "Payee", opening=0)
    r = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 9_000, "channel": "UPI",
    }, headers=wallet(a)).json()

    store = Store(client.db_path)
    row = store.one("SELECT * FROM txn_decisions WHERE transaction_id=?",
                    (r["transaction"]["transaction_id"],))
    store.close()
    assert row is not None
    assert row["outcome"] == r["decision"]["outcome"]
    assert row["policy_version"]
    assert row["latency_ms"] >= 0


def test_decisions_are_append_only(client):
    import sqlite3
    store = Store(client.db_path)
    row = store.one("SELECT decision_id FROM txn_decisions LIMIT 1")
    assert row is not None
    with pytest.raises(sqlite3.IntegrityError):
        store.execute("UPDATE txn_decisions SET outcome='AUTHORISED' "
                      "WHERE decision_id=?", (row["decision_id"],))
    store.conn.rollback()
    store.close()


# --------------------------------------------------------------- the rails
def test_rail_limits_are_enforced_before_the_risk_engine(client):
    """A limit breach is not a risk signal and must not enter the fraud record."""
    a = register(client, "9800000040", "Limits", opening=100_000_000)
    b = register(client, "9800000041", "Payee", opening=0)

    over_upi = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 2_00_000_00, "channel": "UPI",
    }, headers=wallet(a))
    assert over_upi.status_code == 400
    assert "1,00,000" in over_upi.json()["detail"].replace(",", ",") or \
        "1.00 L" in over_upi.json()["detail"]

    under_rtgs = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 50_000, "channel": "RTGS",
        "beneficiary_account": "123456789012", "ifsc": "HDFC0001234",
    }, headers=wallet(a))
    assert under_rtgs.status_code == 400
    assert "at least" in under_rtgs.json()["detail"]

    store = Store(client.db_path)
    rejected = store.query(
        "SELECT 1 FROM txn_decisions d JOIN transactions t "
        "ON t.transaction_id = d.transaction_id WHERE t.amount_paise = ?",
        (2_00_000_00,),
    )
    store.close()
    assert not rejected, "a rail refusal must not become a fraud decision"


def test_bank_rails_require_account_and_ifsc(client):
    a = register(client, "9800000050", "Bank", opening=100_000_000)
    b = register(client, "9800000051", "Payee", opening=0)

    missing = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 30_000, "channel": "IMPS",
    }, headers=wallet(a))
    assert missing.status_code == 400
    assert "account number" in missing.json()["detail"]

    bad_ifsc = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 30_000, "channel": "IMPS",
        "beneficiary_account": "123456789012", "ifsc": "NOPE1",
    }, headers=wallet(a))
    assert bad_ifsc.status_code == 400
    assert "IFSC" in bad_ifsc.json()["detail"]

    ok = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 30_000, "channel": "IMPS",
        "beneficiary_account": "123456789012", "ifsc": "HDFC0001234",
    }, headers=wallet(a))
    assert ok.status_code == 200, ok.text


def test_upi_does_not_demand_bank_details(client):
    a = register(client, "9800000060", "Upi")
    b = register(client, "9800000061", "Payee", opening=0)
    r = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 5_000, "channel": "UPI",
    }, headers=wallet(a))
    assert r.status_code == 200, r.text


def test_channels_are_published_with_their_rules(client):
    body = client.get("/api/live/channels").json()
    codes = {c["code"] for c in body["channels"]}
    assert {"UPI", "IMPS", "NEFT", "RTGS"} <= codes
    rtgs = next(c for c in body["channels"] if c["code"] == "RTGS")
    assert rtgs["min_paise"] == 2_00_000_00
    neft = next(c for c in body["channels"] if c["code"] == "NEFT")
    assert neft["max_paise"] is None


# ---------------------------------------------------------------- the human
def test_a_held_payment_reserves_the_funds_and_reaches_a_human(client):
    """A held payment is stopped, its funds reserved, and releasable.

    Constructed rather than hoped for: a second handset with weak automation
    tells and no failed sign-ins lands at priority 66, inside the HOLD band.
    """
    a = register(client, "9800000070", "Holder")
    before = a["balance_paise"]
    link = client.post("/api/live/link", json={
        "phone": "9800000070", "otp": "111222", "device": SECOND_DEVICE,
    }, headers={"X-Demo-Origin-IP": origin_for("9800000070")}).json()
    payee = register(client, "9800000071", "HeldPayee", opening=0)

    r = pay(client, link["session_id"], "9800000070", payee=payee["vpa"],
            amount_paise=40_000, channel="UPI").json()
    assert r["decision"]["outcome"] == HELD, r["decision"]
    assert r["transaction"]["status"] == "PENDING"

    # The funds are reserved: spent from the sender's balance, not yet the
    # payee's. Without this a sender could queue many held payments against
    # one balance and have them all released later.
    assert r["balance_paise"] == before - 40_000
    recipient = client.get("/api/live/me", headers=wallet(payee)).json()
    assert recipient["balance_paise"] == 0, "a held payment has not been delivered"

    held = {"transaction_id": r["transaction"]["transaction_id"],
            "amount_paise": 40_000}
    queue = client.get("/api/live/held").json()
    assert queue["total"] >= 1
    assert queue["reserved_paise"] >= held["amount_paise"]
    row = next(x for x in queue["rows"]
               if x["transaction_id"] == held["transaction_id"])
    assert row["reasons"], "a held payment must show why it was held"

    released = client.post(
        f"/api/live/held/{held['transaction_id']}/release",
        json={"reason": "Confirmed with the customer by phone"},
    )
    assert released.status_code == 200, released.text
    assert released.json()["status"] == "SUCCESS"

    store = Store(client.db_path)
    assert store.scalar(
        "SELECT status FROM transactions WHERE transaction_id=?",
        (held["transaction_id"],)) == "SUCCESS"
    review = store.one("SELECT * FROM txn_reviews WHERE transaction_id=?",
                       (held["transaction_id"],))
    # The reviewer is the authenticated investigator the fixture signed in as,
    # resolved from the bearer token rather than read out of the request body.
    assert review["reviewer_id"].startswith("INV-")
    assert review["reason"]
    store.close()

    # released means delivered: the payee now actually has the money
    recipient = client.get("/api/live/me", headers=wallet(payee)).json()
    assert recipient["balance_paise"] == 40_000


def test_a_review_requires_a_reason(client):
    """A release with no reason recorded is indistinguishable from a bug."""
    r = client.post("/api/live/held/TXL-NOPE/release", json={})
    assert r.status_code == 422


def test_a_review_requires_an_authenticated_reviewer(client):
    """Releasing somebody's reserved money needs a session, not a name.

    This is the property the endpoint most needed. `reviewer_id` used to be a
    field in the request body, so the audit trail recorded whatever string
    arrived and anyone who could reach the port could move held funds and sign
    for it as anybody. Both halves are checked here: an unauthenticated release
    is refused, and an authenticated one is attributed to the session rather
    than to anything the caller said.
    """
    # A fresh client, because the fixture's default Authorization header would
    # otherwise be merged into anything this one passed.
    with TestClient(server.app) as anonymous:
        r = anonymous.post("/api/live/held/TXL-NOPE/release",
                           json={"reason": "let it through"})
    assert r.status_code == 401, r.text
    # Not a 404 for the unknown transaction: the endpoint must refuse before it
    # says anything about what does or does not exist behind it.
    assert "sign in" in r.json()["detail"].lower()


def test_the_reviewer_is_taken_from_the_session_not_the_request(client):
    """A caller cannot name somebody else as the reviewer."""
    store = Store(client.db_path)
    held_txn = store.scalar(
        "SELECT transaction_id FROM transactions "
        "WHERE status='PENDING' AND transaction_id LIKE 'TXL-%' LIMIT 1")
    store.close()
    if held_txn is None:
        pytest.skip("no held payment to review")

    r = client.post(
        f"/api/live/held/{held_txn}/reject",
        # `reviewer_id` is ignored: the model does not declare it, so it is
        # dropped before the handler ever sees it.
        json={"reason": "confirmed as fraud", "reviewer_id": "someone.else"},
    )
    assert r.status_code == 200, r.text

    store = Store(client.db_path)
    row = store.one(
        "SELECT reviewer_id FROM txn_reviews WHERE transaction_id=?",
        (held_txn,))
    store.close()
    assert row["reviewer_id"].startswith("INV-"), (
        "the reviewer must be the authenticated investigator, not a string "
        "the client supplied")
    assert row["reviewer_id"] != "someone.else"


def test_only_a_held_payment_can_be_reviewed(client):
    store = Store(client.db_path)
    settled = store.scalar(
        "SELECT transaction_id FROM transactions "
        "WHERE status='SUCCESS' AND transaction_id LIKE 'TXL-%' LIMIT 1")
    store.close()
    if settled is None:
        pytest.skip("no settled live payment to test against")
    r = client.post(f"/api/live/held/{settled}/release",
                    json={"reason": "no reason"})
    assert r.status_code == 409


# ------------------------------------------------------------- availability
def test_policy_thresholds_partition_the_band_range():
    policy = DecisionPolicy()
    assert policy.outcome_for(0) == AUTHORISED
    assert policy.outcome_for(policy.hold_at - 1) == AUTHORISED
    assert policy.outcome_for(policy.hold_at) == HELD
    assert policy.outcome_for(policy.decline_at - 1) == HELD
    assert policy.outcome_for(policy.decline_at) == DECLINED
    assert policy.outcome_for(100) == DECLINED


def test_a_broken_engine_fails_open_below_the_ceiling_and_holds_above():
    """A control with no defined failure behaviour has one anyway, by accident."""

    class Broken:
        def assess(self, *a, **k):
            raise RuntimeError("engine down")

    policy = DecisionPolicy(fail_open_ceiling_paise=2_500_00)
    authoriser = Authoriser(Broken(), policy=policy)

    small = authoriser.decide({"transaction_id": "T1", "ts_epoch": 0,
                               "src_account_id": "A", "dst_account_id": "B",
                               "amount_paise": 1_000_00})
    large = authoriser.decide({"transaction_id": "T2", "ts_epoch": 0,
                               "src_account_id": "A", "dst_account_id": "B",
                               "amount_paise": 9_000_00})

    assert small.outcome == AUTHORISED and small.degraded
    assert large.outcome == HELD and large.degraded
    # a degraded decision must still say why it went the way it did
    for d in (small, large):
        assert d.reasons and d.degraded_reason
        assert "could not rule" in d.reasons[0]["text"]


def test_an_answer_that_misses_the_budget_is_treated_as_degraded():
    """A late answer is not an answer; the customer has already given up."""
    import time as _time

    class Slow:
        def assess(self, *a, **k):
            _time.sleep(0.05)
            raise RuntimeError("never reached")

    policy = DecisionPolicy(budget_ms=0, fail_open_ceiling_paise=100_00)
    d = Authoriser(Slow(), policy=policy).decide(
        {"transaction_id": "T3", "ts_epoch": 0, "src_account_id": "A",
         "dst_account_id": "B", "amount_paise": 50_00})
    assert d.degraded


def test_decision_never_claims_a_person_did_anything():
    """`DECLINED` is a statement about a payment, not about a human being."""
    from fig.risk.decision import CUSTOMER_MESSAGE
    banned = ("fraud", "criminal", "guilty", "money launder", "mule")
    for outcome, message in CUSTOMER_MESSAGE.items():
        low = message.lower()
        assert not any(w in low for w in banned), (
            f"{outcome} message accuses the customer: {message}"
        )


def test_status_mapping_covers_every_outcome():
    from fig.risk.decision import OUTCOMES, TXN_STATUS
    from fig.ingest.loader import VALID_STATUS
    for outcome in OUTCOMES:
        assert outcome in TXN_STATUS
        assert TXN_STATUS[outcome] in VALID_STATUS, (
            "a decision must map onto a status the canonical loader accepts"
        )


# ------------------------------------------------------------------ latency
#
# The authorisation claim is an ordering claim: the decision happens before the
# money moves. An ordering claim with no measured distribution behind it is a
# design intention rather than a result, so the distribution is read back out
# of `txn_decisions` -- where every decision has been recording its own cost
# all along -- and these tests pin what that reading means.
def test_latency_is_reported_as_percentiles_not_a_mean(client):
    from fig.risk.decision import latency_report

    store = Store(client.db_path)
    report = latency_report(store)
    store.close()

    overall = report["overall"]
    assert overall["count"] > 0, "the suite has decided some payments by now"
    assert overall["p50_ms"] <= overall["p95_ms"] <= overall["p99_ms"]
    assert overall["p99_ms"] <= overall["max_ms"]
    assert report["budget_ms"] > 0


def test_every_percentile_is_a_latency_that_actually_happened(client):
    """Nearest-rank, not interpolated.

    For a claim about worst-case behaviour, an interpolated percentile reports
    a duration no decision ever took.
    """
    from fig.risk.decision import latency_report

    store = Store(client.db_path)
    observed = {int(r["latency_ms"]) for r in
                store.query("SELECT latency_ms FROM txn_decisions")}
    report = latency_report(store)
    store.close()

    for key in ("p50_ms", "p95_ms", "p99_ms", "max_ms"):
        assert report["overall"][key] in observed, key


def test_latency_is_broken_down_by_outcome(client):
    """A blended figure hides which arm of the decision is near the budget."""
    from fig.risk.decision import latency_report

    store = Store(client.db_path)
    report = latency_report(store)
    store.close()
    assert report["by_outcome"], "decisions were made; they had outcomes"
    assert set(report["by_outcome"]) <= {AUTHORISED, HELD, DECLINED}
    assert sum(v["count"] for v in report["by_outcome"].values()) \
        == report["overall"]["count"]


def test_latency_states_what_it_is_a_measurement_of(client):
    """A number a reader could mistake for a production benchmark should say
    so itself rather than rely on the reader remembering."""
    from fig.risk.decision import latency_report

    store = Store(client.db_path)
    report = latency_report(store)
    store.close()
    assert "not a load benchmark" in report["basis"]


def test_the_latency_endpoint_requires_a_session(client):
    with TestClient(server.app) as anonymous:
        assert anonymous.get("/api/live/latency").status_code == 401
    assert client.get("/api/live/latency").status_code == 200
