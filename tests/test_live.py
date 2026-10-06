"""Tests for the live acquisition path and per-transaction assessment.

Two properties are load-bearing and are asserted here rather than assumed.

The first is that the live channel cannot accept anything the batch channel
would have quarantined: it runs the same validators, so a self-transfer or an
unknown account is rejected at both doors or neither.

The second is that nothing in the new tables can express a verdict. The
existing suite asserts there is no `is_fraud` column anywhere; the live schema
adds five tables and an `action` column, and it would be easy for a verdict to
arrive through one of them without anyone noticing.
"""
from __future__ import annotations

import sqlite3
import time

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from fig.api import live, server  # noqa: E402
from fig.db.store import Store  # noqa: E402
from fig.generate import Generator, GeneratorConfig  # noqa: E402
from fig.ingest import Ingestor  # noqa: E402
from fig.ingest.loader import RowError  # noqa: E402
from fig.pipeline import run_analysis  # noqa: E402
from fig.risk.rules import RuleEngine  # noqa: E402
from fig.risk.transaction import (  # noqa: E402
    ACTIONS,
    VALID_ACTIONS,
    TransactionAssessor,
)
from helpers import sign_in_investigator, wallet  # noqa: E402

DEVICE = {
    "fingerprint": "fp-test-handset-en_IN-1080x2400",
    "os": "Android 14",
    "model_class": "handset",
    "app_version": "1.0.0",
}
OTHER_DEVICE = {
    "fingerprint": "fp-test-other-x86_64-en_US-1920x1080",
    "os": "Android 11",
    "model_class": "emulator",
    "app_version": "1.0.0",
}


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    """A small analysed database behind the live API."""
    data = tmp_path_factory.mktemp("live-data")
    gen = Generator(GeneratorConfig(seed=4242, n_accounts=300, n_days=7))
    gen.run()
    gen.write(data)

    db = tmp_path_factory.mktemp("live-db") / "fig.db"
    store = Store(db)
    store.reset()
    Ingestor(store).ingest_dataset(data)
    run_analysis(store)
    store.close()

    server.configure(str(db))
    with TestClient(server.app) as c:
        c.db_path = str(db)                     # type: ignore[attr-defined]
        # The workbench endpoints require a signed-in investigator. The
        # token is attached as a default header so the assertions below
        # stay about fraud rather than about authentication.
        sign_in_investigator(c, str(db))
        yield c


def register(client, phone, name="Test User", pin="1234", device=None):
    r = client.post("/api/live/register", json={
        "phone": phone, "display_name": name, "pin": pin,
        "device": device or DEVICE,
    })
    assert r.status_code == 200, r.text
    return r.json()


# --------------------------------------------------------------- acquisition
def test_register_creates_account_device_and_binding(client):
    r = register(client, "9000000001", "Asha")
    assert r["account_id"].startswith("A-LIVE-")
    assert r["vpa"].endswith("@fig")
    assert r["session_id"].startswith("S-LIVE-")
    assert r["balance_paise"] == live.OPENING_BALANCE_PAISE

    store = Store(client.db_path)
    binding = store.one(
        "SELECT method FROM app_device_bindings WHERE account_id=?",
        (r["account_id"],),
    )
    assert binding["method"] == "REGISTERED"
    # the session carries the device and address, which is the join the
    # assessment layer depends on
    sess = store.one("SELECT * FROM sessions WHERE session_id=?",
                     (r["session_id"],))
    assert sess["device_id"] and sess["ip_id"]
    store.close()


def test_duplicate_phone_is_refused(client):
    register(client, "9000000002")
    r = client.post("/api/live/register", json={
        "phone": "9000000002", "display_name": "Twin", "pin": "1234",
        "device": DEVICE,
    })
    assert r.status_code == 409


def test_pin_is_never_stored_in_clear(client):
    r = register(client, "9000000003", pin="8642")
    store = Store(client.db_path)
    row = store.one("SELECT pin_hash, pin_salt FROM app_users WHERE account_id=?",
                    (r["account_id"],))
    assert "8642" not in row["pin_hash"]
    assert len(row["pin_hash"]) == 64          # sha256 hex
    assert row["pin_salt"]
    store.close()


def test_failed_login_is_recorded_not_merely_refused(client):
    reg = register(client, "9000000004", pin="1111")
    before = client.get("/api/live/status").json()["auth_attempts"]
    r = client.post("/api/live/login", json={
        "phone": "9000000004", "pin": "9999", "auth_method": "BIOMETRIC",
        "device": OTHER_DEVICE,
    })
    assert r.status_code == 401
    after = client.get("/api/live/status").json()["auth_attempts"]
    assert after > before

    store = Store(client.db_path)
    row = store.one(
        "SELECT auth_method, auth_result FROM auth_attempts "
        "WHERE account_id=? ORDER BY attempt_id DESC LIMIT 1",
        (reg["account_id"],),
    )
    assert row["auth_result"] == "FAILED"
    assert row["auth_method"] == "BIOMETRIC"
    store.close()


def test_account_is_visible_only_on_devices_it_is_bound_to(client):
    a = register(client, "9000000005", "Alpha", "1234", DEVICE)
    b = register(client, "9000000006", "Beta", "1234", OTHER_DEVICE)

    seen_a = client.get("/api/live/me", headers=wallet(a)).json()
    seen_b = client.get("/api/live/me", headers=wallet(b)).json()

    ids_a = {x["account_id"] for x in seen_a["accounts"]}
    ids_b = {x["account_id"] for x in seen_b["accounts"]}
    assert a["account_id"] in ids_a
    assert a["account_id"] not in ids_b
    assert b["account_id"] not in ids_a


def test_linking_an_account_records_it_as_added(client):
    reg = register(client, "9000000007", "Victim", "1234", DEVICE)
    r = client.post("/api/live/link", json={
        "phone": "9000000007", "otp": "123456", "device": OTHER_DEVICE,
    })
    assert r.status_code == 200
    assert r.json()["account_id"] == reg["account_id"]

    store = Store(client.db_path)
    methods = {
        row["method"]
        for row in store.query(
            "SELECT method FROM app_device_bindings WHERE account_id=?",
            (reg["account_id"],),
        )
    }
    # both bindings survive: the account is on two devices by two routes, and
    # which route it took is the whole point
    assert methods == {"REGISTERED", "ADDED"}
    store.close()


def test_unknown_session_is_rejected(client):
    assert client.get("/api/live/me",
                      headers={"X-FIG-Session": "S-NOPE"}).status_code == 401
    # ... and so is one with no session header at all, which is the shape a
    # caller who found the endpoint in the OpenAPI schema would arrive in.
    assert client.get("/api/live/me").status_code == 401


# ------------------------------------------------------------------ payments
def test_payment_is_persisted_and_assessed(client):
    a = register(client, "9000000010", "Payer", "1234", DEVICE)
    b = register(client, "9000000011", "Payee", "1234", OTHER_DEVICE)

    r = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 12_500, "channel": "UPI", "note": "lunch",
    }, headers=wallet(a))
    assert r.status_code == 200, r.text
    body = r.json()
    txn = body["transaction"]
    assessment = body["assessment"]

    assert txn["src_account_id"] == a["account_id"]
    assert txn["dst_account_id"] == b["account_id"]
    assert assessment["action"] in VALID_ACTIONS
    assert 0.0 <= assessment["confidence"] <= 1.0
    # the assessment is persisted before the response is returned, so what the
    # caller receives already cites the evidence record it was derived from
    assert assessment["evidence_ids"] == [f"EV-TXN-{txn['transaction_id']}"]
    assert body["balance_paise"] == a["balance_paise"] - 12_500

    store = Store(client.db_path)
    stored = store.one(
        "SELECT * FROM txn_assessments WHERE transaction_id=?",
        (txn["transaction_id"],),
    )
    assert stored is not None
    assert stored["action"] in VALID_ACTIONS
    # every assessment cites the evidence record it was derived from
    assert stored["evidence_ids"] and "EV-TXN-" in stored["evidence_ids"]
    assert store.one("SELECT 1 FROM evidence WHERE evidence_id=?",
                     (f"EV-TXN-{txn['transaction_id']}",))
    store.close()


def test_payment_rejects_what_the_batch_loader_would_quarantine(client):
    """The live channel runs the same validators as the file channel."""
    a = register(client, "9000000012", "Solo", "1234", DEVICE)

    # paying yourself is a self-transfer, which validate_transaction rejects
    me = client.get("/api/live/me", headers=wallet(a)).json()
    r = client.post("/api/live/pay", json={"payee": me["account_id"],
        "amount_paise": 100, "channel": "UPI",
    }, headers=wallet(a))
    assert r.status_code == 400

    # an unknown payee is not a 500
    r = client.post("/api/live/pay", json={"payee": "nobody@nowhere",
        "amount_paise": 100, "channel": "UPI",
    }, headers=wallet(a))
    assert r.status_code == 404


def test_payment_beyond_balance_is_refused(client):
    a = register(client, "9000000013", "Broke", "1234", DEVICE)
    b = register(client, "9000000014", "Rich", "1234", OTHER_DEVICE)
    r = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": live.OPENING_BALANCE_PAISE * 10, "channel": "UPI",
    }, headers=wallet(a))
    assert r.status_code == 400


def test_feed_and_detail_agree(client):
    a = register(client, "9000000015", "Feeder", "1234", DEVICE)
    b = register(client, "9000000016", "Receiver", "1234", OTHER_DEVICE)
    pay = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 4_200, "channel": "UPI",
    }, headers=wallet(a)).json()
    txn_id = pay["transaction"]["transaction_id"]

    feed = client.get("/api/live/feed?limit=100").json()
    row = next(r for r in feed["rows"] if r["transaction_id"] == txn_id)
    assert row["action"] == pay["assessment"]["action"]
    assert row["amount_paise"] == 4_200

    detail = client.get(f"/api/live/transactions/{txn_id}").json()
    assert detail["assessed"] is True
    assert detail["assessment"]["action"] == row["action"]
    assert detail["session"] is not None
    assert detail["device"] is not None
    assert detail["limitations"]                 # never silently empty


def test_detail_for_unknown_transaction_is_404(client):
    assert client.get("/api/live/transactions/TXL-NOPE").status_code == 404


# ---------------------------------------------------------------- assessment
def test_assessment_records_checks_that_did_not_fire(client):
    """Absence of a finding is a finding, and has to be written down.

    A cleared payment that is merely silent cannot be distinguished from one
    the platform never looked at.
    """
    a = register(client, "9000000020", "Quiet", "1234", DEVICE)
    b = register(client, "9000000021", "Payee2", "1234", OTHER_DEVICE)
    pay = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 999, "channel": "UPI",
    }, headers=wallet(a)).json()

    checks = pay["assessment"]["checks"]
    assert checks, "an assessment must record what it evaluated"
    assert any(not c["fired"] for c in checks)
    for c in checks:
        assert c["text"].strip(), "every check must say what it found"


def test_every_scored_factor_carries_a_reason(client):
    a = register(client, "9000000022", "Reasoned", "1234", DEVICE)
    b = register(client, "9000000023", "Payee3", "1234", OTHER_DEVICE)
    pay = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 777, "channel": "UPI",
    }, headers=wallet(a)).json()
    a2 = pay["assessment"]
    if a2["priority_score"] > 0:
        assert a2["factors"], "a non-zero priority must decompose into signals"
    for f in a2["factors"]:
        assert f["text"].strip()
        assert f["contribution"] > 0


def test_unavailable_components_are_absent_not_zero(client):
    a = register(client, "9000000024", "Sparse", "1234", DEVICE)
    b = register(client, "9000000025", "Payee4", "1234", OTHER_DEVICE)
    pay = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 555, "channel": "UPI",
    }, headers=wallet(a)).json()
    comps = pay["assessment"]["components"]
    # no model is trained in this test run, so that component must report
    # absence rather than a zero that would drag the weighted mean down
    assert comps["model_score"]["available"] is False
    assert comps["model_score"]["score"] is None


def test_confidence_rises_with_evidence_coverage(client):
    """Confidence is about the assessment, not about anyone's conduct.

    A payment assessed with no session at all must be less confident than the
    same payment assessed with device and address telemetry attached.
    """
    store = Store(client.db_path)
    assessor = TransactionAssessor(store, ruleset_version=RuleEngine.load().version)
    txn = dict(store.one(
        "SELECT * FROM transactions WHERE transaction_id LIKE 'TXL-%' LIMIT 1"
    ))
    sess = store.one("SELECT * FROM sessions WHERE account_id=? "
                     "ORDER BY started_epoch DESC LIMIT 1",
                     (txn["src_account_id"],))

    blind = assessor.assess(txn, session=None)
    sighted = assessor.assess(txn, session=dict(sess))
    assert blind.confidence <= sighted.confidence
    store.close()


def test_band_to_action_mapping_is_total(client):
    from fig.config import BANDS
    for _lo, _hi, band in BANDS:
        assert band in ACTIONS
        assert ACTIONS[band] in VALID_ACTIONS


def test_simulated_origin_is_marked_and_only_honoured_in_demo_mode(
    client, monkeypatch
):
    a = register(client, "9000000030", "Origin", "1234", DEVICE)
    b = register(client, "9000000031", "Payee5", "1234", OTHER_DEVICE)

    monkeypatch.setenv("FIG_DEMO_MODE", "")
    off = client.post(
        "/api/live/pay",
        json={"payee": b["vpa"],
              "amount_paise": 111, "channel": "UPI"},
        headers={**wallet(a), "X-Demo-Origin-IP": "209.209.87.42"},
    ).json()
    assert off["assessment"]["origin"] == "OBSERVED"

    monkeypatch.setenv("FIG_DEMO_MODE", "1")
    on = client.post(
        "/api/live/pay",
        json={"payee": b["vpa"],
              "amount_paise": 112, "channel": "UPI"},
        headers={**wallet(a), "X-Demo-Origin-IP": "209.209.87.42"},
    ).json()
    assert on["assessment"]["origin"] == "SIMULATED"

    detail = client.get(
        f"/api/live/transactions/{on['transaction']['transaction_id']}"
    ).json()
    assert any("simulated" in l.lower() for l in detail["limitations"])


# -------------------------------------------------------------- the schema
def test_no_verdict_can_be_stored_anywhere_in_the_live_schema(client):
    """The platform rules on payments, never on people.

    `outcome` is binding -- a declined payment does not happen. But it is a
    decision about one transaction, not a finding about the person who
    attempted it, and nothing in these tables may assert the second. That
    line is the reason a stop is defensible: it says "we did not carry this
    payment, and here is why", which is a claim the platform can support.
    """
    forbidden = {"is_fraud", "fraud_verdict", "verdict", "guilty",
                 "is_mule", "confirmed_fraud", "fraudulent"}
    store = Store(client.db_path)
    tables = [
        r[0] for r in store.query(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    ]
    assert "txn_assessments" in tables
    for table in tables:
        cols = {
            r[1].lower()
            for r in store.conn.execute(f"PRAGMA table_info({table})")
        }
        assert not (cols & forbidden), f"{table} can express a verdict"
    store.close()


def test_assessments_are_append_only(client):
    store = Store(client.db_path)
    row = store.one("SELECT assessment_id FROM txn_assessments LIMIT 1")
    assert row is not None
    with pytest.raises(sqlite3.IntegrityError):
        store.execute(
            "UPDATE txn_assessments SET action='CLEAR' WHERE assessment_id=?",
            (row["assessment_id"],),
        )
    store.conn.rollback()
    store.close()


def test_transaction_scores_do_not_pollute_the_account_queue(client):
    """Transaction scores share the risk_scores table with account scores.

    They must not appear in the ranked investigation queue: the queue is a list
    of accounts an analyst should look at, and a payment is not an account.
    """
    store = Store(client.db_path)
    kinds = {
        r["subject_type"]
        for r in store.query("SELECT DISTINCT subject_type FROM risk_scores")
    }
    assert {"account", "transaction"} <= kinds
    store.close()

    rows = client.get("/api/queue?limit=200").json()["data"]
    assert rows
    assert all(not r["account"].startswith("TXL-") for r in rows)


def test_live_rows_carry_batch_lineage(client):
    """A payment observed live is as traceable as one loaded from a file."""
    store = Store(client.db_path)
    row = store.one(
        "SELECT t.batch_id, b.source FROM transactions t "
        "JOIN ingest_batches b ON b.batch_id = t.batch_id "
        "WHERE t.transaction_id LIKE 'TXL-%' LIMIT 1"
    )
    assert row is not None
    assert row["source"] == "live://payapp"
    store.close()


def test_rejected_live_rows_are_quarantined_with_a_reason(client):
    store = Store(client.db_path)
    ing = Ingestor(store, actor="test")
    before = store.count("ingest_rejects")
    with pytest.raises(RowError):
        ing.ingest_live_transaction({
            "transaction_id": "TXL-BAD-1",
            "ts_epoch": str(int(time.time())),
            "src_account_id": "A-NOPE-1",
            "dst_account_id": "A-NOPE-2",
            "amount_paise": "500",
            "channel": "UPI",
        })
    assert store.count("ingest_rejects") == before + 1
    reason = store.scalar(
        "SELECT reason FROM ingest_rejects ORDER BY reject_id DESC LIMIT 1"
    )
    assert "unknown account" in reason
    store.close()
