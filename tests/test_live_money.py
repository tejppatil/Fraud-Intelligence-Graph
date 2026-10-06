"""Money-handling and evidence-state regressions for the live payment path.

Every test here pins a defect that was present and measurable in this codebase
rather than a hypothetical one. Two of them concern money moving incorrectly,
which is the one category where "it works when you click slowly" is not a
defence, and two concern the platform being unable to say what it had done.
"""
from __future__ import annotations

import threading

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from fig.api import live, server  # noqa: E402
from fig.db.store import Store  # noqa: E402
from fig.generate import Generator, GeneratorConfig  # noqa: E402
from fig.ingest import Ingestor  # noqa: E402
from fig.pipeline import run_analysis  # noqa: E402
from helpers import sign_in_investigator, wallet  # noqa: E402

DEVICE = {
    "fingerprint": "fp-money-primary-handset",
    "os": "Android 14",
    "model_class": "handset",
    "app_version": "1.0.0",
}
OTHER = {
    "fingerprint": "fp-money-secondary-handset",
    "os": "Android 13",
    "model_class": "handset",
    "app_version": "1.0.0",
}


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    data = tmp_path_factory.mktemp("money-data")
    gen = Generator(GeneratorConfig(seed=9090, n_accounts=500, n_days=10))
    gen.run()
    gen.write(data)

    db = tmp_path_factory.mktemp("money-db") / "fig.db"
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


def register(client, phone, name="User", pin="1234", device=None,
             opening=None):
    body = {"phone": phone, "display_name": name, "pin": pin,
            "device": device or DEVICE}
    if opening is not None:
        body["opening_balance_paise"] = opening
    r = client.post("/api/live/register", json=body)
    assert r.status_code == 200, r.text
    return r.json()


# ------------------------------------------------------------------- money
def test_concurrent_payments_cannot_overdraw(client):
    """The check-then-write race, pinned.

    Before the payment lock existed this was measurable: ten concurrent
    payments of Rs.200 against a Rs.1,000 balance all read the same balance,
    all passed the check, and the account finished Rs.600 overdrawn.
    """
    a = register(client, "9700000001", "Racer", opening=100_000)
    b = register(client, "9700000002", "Sink", device=OTHER, opening=0)

    outcomes: list[int] = []
    guard = threading.Lock()

    def spend() -> None:
        r = client.post("/api/live/pay", json={"payee": b["vpa"],
            "amount_paise": 20_000, "channel": "UPI",
        }, headers=wallet(a))
        with guard:
            outcomes.append(r.status_code)

    threads = [threading.Thread(target=spend) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    final = client.get("/api/live/me", headers=wallet(a)).json()
    assert final["balance_paise"] >= 0, (
        f"overdrawn to {final['balance_paise']} paise; outcomes {sorted(outcomes)}"
    )
    # Rs.1,000 can fund at most five payments of Rs.200.
    assert outcomes.count(200) <= 5


def test_a_replayed_payment_does_not_move_money_twice(client):
    """A double-tap, or a retry after a lost response, must be idempotent."""
    a = register(client, "9700000010", "Tapper", opening=200_000)
    b = register(client, "9700000011", "Recipient", device=OTHER, opening=0)
    before = a["balance_paise"]

    body = {
        "payee": b["vpa"],
        "amount_paise": 15_000, "channel": "UPI", "client_ref": "CR-test-001",
    }
    first = client.post("/api/live/pay", json=body, headers=wallet(a)).json()
    second = client.post("/api/live/pay", json=body, headers=wallet(a)).json()

    assert (first["transaction"]["transaction_id"]
            == second["transaction"]["transaction_id"])
    assert second.get("replayed") is True
    after = client.get("/api/live/me", headers=wallet(a)).json()
    assert after["balance_paise"] == before - 15_000


def test_distinct_references_are_distinct_payments(client):
    """Idempotency must not collapse two payments a user genuinely made."""
    a = register(client, "9700000020", "Twice", opening=200_000)
    b = register(client, "9700000021", "Payee", device=OTHER, opening=0)
    ids = set()
    for ref in ("CR-a", "CR-b"):
        r = client.post("/api/live/pay", json={"payee": b["vpa"],
            "amount_paise": 5_000, "channel": "UPI", "client_ref": ref,
        }, headers=wallet(a)).json()
        ids.add(r["transaction"]["transaction_id"])
    assert len(ids) == 2


def test_opening_balance_is_chosen_by_the_caller(client):
    assert register(client, "9700000040", "Default")["balance_paise"] == \
        live.OPENING_BALANCE_PAISE
    chosen = register(client, "9700000041", "Chooser", device=OTHER,
                      opening=77_700)
    assert chosen["balance_paise"] == 77_700


def test_topup_credits_the_balance_without_entering_the_ledger(client):
    """Money in from outside is not an edge in the payment graph.

    A synthetic funding account would be the largest payout hub in the
    population and would distort degree, centrality and the fan-out detector,
    all to represent money that never moved between two modelled parties.
    """
    a = register(client, "9700000030", "Topper", opening=10_000)
    before = a["balance_paise"]
    store = Store(client.db_path)
    txns_before = store.count("transactions")
    store.close()

    r = client.post("/api/live/topup", json={"amount_paise": 50_000, "source": "BANK",
    }, headers=wallet(a))
    assert r.status_code == 200, r.text
    assert r.json()["balance_paise"] == before + 50_000

    store = Store(client.db_path)
    assert store.count("transactions") == txns_before
    assert store.count("app_topups") >= 1
    store.close()

    me = client.get("/api/live/me", headers=wallet(a)).json()
    assert any(row.get("kind") == "TOPUP" for row in me["recent"])


# ------------------------------------------------------- device attributes
def test_reported_device_attributes_are_stored_and_returned(client):
    """The hash links accounts; the attributes are what a person reads.

    Storing only the fingerprint meant an investigator opening a held payment
    saw sixteen hex characters and learned nothing about the handset.
    """
    phone = dict(DEVICE, fingerprint="fp-attribute-test", attributes={
        "user_agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8a) Chrome/146",
        "platform": "Linux armv8l", "screen": "1080x2400x24",
        "timezone": "Asia/Kolkata", "tz_offset_min": -330,
        "language": "en-IN", "cpu_cores": 8, "device_memory_gb": 8,
        "touch_points": 5, "gpu_renderer": "Adreno (TM) 613",
        "emulator_hints": [],
    })
    a = register(client, "9700000050", "Attrs", device=phone)
    b = register(client, "9700000051", "Payee", device=OTHER, opening=0)
    pay = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 3_000, "channel": "UPI",
    }, headers=wallet(a)).json()

    detail = client.get(
        f"/api/live/transactions/{pay['transaction']['transaction_id']}"
    ).json()
    attrs = detail["device"]["attributes"]
    assert attrs is not None
    assert attrs["screen"] == "1080x2400x24"
    assert attrs["timezone"] == "Asia/Kolkata"
    assert attrs["cpu_cores"] == 8
    assert attrs["gpu_renderer"] == "Adreno (TM) 613"


def test_automation_indicators_become_a_weighted_signal(client):
    """Collected device data has to do something, not merely be displayed."""
    rig = {
        "fingerprint": "fp-emulator-signal-test",
        "os": "Android 11", "model_class": "handset", "app_version": "1.0.0",
        "attributes": {
            "user_agent": "Mozilla/5.0 (Linux; Android 11; sdk_gphone_x86_64)",
            "platform": "Linux x86_64", "screen": "1920x1080x24",
            "timezone": "UTC", "tz_offset_min": 0, "language": "en-US",
            "cpu_cores": 2, "device_memory_gb": 2, "touch_points": 0,
            "gpu_renderer": "SwiftShader",
            "emulator_hints": [
                "Android on an x86 CPU", "only 2 CPU core(s)",
                "mobile user-agent with no touch support",
                "handset reporting a UTC clock",
            ],
        },
    }
    a = register(client, "9700000060", "Rig", device=rig)
    b = register(client, "9700000061", "Payee", device=OTHER, opening=0)
    pay = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 9_000, "channel": "UPI",
    }, headers=wallet(a)).json()

    factors = pay["assessment"]["factors"]
    assert any("automation indicator" in f["text"] for f in factors), (
        "four automation indicators were reported and none reached the "
        f"assessment: {[f['text'] for f in factors]}"
    )


# -------------------------------------------------------- component states
def test_a_checked_component_is_not_reported_as_missing(client):
    """Three states, never two.

    "We evaluated the device and it was ordinary" and "we had no device
    telemetry at all" are different claims. Collapsing them rendered every
    cleared payment as a blank screen, which is what made the platform look
    like it was doing nothing at all.
    """
    a = register(client, "9700000070", "Clean", opening=50_000)
    b = register(client, "9700000071", "Payee", device=OTHER, opening=0)
    pay = client.post("/api/live/pay", json={"payee": b["vpa"],
        "amount_paise": 2_500, "channel": "UPI",
    }, headers=wallet(a)).json()

    comps = pay["assessment"]["components"]
    clean = [k for k, v in comps.items() if v["available"] and v.get("clean")]
    assert clean, f"nothing reported as checked-and-clean: {comps}"
    assert pay["assessment"]["confidence"] > 0.3, (
        "confidence should rise with evidence coverage, not sit at the floor"
    )
    assert len(pay["assessment"]["checks"]) >= 5


def test_a_clean_component_does_not_dilute_a_concerning_one():
    """Averaging clean zeros in would let a normal amount cancel a takeover.

    `financial_behaviour` carries the heaviest weight in the fusion config, so
    a quiet ledger averaged in as zero drags a screaming device signal down
    into MODERATE. One mode raising an alarm is not made less alarming by the
    others being quiet -- it is made less *corroborated*, which the bonus
    already expresses, and better *evidenced*, which confidence does.
    """
    from fig.risk.fusion import FusionEngine, Signal

    engine = FusionEngine()

    def score(evaluated):
        return engine.combine(
            subject="TXL-x",
            signals=[Signal("t:x", "digital_infra", 100.0, "device is new")],
            raw={"digital_infra": 100.0},
            as_of_epoch=0,
            ruleset_version="test",
            subject_type="transaction",
            evaluated=evaluated,
        )

    with_clean = score({"digital_infra", "financial_behaviour", "graph_structure"})
    without_clean = score(None)

    assert with_clean.priority == without_clean.priority
    fb = with_clean.components["financial_behaviour"]
    assert fb["available"] is True and fb["clean"] is True
    assert with_clean.components["digital_infra"]["clean"] is False
