"""Tests for the investigator workbench API."""
from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from fig.analytics.detectors import DetectorSuite  # noqa: E402
from fig.analytics.profile import ProfileBuilder  # noqa: E402
from fig.api import server  # noqa: E402
from fig.db.store import Store  # noqa: E402
from fig.generate import Generator, GeneratorConfig  # noqa: E402
from fig.graph import FraudGraph  # noqa: E402
from fig.ingest import Ingestor  # noqa: E402
from fig.risk.fusion import FusionEngine  # noqa: E402
from fig.risk.rules import RuleEngine  # noqa: E402
from helpers import sign_in_investigator  # noqa: E402


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    """A fully analysed database behind the API."""
    data = tmp_path_factory.mktemp("api-data")
    gen = Generator(GeneratorConfig(seed=31337, n_accounts=500, n_days=10))
    gen.run()
    gen.write(data)

    db = tmp_path_factory.mktemp("api-db") / "fig.db"
    store = Store(db)
    store.reset()
    Ingestor(store).ingest_dataset(data)

    fg = FraudGraph.from_store(store)
    as_of = store.scalar("SELECT MAX(ts_epoch) FROM transactions")
    pb = ProfileBuilder(store, fg.financial, fg.digital, as_of)
    profiles = pb.build_all("24h")
    pb.persist(profiles, "24h")

    findings = DetectorSuite(fg.financial, profiles).run_all()
    engine = RuleEngine.load()
    hits = engine.evaluate(profiles)
    engine.persist(store, hits, profiles)

    fusion = FusionEngine()
    scores = {}
    for acct in profiles:
        rh, fd = hits.get(acct, []), findings.get(acct, [])
        if rh or fd:
            scores[acct] = fusion.fuse(acct, profiles[acct], rh, fd, engine.version)
    fusion.persist(store, scores)
    store.close()

    server.configure(str(db))
    c = TestClient(server.app)
    # The workbench answers questions about identifiable people, so every
    # analytical endpoint requires a signed-in investigator. Attached as a
    # default header here so the tests below stay about the answers.
    sign_in_investigator(c, str(db))
    return c


def test_health(client):
    body = client.get("/api/health").json()
    assert body["ok"] is True
    assert body["transactions"] > 0


def test_summary_reports_bands(client):
    body = client.get("/api/summary").json()
    assert body["as_of"], "every response must state its data cut-off"
    assert body["data"]["counts"]["accounts"] > 0
    assert body["data"]["bands"]


def test_queue_is_ranked_descending(client):
    rows = client.get("/api/queue?limit=40").json()["data"]
    assert rows
    priorities = [r["priority"] for r in rows]
    assert priorities == sorted(priorities, reverse=True)


def test_queue_band_filter(client):
    rows = client.get("/api/queue?limit=50&band=CRITICAL").json()["data"]
    assert all(r["band"] == "CRITICAL" for r in rows)


def test_account_view_carries_reasons_and_disclaimer(client):
    top = client.get("/api/queue?limit=1").json()["data"][0]
    d = client.get(f"/api/accounts/{top['account']}").json()["data"]
    assert d["priority"] is not None
    assert d["signals"], "a scored account must expose its contributing signals"
    assert "Not a determination" in d["disclaimer"]
    # absence must be representable, not folded into zero
    assert any(c["available"] is False for c in d["components"].values())


def test_unknown_account_is_404(client):
    assert client.get("/api/accounts/A-does-not-exist").status_code == 404


def test_trace_states_policy_and_completeness(client):
    top = client.get("/api/queue?limit=1").json()["data"][0]
    body = client.get(f"/api/trace?seed={top['account']}&depth=3").json()
    assert body["data"]["policy"] in {"FIFO", "PRORATA", "MAXIMAL"}
    assert "complete" in body["completeness"]


def test_trace_rejects_bad_policy(client):
    top = client.get("/api/queue?limit=1").json()["data"][0]
    r = client.get(f"/api/trace?seed={top['account']}&policy=INVENTED")
    assert r.status_code == 422


def test_network_distinguishes_edge_types(client):
    top = client.get("/api/queue?limit=1").json()["data"][0]
    d = client.get(f"/api/network/{top['account']}?money_hops=1").json()["data"]
    assert d["nodes"]
    types = {e["type"] for e in d["edges"]}
    assert types <= {"MONEY", "DEVICE", "IP"}
    vias = {n["via"] for n in d["nodes"]}
    assert "SEED" in vias


def test_evaluate_returns_network_recall(client):
    d = client.get("/api/evaluate").json()["data"]
    assert "network_recall_at_k" in d
    assert 0.0 <= d["pr_auc"] <= 1.0


def test_static_app_is_served(client):
    assert client.get("/").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/styles.css").status_code == 200
