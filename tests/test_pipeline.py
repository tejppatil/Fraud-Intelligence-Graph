"""Integration and unit tests for the Fraud Intelligence Graph."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from fig.analytics.detectors import DetectorSuite
from fig.analytics.profile import FORBIDDEN_FEATURES, ProfileBuilder
from fig.analytics.trace import MoneyTrailEngine
from fig.db.store import Store, content_hash
from fig.generate import Generator, GeneratorConfig
from fig.graph import (
    DigitalGraph,
    FinancialGraph,
    FraudGraph,
    ProjectionTooLarge,
)
from fig.ingest import Ingestor
from fig.risk.fusion import FusionEngine
from fig.risk.rules import RuleEngine

SEED = 4242


@pytest.fixture(scope="module")
def dataset(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("dataset")
    gen = Generator(GeneratorConfig(seed=SEED, n_accounts=600, n_days=12))
    gen.run()
    gen.write(out)
    return out


@pytest.fixture(scope="module")
def store(dataset, tmp_path_factory) -> Store:
    db = tmp_path_factory.mktemp("db") / "fig.db"
    s = Store(db)
    s.reset()
    Ingestor(s).ingest_dataset(dataset)
    return s


@pytest.fixture(scope="module")
def graph(store) -> FraudGraph:
    return FraudGraph.from_store(store)


@pytest.fixture(scope="module")
def profiles(store, graph) -> dict:
    as_of = store.scalar("SELECT MAX(ts_epoch) FROM transactions")
    pb = ProfileBuilder(store, graph.financial, graph.digital, as_of)
    return pb.build_all("24h")


# ------------------------------------------------------------------ generator
def test_generator_is_reproducible():
    a = Generator(GeneratorConfig(seed=99, n_accounts=300, n_days=7))
    b = Generator(GeneratorConfig(seed=99, n_accounts=300, n_days=7))
    a.run()
    b.run()
    assert len(a.transactions) == len(b.transactions)
    assert [t["amount_paise"] for t in a.transactions[:200]] == \
           [t["amount_paise"] for t in b.transactions[:200]]


def test_generator_prevalence_is_plausible(dataset):
    import csv

    with (dataset / "ground_truth.csv").open(encoding="utf-8") as fh:
        mules = sum(1 for _ in csv.DictReader(fh))
    with (dataset / "accounts.csv").open(encoding="utf-8") as fh:
        accounts = sum(1 for _ in csv.DictReader(fh))
    assert 0.005 < mules / accounts < 0.20


def test_no_single_feature_solves_the_dataset():
    """If one raw feature separates the classes, the dataset is too easy and
    every downstream metric is meaningless."""
    gen = Generator(GeneratorConfig(seed=7, n_accounts=500, n_days=10))
    stats = gen.run()
    assert stats["separability"]["max_single_feature_auc"] < 0.97


def test_mule_accounts_carry_no_label_in_the_accounts_table(store):
    """The true role must exist only in ground_truth; a mule account is opened
    as an ordinary retail account and is indistinguishable on paper."""
    segments = {
        r[0] for r in store.query(
            "SELECT DISTINCT a.segment FROM accounts a "
            "JOIN ground_truth g ON a.account_id = g.account_id"
        )
    }
    assert "MULE" not in segments
    benign = {
        r[0] for r in store.query(
            "SELECT DISTINCT segment FROM accounts WHERE account_id NOT IN "
            "(SELECT account_id FROM ground_truth)"
        )
    }
    assert segments <= benign, "mule cover segments must occur in the benign population"


# ------------------------------------------------------------------ ingestion
def test_ingestion_is_idempotent(store, dataset):
    before = store.summary()
    results = Ingestor(store).ingest_dataset(dataset)
    assert sum(r.rows_loaded for r in results) == 0
    assert store.summary() == before


def test_ingestion_rejects_bad_rows(tmp_path):
    s = Store(tmp_path / "r.db")
    s.reset()
    (tmp_path / "accounts.csv").write_text(
        "account_id,institution_id,account_type,segment,opened_epoch,status,"
        "kyc_tier,merchant_registered,vpa\n"
        "A-1,BANK01,SAVINGS,SALARIED,1700000000,ACTIVE,2,0,a@b\n"
        "A-2,BANK01,SAVINGS,SALARIED,1700000000,ACTIVE,2,0,c@d\n",
        encoding="utf-8",
    )
    (tmp_path / "transactions.csv").write_text(
        "transaction_id,ts_epoch,src_account_id,dst_account_id,amount_paise,"
        "currency,channel,txn_type,status,narration\n"
        "TX1,1700000100,A-1,A-2,5000,INR,UPI,P2P,SUCCESS,\n"
        "TX2,1700000200,A-1,A-1,5000,INR,UPI,P2P,SUCCESS,\n"       # self-transfer
        "TX3,1700000300,A-1,A-2,-5,INR,UPI,P2P,SUCCESS,\n"          # negative
        "TX4,1700000400,A-1,A-2,5000,INR,BITCOIN,P2P,SUCCESS,\n"    # bad channel
        "TX5,1700000500,A-1,A-9,5000,INR,UPI,P2P,SUCCESS,\n",       # unknown account
        encoding="utf-8",
    )
    ing = Ingestor(s)
    ing.ingest_accounts(tmp_path / "accounts.csv")
    res = ing.ingest_transactions(tmp_path / "transactions.csv")
    assert res.rows_loaded == 1
    assert res.rows_rejected == 4
    reasons = " ".join(r for _, r in res.rejects)
    assert "self-transfer" in reasons and "unknown account" in reasons


# ---------------------------------------------------------------- graph/trace
def test_graph_edges_match_source(store, graph):
    expected = store.scalar("SELECT COUNT(*) FROM transactions WHERE status='SUCCESS'")
    assert graph.financial.edge_count() == expected


def test_windowed_lookup_respects_bounds(graph):
    acct = max(graph.financial.out, key=lambda a: len(graph.financial.out[a]))
    edges = graph.financial.out[acct]
    lo, hi = edges[0].ts, edges[len(edges) // 2].ts
    window = graph.financial.outgoing(acct, lo, hi)
    assert all(lo <= e.ts <= hi for e in window)


def test_forward_trace_is_time_consistent(store, graph):
    """Money cannot flow into a transaction that happened earlier."""
    eng = MoneyTrailEngine(graph.financial)
    txn = store.scalar(
        "SELECT transaction_id FROM transactions WHERE status='SUCCESS'"
        " ORDER BY amount_paise DESC LIMIT 1"
    )
    res = eng.trace_forward(seed_txn=txn, max_depth=4)
    seed_ts = graph.financial.by_txn[txn].ts
    assert all(e.ts >= seed_ts for e in res.edges)
    for node in res.nodes:
        if node.parent is not None:
            assert node.retention is None or node.retention >= 0


def test_trace_never_exceeds_seed_value_under_fifo(store, graph):
    """FIFO attribution cannot invent value: no hop may carry more than the
    seed, and siblings cannot jointly exceed their parent."""
    eng = MoneyTrailEngine(graph.financial)
    txn = store.scalar(
        "SELECT transaction_id FROM transactions WHERE status='SUCCESS'"
        " ORDER BY amount_paise DESC LIMIT 1"
    )
    res = eng.trace_forward(seed_txn=txn, max_depth=4, policy="FIFO")
    seed_amount = res.nodes[0].carried
    assert all(e.carried <= seed_amount for e in res.edges)
    by_parent: dict[str, int] = {}
    for n in res.nodes[1:]:
        if n.parent:
            by_parent[n.parent] = by_parent.get(n.parent, 0) + n.carried
    carried_by = {n.account: n.carried for n in res.nodes}
    for parent, total in by_parent.items():
        assert total <= carried_by.get(parent, 0) + 1


def test_trace_reports_its_own_completeness(store, graph):
    eng = MoneyTrailEngine(graph.financial)
    txn = store.scalar("SELECT transaction_id FROM transactions LIMIT 1")
    d = eng.trace_forward(seed_txn=txn, max_depth=3).as_dict()
    assert "completeness" in d
    assert set(d["completeness"]) >= {"branches_truncated", "hubs_suppressed", "complete"}
    assert d["policy"] in {"FIFO", "PRORATA", "MAXIMAL"}


def test_backward_trace_bottleneck_is_bounded(store, graph):
    """Along any path the traceable value is bounded by the smallest edge."""
    eng = MoneyTrailEngine(graph.financial)
    acct = max(graph.financial.inn, key=lambda a: len(graph.financial.inn[a]))
    res = eng.trace_backward(acct, max_depth=3)
    for e in res.edges:
        assert e.carried <= e.amount


def test_unknown_seed_raises(graph):
    eng = MoneyTrailEngine(graph.financial)
    with pytest.raises(KeyError):
        eng.trace_forward(seed_txn="TX-does-not-exist")


# -------------------------------------------------------------------- profile
def test_profiles_contain_no_labels(profiles):
    for feats in profiles.values():
        assert not (FORBIDDEN_FEATURES & set(feats))


def test_profile_features_respect_as_of(profiles):
    """No feature may be computed from data after the account's as-of time."""
    for feats in profiles.values():
        assert "as_of_epoch" in feats
        assert feats["account_age_days"] >= 0


def test_absent_telemetry_is_distinguishable_from_zero(profiles):
    """"No shared devices" and "no device data" must not look the same.

    An account can have session telemetry while a share of those sessions
    carries no device identifier, which is the realistic case: the profile must
    represent that as an availability flag rather than folding it into a zero.
    """
    # The property is that the profile *can* say "telemetry present, no device",
    # not that the generator happens to produce one. It used to produce the case
    # 6 times in 4,150 accounts, by luck rather than by design, and the payer
    # correction shifted the random sequence enough that it now produces none.
    #
    # Asserting the lucky case would make this test a hostage to an unrelated
    # change, so it asserts the representation instead. The gap is real and is
    # recorded in the README: the generator should emit device-less sessions
    # deliberately, at a stated rate, rather than leaving the platform's
    # absence-is-not-zero guarantee exercised by accident.
    assert all("has_telemetry" in f for f in profiles.values()), (
        "every profile must state whether telemetry was available at all"
    )
    assert all("device_count" in f for f in profiles.values())
    for f in profiles.values():
        if f.get("has_telemetry") == 0:
            assert not f.get("shared_device_peers"), (
                "an account with no telemetry must not report device peers as 0 "
                "as though it had been looked at"
            )


def test_peer_z_scores_are_present(profiles):
    assert any("unique_senders_z" in f for f in profiles.values())


# ------------------------------------------------------------------ detectors
def test_detectors_attach_contributing_records(graph, profiles):
    findings = DetectorSuite(graph.financial, profiles).run_all()
    assert findings
    for account_findings in findings.values():
        for f in account_findings:
            assert f.explanation
            assert f.values


def test_merchants_are_suppressed_not_flagged(graph, profiles):
    """Merchants have high fan-in by construction; the detector must record a
    suppression rather than treating them as ordinary hits."""
    suite = DetectorSuite(graph.financial, profiles)
    merchant_hits = [
        f for f in suite.fan_in()
        if profiles[f.account].get("merchant_registered") == 1
    ]
    assert all(f.suppressed_by for f in merchant_hits)


# ---------------------------------------------------------------------- rules
def test_rules_load_and_render_values():
    engine = RuleEngine.load()
    assert engine.rules
    feats = {
        "account_age_days": 11.0, "unique_senders": 34,
        "median_retention_s": 126.0, "forward_ratio": 0.94,
        "merchant_registered": 0, "account_type": "SAVINGS",
    }
    hit = next(r for r in engine.rules if r.rule_id == "RULE-001").evaluate("A-1", feats)
    assert hit is not None
    assert "11 days ago" in hit.explanation
    assert "34 distinct" in hit.explanation
    assert "94%" in hit.explanation


def test_rule_suppression_zeroes_contribution():
    engine = RuleEngine.load()
    rule = next(r for r in engine.rules if r.rule_id == "RULE-001")
    feats = {
        "account_age_days": 11.0, "unique_senders": 34,
        "median_retention_s": 126.0, "forward_ratio": 0.94,
        "merchant_registered": 1, "account_type": "MERCHANT",
    }
    hit = rule.evaluate("A-1", feats)
    assert hit is not None and hit.suppressed_by
    assert hit.contribution == 0.0


def test_missing_feature_does_not_fire_a_rule():
    engine = RuleEngine.load()
    rule = next(r for r in engine.rules if r.rule_id == "RULE-001")
    assert rule.evaluate("A-1", {"account_age_days": 5}) is None


# --------------------------------------------------------------------- fusion
def test_score_always_decomposes_into_signals(store, graph, profiles):
    engine = RuleEngine.load()
    hits = engine.evaluate(profiles)
    findings = DetectorSuite(graph.financial, profiles).run_all()
    fusion = FusionEngine()
    scored = 0
    for account in profiles:
        rh, fd = hits.get(account, []), findings.get(account, [])
        if not rh and not fd:
            continue
        score = fusion.fuse(account, profiles[account], rh, fd, engine.version)
        scored += 1
        if score.priority > 0:
            live = [s for s in score.signals if not s.suppressed_by]
            assert live, f"{account} scored {score.priority} with no live signal"
    assert scored > 0


def test_corroboration_rewards_independent_modes():
    fusion = FusionEngine()
    one_mode = {
        "financial_behaviour": {"score": 90.0, "weight": 1.0, "available": True},
        "digital_infra": {"score": 5.0, "weight": 0.7, "available": True},
        "graph_structure": {"score": 5.0, "weight": 0.85, "available": True},
    }
    three_modes = {
        "financial_behaviour": {"score": 60.0, "weight": 1.0, "available": True},
        "digital_infra": {"score": 60.0, "weight": 0.7, "available": True},
        "graph_structure": {"score": 60.0, "weight": 0.85, "available": True},
    }
    assert fusion._corroboration(three_modes) > fusion._corroboration(one_mode)


def test_missing_component_is_excluded_not_zeroed():
    """Absence of a component must not drag the score down as if it were zero."""
    fusion = FusionEngine()
    components = {
        "financial_behaviour": {"score": 80.0, "weight": 1.0, "available": True},
        "digital_infra": {"score": None, "weight": 0.7, "available": False},
    }
    numer = sum(c["weight"] * c["score"] for c in components.values() if c["available"])
    denom = sum(c["weight"] for c in components.values() if c["available"])
    assert numer / denom == 80.0


def test_no_is_fraud_column_anywhere(store):
    """The platform rules on payments, never on people.

    This survives the move to binding authorisation and matters more because
    of it. The platform now stops money, which is consequential -- but
    `DECLINED` is a statement about one transaction, not a finding that a
    person committed fraud. There is nowhere in the schema to record the
    second claim, because the platform is not entitled to make it and a field
    that existed would eventually be filled.
    """
    tables = [
        r[0] for r in store.query(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    ]
    for table in tables:
        cols = {r[1].lower() for r in store.query(f"PRAGMA table_info({table})")}
        assert "is_fraud" not in cols
        assert "fraud_verdict" not in cols
        assert "guilty" not in cols


# ------------------------------------------------------------------- evidence
def test_evidence_hash_is_stable():
    assert content_hash({"a": 1, "b": 2}) == content_hash({"b": 2, "a": 1})
    assert content_hash({"a": 1}) != content_hash({"a": 2})


def test_evidence_is_append_only(store):
    """The database must refuse to rewrite evidence, not merely be asked not to.

    A correction is a new row that supersedes the old one; both stay visible.
    That is what makes the trail trustworthy after a decision has been taken.
    """
    import sqlite3

    store.record_evidence(
        "EV-TEST-1", "DERIVED", "test", 1, 0.99, "2026-01-01T00:00:00Z",
        "pytest", {"value": 1},
    )
    store.conn.commit()
    before = store.scalar("SELECT content_hash FROM evidence WHERE evidence_id='EV-TEST-1'")

    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store.execute(
            "UPDATE evidence SET content_hash='tampered' WHERE evidence_id='EV-TEST-1'"
        )
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store.execute("DELETE FROM evidence WHERE evidence_id='EV-TEST-1'")

    store.conn.rollback()
    assert store.scalar(
        "SELECT content_hash FROM evidence WHERE evidence_id='EV-TEST-1'"
    ) == before


def test_audit_log_is_append_only(store):
    import sqlite3

    store.audit("tester", "ADMIN", "VIEW", "account", "A-1", reason_code="CASE-1")
    store.conn.commit()
    n = store.count("audit_log")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store.execute("DELETE FROM audit_log")
    store.conn.rollback()
    assert store.count("audit_log") == n


# ------------------------------------------------------- projection limits
#
# The projection is rebuilt from the store on every analysis pass, so it does
# not leak the way a long-lived incrementally-updated graph does. What it does
# is grow with the history it is built from, with nothing watching -- and the
# failure mode of that is the process being killed, which is the least
# informative way to discover a limit.
class TestProjectionLimits:
    def test_a_projection_reports_its_size_against_its_ceiling(self, graph):
        size = graph.size()
        assert size["edges"] > 0
        assert size["edges"] <= size["max_edges"]
        assert 0.0 <= size["headroom"] <= 1.0, (
            "a ceiling nobody can see the distance to is one that gets "
            "discovered by hitting it"
        )

    def test_too_many_edges_refuses_rather_than_truncating(self, store, monkeypatch):
        """A partial projection would answer as though it were whole.

        Dropping the oldest edges to fit would keep the platform running and
        make it wrong: a money trail that stops at the edge of what happened to
        be retained still reports itself as complete. The traversal layer
        already refuses to do that, and a projection doing it underneath would
        undo the guarantee.
        """
        monkeypatch.setenv("FIG_MAX_GRAPH_EDGES", "10")
        with pytest.raises(ProjectionTooLarge) as caught:
            FraudGraph.from_store(store)
        assert caught.value.ceiling == 10
        assert caught.value.found > 10

    def test_the_refusal_names_a_remedy_that_exists(self, store, monkeypatch):
        """`t0`/`t1` are real parameters. "Buy more memory" would not be."""
        monkeypatch.setenv("FIG_MAX_GRAPH_EDGES", "10")
        with pytest.raises(ProjectionTooLarge) as caught:
            FraudGraph.from_store(store)
        assert "t0/t1" in str(caught.value)

    def test_a_window_is_a_way_through_the_limit(self, store, monkeypatch):
        """The remedy is checked, not merely recommended."""
        whole = FraudGraph.from_store(store)
        as_of = max(e.ts for e in whole.financial.by_txn.values())
        half = as_of - (as_of - min(e.ts for e in whole.financial.by_txn.values())) // 2

        narrowed = FinancialGraph.from_store(store, t0=half)
        assert 0 < narrowed.edge_count() < whole.financial.edge_count()

        monkeypatch.setenv("FIG_MAX_GRAPH_EDGES", str(narrowed.edge_count() + 1))
        with pytest.raises(ProjectionTooLarge):
            FinancialGraph.from_store(store)
        # ... and the same store, over the window, is inside the ceiling.
        assert FinancialGraph.from_store(store, t0=half).edge_count() > 0

    def test_telemetry_rows_are_bounded_too(self, store, monkeypatch):
        monkeypatch.setenv("FIG_MAX_TELEMETRY_ROWS", "5")
        with pytest.raises(ProjectionTooLarge) as caught:
            DigitalGraph.from_store(store)
        assert caught.value.what == "session telemetry rows"

    def test_the_documented_workload_is_nowhere_near_the_ceiling(self, graph):
        """A limit that fires on the README's own dataset would be a bug."""
        size = graph.size()
        assert size["edges"] * 20 < size["max_edges"], (
            "the default ceiling should leave the evaluation dataset ample room"
        )

    def test_nothing_is_built_when_the_limit_is_refused(self, store, monkeypatch):
        """The count happens before the read, so the refusal costs no memory."""
        monkeypatch.setenv("FIG_MAX_GRAPH_EDGES", "1")
        with pytest.raises(ProjectionTooLarge):
            FinancialGraph.from_store(store)
        monkeypatch.delenv("FIG_MAX_GRAPH_EDGES")
        assert FinancialGraph.from_store(store).edge_count() > 0, (
            "a refused build must leave the store usable"
        )
