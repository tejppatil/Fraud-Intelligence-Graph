"""Tests for the evaluation additions.

An evaluation is the one part of a project that cannot be checked by looking at
the output, because a plausible number is exactly what a broken denominator
produces. These tests pin the joins, the denominators and the edge cases, and
two of them exist because they caught real defects during the work:

  * the determinism test, because `analyse` produced a different PR-AUC on every
    run over identical data, and the published figures were the best of an
    unmeasured range;
  * the sentinel test, because ranking an unscored account with a placeholder
    put it *first* under an ascending baseline and would have manufactured a
    perfect result.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from fig.baselines import BaselineSuite
from fig.db.store import Store
from fig.evaluate import Evaluator
from fig.evaluate_depth import (
    NetworkTraversal,
    TraversalEvaluation,
    TraversalEvaluator,
    band_analysis,
    prevalence_sensitivity,
)
from fig.evaluate_txn import TxnEvaluation
from fig.generate import Generator, GeneratorConfig
from fig.ingest import Ingestor
from fig.pipeline import run_analysis

SEED = 4242


@pytest.fixture(scope="module")
def dataset(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("eval-dataset")
    gen = Generator(GeneratorConfig(seed=SEED, n_accounts=600, n_days=12))
    gen.run()
    gen.write(out)
    return out


@pytest.fixture(scope="module")
def store(dataset, tmp_path_factory) -> Store:
    db = tmp_path_factory.mktemp("eval-db") / "fig.db"
    s = Store(db)
    s.reset()
    Ingestor(s).ingest_dataset(dataset)
    run_analysis(s)
    return s


# -------------------------------------------- transaction-level ground truth
class TestTransactionGroundTruth:
    def test_the_generator_writes_per_payment_labels(self, dataset):
        path = dataset / "ground_truth_transactions.csv"
        assert path.exists(), (
            "without per-payment labels the authorisation layer -- the platform's "
            "central claim -- cannot be scored at all"
        )

    def test_cover_traffic_is_not_labelled_as_fraud(self, dataset):
        """A mule's ordinary payments are ordinary payments.

        The generator adds cover traffic deliberately, to dilute a mule's
        profile. Counting it as fraud would inflate the positive class with real
        grocery payments and measure nothing.
        """
        import csv
        rows = list(csv.DictReader(
            (dataset / "ground_truth_transactions.csv").open(encoding="utf-8")))
        assert rows, "the dataset should contain some fraud"
        assert {r["leg"] for r in rows} <= {"COLLECT", "LAYER", "CASHOUT"}
        assert "COVER" not in {r["leg"] for r in rows}

    def test_the_label_is_far_narrower_than_touching_a_member(self, store):
        """The reason the label had to come from the generator, in one number."""
        labelled = store.count("ground_truth_transactions")
        touching = store.scalar(
            """SELECT COUNT(*) FROM transactions t WHERE
                 t.src_account_id IN (SELECT account_id FROM ground_truth
                                      WHERE role <> 'BENIGN')
              OR t.dst_account_id IN (SELECT account_id FROM ground_truth
                                      WHERE role <> 'BENIGN')""")
        assert 0 < labelled < touching, (
            "if these were equal, 'either end is a member' would have been an "
            "adequate proxy and the generator change unnecessary"
        )

    def test_every_label_points_at_a_real_transaction(self, store):
        dangling = store.scalar(
            """SELECT COUNT(*) FROM ground_truth_transactions g
               LEFT JOIN transactions t ON t.transaction_id = g.transaction_id
               WHERE t.transaction_id IS NULL""")
        assert dangling == 0

    def test_labels_are_invisible_to_the_scoring_path(self, store):
        """The new table must be as unreachable as `ground_truth` is."""
        import pathlib
        root = pathlib.Path(__file__).resolve().parent.parent / "fig"
        offenders = []
        for path in root.rglob("*.py"):
            # The evaluator, the loader and the generator must name the table:
            # they read it, write it and ingest it. `demo.py` names it too, in
            # its list of tables the demonstration reset must never touch --
            # a mention that exists to protect the labels rather than to read
            # them, which is the opposite of the leak this test looks for.
            if path.name in ("evaluate.py", "evaluate_txn.py",
                             "evaluate_depth.py", "baselines.py", "loader.py",
                             "generator.py", "demo.py"):
                continue
            if "ground_truth_transactions" in path.read_text(encoding="utf-8"):
                offenders.append(path.name)
        assert not offenders, f"label table reached from {offenders}"


# ----------------------------------------------------- decision metric maths
class TestTxnMetrics:
    def _ev(self, matrix) -> TxnEvaluation:
        fraud = sum(matrix["FRAUD"].values())
        legit = sum(matrix["LEGITIMATE"].values())
        return TxnEvaluation(cut_epoch=0, history_transactions=0,
                             replayed=fraud + legit, fraud=fraud,
                             legitimate=legit, matrix=matrix)

    def test_classification_and_denominators(self):
        ev = self._ev({
            "LEGITIMATE": {"AUTHORISED": 900, "HELD": 80, "DECLINED": 20},
            "FRAUD":      {"AUTHORISED": 10, "HELD": 60, "DECLINED": 30},
        })
        m = ev.metrics()
        assert m["fraud_recall"] == pytest.approx(90 / 100)
        assert m["fraud_precision"] == pytest.approx(90 / 190)
        assert m["false_positive_rate"] == pytest.approx(100 / 1000)
        assert m["false_negative_rate"] == pytest.approx(10 / 100)
        assert m["precision_of_hold"] == pytest.approx(60 / 140)
        assert m["precision_of_decline"] == pytest.approx(30 / 50)

    def test_hold_and_decline_are_not_merged(self):
        """They are different acts with different costs to the customer."""
        ev = self._ev({
            "LEGITIMATE": {"AUTHORISED": 10, "HELD": 90, "DECLINED": 0},
            "FRAUD":      {"AUTHORISED": 0, "HELD": 0, "DECLINED": 10},
        })
        m = ev.metrics()
        assert m["precision_of_hold"] == pytest.approx(0.0)
        assert m["precision_of_decline"] == pytest.approx(1.0)

    def test_an_undefined_rate_is_not_zero(self):
        """No declines at all means the precision of declining is undefined."""
        ev = self._ev({
            "LEGITIMATE": {"AUTHORISED": 100, "HELD": 0, "DECLINED": 0},
            "FRAUD":      {"AUTHORISED": 5, "HELD": 0, "DECLINED": 0},
        })
        assert ev.metrics()["precision_of_decline"] is None

    def test_zero_positives_does_not_divide_by_zero(self):
        ev = self._ev({
            "LEGITIMATE": {"AUTHORISED": 50, "HELD": 1, "DECLINED": 0},
            "FRAUD":      {"AUTHORISED": 0, "HELD": 0, "DECLINED": 0},
        })
        m = ev.metrics()
        assert m["fraud_recall"] is None
        assert m["false_positive_rate"] == pytest.approx(1 / 51, abs=1e-6)

    def test_zero_negatives_does_not_divide_by_zero(self):
        ev = self._ev({
            "LEGITIMATE": {"AUTHORISED": 0, "HELD": 0, "DECLINED": 0},
            "FRAUD":      {"AUTHORISED": 1, "HELD": 1, "DECLINED": 0},
        })
        assert ev.metrics()["false_positive_rate"] is None

    def test_accuracy_is_reported_beside_the_number_that_defeats_it(self):
        """At low prevalence, authorising everything scores very well."""
        ev = self._ev({
            "LEGITIMATE": {"AUTHORISED": 9990, "HELD": 0, "DECLINED": 0},
            "FRAUD":      {"AUTHORISED": 10, "HELD": 0, "DECLINED": 0},
        })
        m = ev.metrics()
        assert m["decision_accuracy"] == pytest.approx(0.999)
        assert m["accuracy_of_authorise_everything"] == pytest.approx(0.999)

    def test_ranking_is_pessimistic_about_ties(self):
        """A score that separates nothing must not look like it separates all."""
        ev = TxnEvaluation(cut_epoch=0, history_transactions=0, replayed=4,
                           fraud=2, legitimate=2,
                           matrix={"LEGITIMATE": {}, "FRAUD": {}},
                           fraud_priorities=[10, 10],
                           legit_priorities=[10, 10])
        r = ev.ranking(ks=(2,))
        assert r["precision_at_k"][2] == 0.0, (
            "with every score identical the fraud must rank last, not first"
        )


# ----------------------------------------------------------------- baselines
class TestBaselines:
    def test_every_arm_ranks_the_whole_population(self, store):
        suite = BaselineSuite(store)
        population = len(suite._population())
        score = suite.score("probe", suite.order_random(), (25,))
        assert score.precision_at[25] >= 0.0
        # A method that ranked fewer accounts than exist would be scored over a
        # different denominator from the full system and the comparison would
        # be meaningless.
        assert len(suite.order_random()) == population

    def test_an_unscorable_account_is_ranked_last_not_first(self, store):
        """The sentinel bug: -1.0 sorts last descending and first ascending."""
        suite = BaselineSuite(store)
        order = suite.order_by_feature(lambda f: None, sign=1)
        assert order == [], (
            "a feature that cannot be computed must yield no ranking at all, "
            "so `score` appends those accounts last for every arm alike"
        )

    def test_the_random_arm_is_reproducible(self, store):
        a = BaselineSuite(store).order_random()
        b = BaselineSuite(store).order_random()
        assert a == b

    def test_a_perfectly_separating_feature_scores_one(self, store):
        """Guards the protocol itself: if out-degree separates the classes, the
        harness must say so rather than dilute it."""
        suite = BaselineSuite(store)
        positives = suite._positives()
        from fig.analytics.profile import load_profiles
        profiles = load_profiles(store, "24h")
        member = max((profiles[a].get("out_degree") or 0)
                     for a in profiles if a in positives)
        benign = min((profiles[a].get("out_degree") or 0)
                     for a in profiles if a not in positives)
        if member >= benign:
            pytest.skip("this population does not separate on out-degree")
        score = suite.score("out-degree",
                            suite.order_by_feature(
                                lambda f: f.get("out_degree") or 0, sign=1),
                            (25,))
        assert score.pr_auc > 0.95


# ----------------------------------------------------------------- traversal
class TestTraversal:
    def test_aggregate_denominators_are_over_all_members(self):
        ev = TraversalEvaluation(k=250, money_hops=1, then_money_hops=1,
                                 per_network=[
                                     NetworkTraversal("N1", "chain", "L1", 10, 2, 9),
                                     NetworkTraversal("N2", "chain", "L3", 10, 0, 0),
                                 ])
        agg = ev.aggregate()
        assert agg["total_true_members"] == 20
        assert agg["recall_after_traversal"] == pytest.approx(9 / 20)
        # The flattering figure is reported too, and is visibly different.
        assert agg["recall_after_traversal_within_seeded_networks"] == pytest.approx(0.9)
        assert agg["networks_with_a_seed"] == 1
        assert agg["networks_fully_recovered"] == 0

    def test_a_network_with_no_seed_recovers_nothing(self):
        n = NetworkTraversal("N", "dormant", "L3", 6, 0, 0)
        assert n.recall == 0.0
        assert n.missed == 6

    def test_traversal_runs_over_every_network(self, store):
        ev = TraversalEvaluator(store).run(k=250)
        networks = store.scalar(
            "SELECT COUNT(DISTINCT network_id) FROM ground_truth "
            "WHERE role <> 'BENIGN' AND network_id IS NOT NULL")
        assert len(ev.per_network) == networks, (
            "one example is not an aggregate; every network must appear"
        )
        agg = ev.aggregate()
        assert 0.0 <= agg["recall_after_traversal"] <= 1.0
        assert agg["total_members_recovered"] <= agg["total_true_members"]

    def test_traversal_never_beats_a_perfect_score(self, store):
        ev = TraversalEvaluator(store).run(k=250)
        for n in ev.per_network:
            assert n.recovered <= n.true_members
            assert n.seeds <= n.true_members


# ---------------------------------------------------------------- prevalence
class TestPrevalence:
    def test_the_observed_scenario_reproduces_observed_precision(self):
        """The reprojection must be an identity at the prevalence it came from."""
        rep = prevalence_sensitivity(
            precision_at={100: 0.32}, recall_at={100: 0.213},
            n_population=4150, n_positive=150, scenarios=(150 / 4150,))
        estimated = rep["rows"][0]["estimated"][150 / 4150]
        assert estimated == pytest.approx(0.32, abs=0.02)

    def test_precision_falls_as_the_positive_class_gets_rarer(self):
        rep = prevalence_sensitivity(
            precision_at={250: 0.252}, recall_at={250: 0.42},
            n_population=4150, n_positive=150,
            scenarios=(0.036, 0.01, 0.001, 0.0001))
        est = rep["rows"][0]["estimated"]
        values = [est[p] for p in (0.036, 0.01, 0.001, 0.0001)]
        assert values == sorted(values, reverse=True)
        assert values[-1] < values[0] / 50

    def test_it_is_not_precision_times_prevalence(self):
        """That formulation is wrong, and would give a different answer."""
        rep = prevalence_sensitivity(
            precision_at={100: 0.32}, recall_at={100: 0.213},
            n_population=4150, n_positive=150, scenarios=(0.001,))
        assert rep["rows"][0]["estimated"][0.001] != pytest.approx(0.32 * 0.001)

    def test_a_zero_rate_scenario_is_undefined_not_zero(self):
        rep = prevalence_sensitivity(
            precision_at={10: 0.0}, recall_at={10: 0.0},
            n_population=100, n_positive=0, scenarios=(0.0,))
        assert rep["rows"][0]["estimated"][0.0] is None

    def test_every_figure_is_labelled_an_estimate(self):
        rep = prevalence_sensitivity(
            precision_at={25: 0.72}, recall_at={25: 0.12},
            n_population=4150, n_positive=150)
        assert "stimate" in rep["assumption"]


# --------------------------------------------------------------------- bands
class TestBands:
    def test_counts_reconcile_with_the_population(self, store):
        rep = band_analysis(store)
        assert sum(b["accounts"] for b in rep["bands"]) == rep["scored_accounts"]
        assert sum(b["true_positives"] for b in rep["bands"]) <= \
            rep["total_true_positives"]

    def test_precision_and_coverage_are_different_questions(self, store):
        """A band can be precise and hold almost none of the fraud."""
        rep = band_analysis(store)
        for b in rep["bands"]:
            assert 0.0 <= b["precision"] <= 1.0
            assert 0.0 <= b["tp_coverage"] <= 1.0
            assert b["true_positives"] + b["false_positives"] == b["accounts"]

    def test_coverage_sums_to_at_most_one(self, store):
        rep = band_analysis(store)
        assert sum(b["tp_coverage"] for b in rep["bands"]) <= 1.0001


# ------------------------------------------------------------- reproducibility
class TestDeterminism:
    def test_the_graph_projection_is_order_stable(self, store):
        """The defect this guards produced a different PR-AUC on every run.

        `to_networkx` built its node list from a set of account ids, so node
        order followed Python's per-process hash randomisation. Betweenness with
        k pivots and Louvain both read that order, and both are passed seed=42 --
        which fixes which positions are drawn, not what sits at them.
        """
        from fig.graph import FraudGraph
        a = FraudGraph.from_store(store).financial.to_networkx()
        b = FraudGraph.from_store(store).financial.to_networkx()
        assert list(a.nodes()) == list(b.nodes())
        assert list(a.nodes()) == sorted(a.nodes())

    def test_two_evaluations_of_one_database_agree(self, store):
        first = Evaluator(store).run()
        second = Evaluator(store).run()
        assert first.pr_auc == second.pr_auc
        assert first.precision_at == second.precision_at
