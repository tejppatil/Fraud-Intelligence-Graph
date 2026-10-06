"""Tests for the classifier, its leakage guards and its separability audit.

The most important test here is `test_audit_catches_a_planted_shortcut`. The
first model trained in this project scored a held-out PR-AUC of 0.9998 against
0.26 for the rule engine, because the synthetic generator gives every network
member a lower out-degree than every benign account. That is a property of the
data, not of fraud, and a result built on it would transfer to nothing.

The audit exists to make that failure loud instead of flattering, so the audit
itself has to be tested against a shortcut whose answer is known.
"""
from __future__ import annotations

import numpy as np
import pytest

from fig.analytics.profile import FORBIDDEN_FEATURES, ProfileBuilder
from fig.db.store import Store
from fig.generate import Generator, GeneratorConfig
from fig.graph import FraudGraph
from fig.ingest import Ingestor
from fig.ml.audit import DEGENERATE_MARGIN, audit_features
from fig.ml.features import (
    NON_FEATURES,
    LeakageError,
    build_matrix,
    feature_names,
    load_labels,
)
from fig.ml.infer import Classifier, load_classifier
from fig.ml.train import SEPARABLE_DATASET_PR_AUC, separability_warning


@pytest.fixture(scope="module")
def store(tmp_path_factory) -> Store:
    data = tmp_path_factory.mktemp("ml-data")
    gen = Generator(GeneratorConfig(seed=515, n_accounts=400, n_days=10))
    gen.run()
    gen.write(data)
    db = tmp_path_factory.mktemp("ml-db") / "fig.db"
    s = Store(db)
    s.reset()
    Ingestor(s).ingest_dataset(data)
    return s


@pytest.fixture(scope="module")
def profiles(store) -> dict:
    fg = FraudGraph.from_store(store)
    as_of = store.scalar("SELECT MAX(ts_epoch) FROM transactions")
    pb = ProfileBuilder(store, fg.financial, fg.digital, as_of)
    return pb.build_all("24h")


# ------------------------------------------------------------------ features
def test_matrix_is_deterministic_and_aligned(profiles):
    names = feature_names(profiles)
    X1, a1, _ = build_matrix(profiles, names)
    X2, a2, _ = build_matrix(profiles, names)
    assert a1 == a2 == sorted(profiles)
    assert X1.shape == (len(profiles), len(names))
    assert np.array_equal(np.nan_to_num(X1, nan=-1), np.nan_to_num(X2, nan=-1))


def test_no_label_field_reaches_the_matrix(profiles):
    names = feature_names(profiles)
    assert not (set(names) & FORBIDDEN_FEATURES)
    assert not (set(names) & NON_FEATURES)


def test_a_leaked_label_is_refused_loudly(profiles):
    """The profile builder already blocks these. This is the second door.

    A silent leak produces an excellent model and a worthless one, and the
    failure is invisible in every metric, so it is worth checking twice.
    """
    poisoned = {k: dict(v) for k, v in list(profiles.items())[:5]}
    first = next(iter(poisoned))
    poisoned[first]["role"] = "COLLECTION"
    with pytest.raises(LeakageError, match="role"):
        build_matrix(poisoned)


def test_missing_features_are_nan_not_zero(profiles):
    """Absence is not zero here either.

    Zero is a value a feature can genuinely take -- an account with no shared
    device peers has exactly zero of them -- so a missing feature has to be
    distinguishable from a measured zero, or the model learns from an
    assertion nobody made.
    """
    names = feature_names(profiles) + ["a_feature_that_does_not_exist"]
    X, accounts, _ = build_matrix(profiles, names)
    assert np.isnan(X[:, -1]).all()


def test_labels_come_only_from_ground_truth(store, profiles):
    _X, accounts, _ = build_matrix(profiles)
    y = load_labels(store, accounts)
    assert len(y) == len(accounts)
    assert set(np.unique(y)) <= {0, 1}
    truth = {
        r[0] for r in store.query(
            "SELECT account_id FROM ground_truth WHERE role <> 'BENIGN'"
        )
    }
    for account, label in zip(accounts, y):
        assert bool(label) == (account in truth)


# --------------------------------------------------------------------- audit
def test_audit_catches_a_planted_shortcut():
    """A feature that is the label in disguise must be flagged degenerate."""
    rng = np.random.default_rng(0)
    n = 600
    y = (rng.random(n) < 0.05).astype(np.int8)
    noise = rng.normal(size=(n, 3))
    shortcut = y.astype(float) + rng.normal(scale=0.01, size=n)
    X = np.column_stack([noise, shortcut])
    names = ["noise_a", "noise_b", "noise_c", "shortcut"]

    rep = audit_features(X, y, names)
    flagged = {f.name for f in rep.degenerate}
    assert "shortcut" in flagged
    assert not flagged & {"noise_a", "noise_b", "noise_c"}
    assert "DEGENERATE" in rep.report()


def test_audit_leaves_honest_noise_alone():
    rng = np.random.default_rng(1)
    n = 600
    y = (rng.random(n) < 0.05).astype(np.int8)
    X = rng.normal(size=(n, 5))
    rep = audit_features(X, y, [f"f{i}" for i in range(5)])
    assert not rep.degenerate
    assert all(f.margin < DEGENERATE_MARGIN for f in rep.features)


def test_audit_is_symmetric_about_chance():
    """An inverted shortcut is exactly as much of a shortcut.

    The first real offender found in this project had an AUC of 0.0000, not
    1.0: every mule sat *below* every benign account. An audit that only looked
    for high AUC would have passed it.
    """
    rng = np.random.default_rng(2)
    n = 600
    y = (rng.random(n) < 0.05).astype(np.int8)
    inverted = (1 - y).astype(float) + rng.normal(scale=0.01, size=n)
    rep = audit_features(inverted.reshape(-1, 1), y, ["inverted"])
    assert [f.name for f in rep.degenerate] == ["inverted"]


def test_audit_ignores_constant_and_sparse_columns():
    rng = np.random.default_rng(3)
    n = 400
    y = (rng.random(n) < 0.1).astype(np.int8)
    constant = np.ones(n)
    mostly_missing = np.full(n, np.nan)
    mostly_missing[:5] = 1.0
    rep = audit_features(
        np.column_stack([constant, mostly_missing]), y,
        ["constant", "sparse"],
    )
    assert rep.features == []


def test_the_audit_still_finds_whatever_is_degenerate(store, profiles):
    """The audit must keep working; which features it flags is a dataset fact.

    This test used to assert that `out_degree` specifically was degenerate, and
    its own docstring said that if someone fixed the generator the failure would
    be good news. That is what happened. The payer-selection correction removed
    the artificial out-degree floor, `out_degree` is no longer degenerate, and
    pinning it would now pin the defect rather than the capability.

    What is worth pinning is that the audit still identifies degenerate features
    when they exist -- the mechanism that caught the original problem. The
    corrected population still has some (`account_age_days`, `ip_count`,
    `k_core`), and that is reported rather than asserted away.
    """
    names = feature_names(profiles)
    X, accounts, names = build_matrix(profiles, names)
    y = load_labels(store, accounts)
    rep = audit_features(X, y, names)
    assert rep.features, "the audit must score every feature it is given"
    # Not an assertion about which ones: a verdict per feature, and a report a
    # reader can act on.
    assert all(f.verdict in ("ok", "suspicious", "degenerate") for f in rep.features)
    assert rep.report(), "the audit must be able to state its finding"


# ----------------------------------------------------------------- warnings
def test_separability_warning_fires_only_when_it_should():
    assert "NOT A RESULT" in separability_warning(0.99)
    assert "NOT A RESULT" in separability_warning(SEPARABLE_DATASET_PR_AUC)
    assert "NOT A RESULT" not in separability_warning(0.30)


# -------------------------------------------------------------------- infer
def test_absent_model_is_none_not_an_error(tmp_path):
    assert load_classifier(tmp_path / "nothing-here.pkl") is None


def test_unreadable_model_degrades_to_none(tmp_path):
    """A corrupt model file is the same situation as no model at all.

    The platform is designed to run without a classifier and to report the
    component as unavailable, so a bad file must not stop it starting.
    """
    bad = tmp_path / "mule_clf.pkl"
    bad.write_bytes(b"this is not a pickle")
    assert Classifier.load(bad) is None


@pytest.mark.parametrize("prob", [0.0, 0.5, 1.0])
def test_model_score_shape_matches_what_fusion_expects(prob):
    from fig.ml.infer import ModelScore
    score = ModelScore("A-1", prob, ["forward ratio 0.98"])
    p, drivers = score.as_tuple()
    assert p == prob
    assert isinstance(drivers, list)


def test_trained_model_scores_and_explains(store, profiles, tmp_path):
    """End to end: train, load, score, and check every score names a driver."""
    pytest.importorskip("lightgbm")
    from fig.ml.train import train

    if not any(load_labels(store, sorted(profiles))):
        pytest.skip("no positives in this generated sample")

    # persist the profiles so train() can load them back
    fg = FraudGraph.from_store(store)
    as_of = store.scalar("SELECT MAX(ts_epoch) FROM transactions")
    ProfileBuilder(store, fg.financial, fg.digital, as_of).persist(profiles, "24h")

    rep = train(store.path, store.path, out_dir=tmp_path)
    assert rep.model_version
    assert rep.features
    # the audit ran and its verdict is recorded in the card
    assert "degenerate" in rep.audit

    clf = load_classifier(tmp_path / "mule_clf.pkl")
    assert clf is not None
    scored = clf.score_accounts(store, "24h", profiles=profiles)
    assert len(scored) == len(profiles)
    for s in scored.values():
        assert 0.0 <= s.probability <= 1.0
        assert isinstance(s.drivers, list)


def test_fusion_reports_an_absent_model_as_unavailable(store, profiles):
    """The contract the whole design rests on: absence is not zero."""
    from fig.risk.fusion import FusionEngine
    from fig.risk.rules import RuleEngine

    engine = RuleEngine.load()
    hits = engine.evaluate(profiles)
    account = next((a for a, h in hits.items() if h), None)
    if account is None:
        pytest.skip("no rule fired on this sample")

    score = FusionEngine().fuse(
        account, profiles[account], hits[account], [], engine.version,
    )
    assert score.components["model_score"]["available"] is False
    assert score.components["model_score"]["score"] is None
    assert score.model_version is None


def test_model_contribution_carries_its_reasons(store, profiles):
    """A model score enters fusion on the same terms as every other signal."""
    from fig.risk.fusion import FusionEngine
    from fig.risk.rules import RuleEngine

    engine = RuleEngine.load()
    hits = engine.evaluate(profiles)
    account = next((a for a, h in hits.items() if h), None)
    if account is None:
        pytest.skip("no rule fired on this sample")

    score = FusionEngine().fuse(
        account, profiles[account], hits[account], [], engine.version,
        model=(0.81, ["pass-through rate against peers 3.2"]),
        model_version="test-model-1",
    )
    assert score.components["model_score"]["available"] is True
    assert score.model_version == "test-model-1"
    signal = next(s for s in score.signals if s.source == "model:classifier")
    assert "0.81" in signal.text
    assert "pass-through" in signal.text
    assert signal.values["probability"] == pytest.approx(0.81)
