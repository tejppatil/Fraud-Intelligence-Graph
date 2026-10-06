"""Train and calibrate the mule classifier.

    python -m fig.ml.train --db data/tuning.db --holdout data/holdout_fresh.db

The model is a gradient-boosted tree over the behavioural profile features,
followed by isotonic calibration. Three choices are worth explaining.

**Boosted trees, not a neural network.** The feature set is a few dozen tabular
columns with missing values and wildly different scales, which is the regime
where boosted trees win and keep winning. It also has an explanation story that
survives contact with an investigator: SHAP over a tree ensemble is exact, not
sampled.

**Calibration is separate and mandatory.** The raw margin of a boosted tree is
not a probability, and the fusion layer treats `model_score` as a 0-100
component that sits alongside rule contributions. An uncalibrated score would
be a differently-shaped number wearing the same units.

**The holdout is a different generator seed, not a random split.** A random
split leaks: mule accounts belong to *networks*, and two members of one network
landing on opposite sides of the split makes the test set a memory test. A
separate seed generates fresh networks, which is the honest question -- does
this transfer to fraud rings it has never seen.
"""
from __future__ import annotations

import argparse
import json
import pickle
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from ..analytics.profile import load_profiles
from ..config import SETTINGS
from ..db.store import Store, utc_now
from .audit import AuditReport, audit_features
from .features import build_matrix, feature_names, load_labels

MODEL_DIR = SETTINGS.data_dir / "models"
MODEL_PATH = MODEL_DIR / "mule_clf.pkl"
CARD_PATH = MODEL_DIR / "model_card.json"

MODEL_VERSION = "mule-lgbm-1.0.0"


@dataclass
class TrainReport:
    model_version: str
    trained_at: str
    n_train: int
    n_train_positive: int
    n_holdout: int
    n_holdout_positive: int
    features: list[str] = field(default_factory=list)
    train_pr_auc: float = 0.0
    holdout_pr_auc: float = 0.0
    holdout_roc_auc: float = 0.0
    holdout_brier: float = 0.0
    holdout_ece: float = 0.0
    precision_at: dict[str, float] = field(default_factory=dict)
    params: dict[str, Any] = field(default_factory=dict)
    excluded_features: list[dict[str, Any]] = field(default_factory=list)
    audit: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _pr_auc(y: np.ndarray, p: np.ndarray) -> float:
    from sklearn.metrics import average_precision_score
    return float(average_precision_score(y, p))


def _ece(y: np.ndarray, p: np.ndarray, bins: int = 10) -> float:
    """Expected calibration error.

    Reported because the design commits to it: a probability that is not
    calibrated cannot be combined with rule contributions on a common scale,
    and a model that says 0.8 should be right about 80% of the time.
    """
    edges = np.linspace(0.0, 1.0, bins + 1)
    total = 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (p >= lo) & (p < hi if hi < 1.0 else p <= hi)
        if not m.any():
            continue
        total += m.mean() * abs(y[m].mean() - p[m].mean())
    return float(total)


def _precision_at(y: np.ndarray, p: np.ndarray, ks=(25, 50, 100, 250)) -> dict[str, float]:
    order = np.argsort(-p)
    out: dict[str, float] = {}
    for k in ks:
        kk = min(k, len(order))
        if kk:
            out[str(k)] = float(y[order[:kk]].mean())
    return out


#: Above this held-out PR-AUC the dataset, not the model, is the finding.
#: Fraud detection on real payments does not look like this, and the rule
#: engine in this same repository scores 0.26 on this same population.
SEPARABLE_DATASET_PR_AUC = 0.90


def separability_warning(pr_auc: float) -> str:
    """The note that goes in the model card when the result is too good.

    A PR-AUC near 1.0 is not a success to be reported; it is evidence that the
    evaluation population is separable, and any claim built on it would be a
    claim about the generator. Saying so inside the artefact is the only way
    the warning survives being copied into a report.
    """
    if pr_auc < SEPARABLE_DATASET_PR_AUC:
        return ("Held-out PR-AUC is in the range where the measurement is "
                "informative about the model rather than about the data.")
    return (
        f"THIS IS NOT A RESULT. Held-out PR-AUC is {pr_auc:.4f}. A score this "
        f"high means the evaluation population is separable, so the figure "
        f"describes the synthetic generator and not any capability that would "
        f"transfer to real payments. The rule engine scores 0.26 on this same "
        f"data; a model beating it fourfold has found a shortcut. The "
        f"per-feature audit removes the worst offenders, and the score "
        f"surviving their removal is what shows the problem is the dataset "
        f"rather than a few columns. Do not quote this number as performance."
    )


def profiles_for(db: Path | str, window: str = "24h"):
    store = Store(db)
    profiles = load_profiles(store, window)
    if not profiles:
        raise SystemExit(
            f"no profiles in {db}; run `python -m fig.cli --db {db} analyse` first"
        )
    return store, profiles


def train(
    train_db: Path | str,
    holdout_db: Path | str,
    window: str = "24h",
    out_dir: Path | None = None,
    keep_degenerate: bool = False,
    on_progress=None,
) -> TrainReport:
    try:
        import lightgbm as lgb
        from sklearn.isotonic import IsotonicRegression
        from sklearn.metrics import brier_score_loss, roc_auc_score
    except ImportError as exc:                    # pragma: no cover
        raise SystemExit(
            "the ML extra is required:  pip install lightgbm scikit-learn shap"
        ) from exc

    out_dir = Path(out_dir or MODEL_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)

    say = on_progress or (lambda _m: None)

    tr_store, tr_profiles = profiles_for(train_db, window)
    names = feature_names(tr_profiles)
    Xtr, tr_accounts, names = build_matrix(tr_profiles, names)
    ytr = load_labels(tr_store, tr_accounts)

    if ytr.sum() == 0:
        raise SystemExit(f"{train_db} has no labelled positives to train on")

    # Audit before fitting. A feature that separates the classes on its own is
    # describing how the data was generated, not how fraud behaves, and a model
    # allowed to use one will report a result that transfers to nothing.
    audit: AuditReport = audit_features(Xtr, ytr, names)
    say(audit.report())
    excluded = [f.as_dict() for f in audit.degenerate]
    if audit.degenerate and not keep_degenerate:
        drop = {f.name for f in audit.degenerate}
        names = [n for n in names if n not in drop]
        Xtr, tr_accounts, names = build_matrix(tr_profiles, names)

    ho_store, ho_profiles = profiles_for(holdout_db, window)
    Xho, ho_accounts, _ = build_matrix(ho_profiles, names)
    yho = load_labels(ho_store, ho_accounts)

    # Class weighting rather than resampling: prevalence is ~4%, and
    # resampling would distort the calibration that the next step depends on.
    params = dict(
        objective="binary",
        n_estimators=400,
        learning_rate=0.05,
        num_leaves=31,
        min_child_samples=30,
        subsample=0.85,
        subsample_freq=1,
        colsample_bytree=0.8,
        reg_lambda=1.0,
        scale_pos_weight=float((ytr == 0).sum() / max(1, (ytr == 1).sum())),
        random_state=20260819,
        verbosity=-1,
    )
    clf = lgb.LGBMClassifier(**params)
    # Fitted on a bare array rather than a named frame. The column order is
    # carried in the model blob and checked on load, so naming the columns here
    # would only add a second source of truth -- and it makes every later
    # `predict` on an array warn about names it was not given.
    clf.fit(Xtr, ytr)

    # Calibrate on the holdout's first half and measure on the second, so the
    # reported figures are not measured on the data the calibrator saw.
    raw_ho = clf.predict_proba(Xho)[:, 1]
    rng = np.random.default_rng(777001)
    idx = rng.permutation(len(yho))
    half = len(idx) // 2
    cal_idx, test_idx = idx[:half], idx[half:]

    iso = IsotonicRegression(out_of_bounds="clip")
    iso.fit(raw_ho[cal_idx], yho[cal_idx])

    p_test = iso.predict(raw_ho[test_idx])
    y_test = yho[test_idx]

    report = TrainReport(
        model_version=MODEL_VERSION,
        trained_at=utc_now(),
        n_train=int(len(ytr)),
        n_train_positive=int(ytr.sum()),
        n_holdout=int(len(y_test)),
        n_holdout_positive=int(y_test.sum()),
        features=names,
        train_pr_auc=_pr_auc(ytr, clf.predict_proba(Xtr)[:, 1]),
        holdout_pr_auc=_pr_auc(y_test, p_test),
        holdout_roc_auc=float(roc_auc_score(y_test, p_test)),
        holdout_brier=float(brier_score_loss(y_test, p_test)),
        holdout_ece=_ece(y_test, p_test),
        precision_at=_precision_at(y_test, p_test),
        params=params,
        excluded_features=excluded,
        audit=audit.as_dict(),
        notes=[
            "Trained on behavioural profiles only. Ground truth is read here "
            "and by the evaluation harness, and nowhere else.",
            "The holdout is a separate generator seed rather than a random "
            "split: mule accounts belong to networks, and splitting a network "
            "across train and test measures memory, not transfer.",
            "Calibration is fitted on half the holdout and every figure above "
            "is measured on the other half.",
            "A model score is one component among seven in risk fusion, "
            "weighted below financial behaviour and graph structure.",
            separability_warning(_pr_auc(y_test, p_test)),
        ] + ([
            "Features excluded by the separability audit: "
            + ", ".join(f["name"] for f in excluded)
            + ". Each separates the classes almost perfectly on its own, which "
              "is a property of the synthetic generator rather than of fraud, "
              "and a model using them would report a result that transfers to "
              "nothing. See fig/ml/audit.py."
        ] if excluded else []),
    )

    with (out_dir / MODEL_PATH.name).open("wb") as fh:
        pickle.dump(
            {"model": clf, "calibrator": iso, "features": names,
             "version": MODEL_VERSION},
            fh,
        )
    (out_dir / CARD_PATH.name).write_text(
        json.dumps(report.as_dict(), indent=2), encoding="utf-8"
    )
    tr_store.close()
    ho_store.close()
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="train the mule classifier")
    ap.add_argument("--db", default=str(SETTINGS.data_dir / "tuning.db"),
                    help="analysed database to train on")
    ap.add_argument("--holdout", default=str(SETTINGS.data_dir / "holdout_fresh.db"),
                    help="analysed database from a different generator seed")
    ap.add_argument("--window", default="24h", choices=["24h", "7d", "30d"])
    ap.add_argument("--out", default=str(MODEL_DIR))
    ap.add_argument("--keep-degenerate", dest="keep_degenerate",
                    action="store_true",
                    help="train on features the separability audit rejected "
                         "(reports a number that transfers to nothing)")
    args = ap.parse_args(argv)

    t0 = time.time()
    print(f"training on {args.db}")
    print(f"holdout     {args.holdout}")
    rep = train(args.db, args.holdout, args.window, Path(args.out),
                keep_degenerate=args.keep_degenerate, on_progress=print)

    print(f"\n  model      {rep.model_version}")
    print(f"  features   {len(rep.features)}")
    print(f"  train      {rep.n_train} accounts, {rep.n_train_positive} positive")
    print(f"  holdout    {rep.n_holdout} accounts, {rep.n_holdout_positive} positive")
    print(f"\n  PR-AUC     train {rep.train_pr_auc:.4f}   "
          f"holdout {rep.holdout_pr_auc:.4f}")
    print(f"  ROC-AUC    holdout {rep.holdout_roc_auc:.4f}")
    print(f"  Brier      {rep.holdout_brier:.4f}")
    print(f"  ECE        {rep.holdout_ece:.4f}"
          f"{'' if rep.holdout_ece <= 0.05 else '   (above the 0.05 target)'}")
    if rep.holdout_pr_auc >= SEPARABLE_DATASET_PR_AUC:
        import textwrap
        print("\n  " + "!" * 70)
        for line in textwrap.wrap(separability_warning(rep.holdout_pr_auc), 66):
            print(f"  ! {line}")
        print("  " + "!" * 70)

    print("\n  precision@k on the held-out half:")
    for k, v in rep.precision_at.items():
        print(f"    {k:>4}  {v:.3f}")
    print(f"\n  written to {Path(args.out) / MODEL_PATH.name}")
    print(f"             {Path(args.out) / CARD_PATH.name}")
    print(f"  {time.time() - t0:.1f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
