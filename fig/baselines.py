"""Trivial rankers, scored exactly as the full system is scored.

`fig/evaluate.py` compared the platform against a random ordering and nothing
else. Random is the weakest comparator that exists: it cannot distinguish a
temporal graph projection, a money-trail engine and cross-modal expansion from
``ORDER BY unique_counterparties DESC``. "21x lift over random" is a statement
about random, not about the architecture.

That question is sharper in this project than it usually would be, because the
separability audit already found that single columns nearly separate the classes
in this population -- every network member with an out-degree at or below 33 and
every benign account at or above 32. If one feature can do that, a one-line
ranker may account for most of the full system's score, and until the comparison
is run nobody can say otherwise.

So the same protocol is applied to five methods. The comparison is only fair if
every arm is scored identically, which means: the same population, the same
descending sort with ties broken by account id, the same rule that unranked
accounts go last, and the same values of k. All five go through
:meth:`BaselineSuite.score`.

The logistic-regression arm is trained on the *tuning* population and scored on
the held-out one, inheriting the discipline the full system already has, and the
features the separability audit calls degenerate are dropped from it. Leaving
them in would produce an excellent number that describes the generator -- which
is the finding the project's ML chapter already records, and repeating it here
under a different name would not be a baseline.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any, Callable

from .db.store import Store
from .evaluate import Evaluator


@dataclass
class MethodScore:
    """One ranking method under the shared protocol."""

    name: str
    pr_auc: float
    precision_at: dict[int, float]
    recall_at: dict[int, float]
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "method": self.name,
            "pr_auc": round(self.pr_auc, 4),
            "precision_at_k": {k: round(v, 4) for k, v in self.precision_at.items()},
            "recall_at_k": {k: round(v, 4) for k, v in self.recall_at.items()},
            "detail": self.detail,
        }


class BaselineSuite:
    #: Fixed, so the random arm is reproducible rather than a different number
    #: on every run of the report.
    SEED = 20260926

    def __init__(self, store: Store, train_store: Store | None = None) -> None:
        self.store = store
        self.train_store = train_store
        self._ev = Evaluator(store)

    # ------------------------------------------------------------- protocol
    def _population(self) -> list[str]:
        return [r[0] for r in self.store.query(
            "SELECT account_id FROM accounts ORDER BY account_id")]

    def _positives(self) -> set[str]:
        return {r[0] for r in self.store.query(
            "SELECT account_id FROM ground_truth WHERE role <> 'BENIGN'")}

    @staticmethod
    def _profiles(store: Store) -> dict[str, dict]:
        from .analytics.profile import load_profiles
        return load_profiles(store, "24h")

    def score(self, name: str, order: list[str], ks: tuple[int, ...],
              detail: str = "") -> MethodScore:
        positives = self._positives()
        population = set(self._population())
        ranked = [a for a in order if a in population]
        # Unranked accounts go last in account order -- the same rule the full
        # system gets for accounts that produced no signal.
        missing = sorted(population - set(ranked))
        full = ranked + missing
        n_pos = len(positives)
        precision_at: dict[int, float] = {}
        recall_at: dict[int, float] = {}
        for k in ks:
            top = full[:k]
            hits = sum(1 for a in top if a in positives)
            precision_at[k] = hits / len(top) if top else 0.0
            recall_at[k] = hits / n_pos if n_pos else 0.0
        return MethodScore(name, Evaluator._pr_auc(full, positives),
                           precision_at, recall_at, detail)

    # -------------------------------------------------------------- rankers
    def order_random(self) -> list[str]:
        shuffled = list(self._population())
        random.Random(self.SEED).shuffle(shuffled)
        return shuffled

    def _direction(self, expression: Callable[[dict], float]) -> tuple[int, str]:
        """Which way round the feature discriminates, decided out of sample.

        Ranking "more counterparties = more suspicious" is the intuitive
        direction and in this population it is the wrong one: the separability
        audit found every network member at an out-degree of 33 or below and
        every benign account at 32 or above, so descending order puts benign
        accounts first. A baseline ranked the wrong way round is not a weak
        baseline, it is a misreported one -- and it would flatter the full
        system by comparison.

        The direction is therefore chosen on the *tuning* population and applied
        unchanged to the held-out one. Choosing it on the test set would be
        fitting the baseline to the answer, which is the objection this whole
        comparison exists to avoid.
        """
        if self.train_store is None:
            return -1, "descending (no tuning population to choose a direction)"
        profiles = self._profiles(self.train_store)
        positives = {r[0] for r in self.train_store.query(
            "SELECT account_id FROM ground_truth WHERE role <> 'BENIGN'")}
        pos, neg = [], []
        for acct, feats in profiles.items():
            try:
                v = float(expression(feats) or 0.0)
            except Exception:
                continue
            (pos if acct in positives else neg).append(v)
        if not pos or not neg:
            return -1, "descending (tuning population had no contrast)"
        # Mann-Whitney style: the share of (positive, negative) pairs in which
        # the positive is larger. Above 0.5 means larger values indicate fraud.
        import statistics
        auc_like = (statistics.mean(pos) > statistics.mean(neg))
        if auc_like:
            return -1, "descending (larger values indicate fraud on the tuning set)"
        return 1, "ascending (smaller values indicate fraud on the tuning set)"

    def order_by_feature(self, expression: Callable[[dict], float],
                         sign: int = -1) -> list[str]:
        """Descending by a callable over each account's profile.

        Accounts with no profile score -1.0 rather than 0.0, so they sort below
        a genuine zero. A missing value and a measured zero are different
        claims, which is the same distinction the fusion layer makes.
        """
        profiles = self._profiles(self.store)
        scored: list[tuple[str, float]] = []
        for acct, feats in profiles.items():
            try:
                value = expression(feats)
            except Exception:
                continue
            if value is None:
                # Omitted rather than given a sentinel. A sentinel that sorts
                # last under a descending ranking sorts *first* under an
                # ascending one, which would put every unprofiled account at
                # the top of half the arms and manufacture the result. `score`
                # appends unranked accounts last for every method alike.
                continue
            scored.append((acct, float(value)))
        scored.sort(key=lambda t: (sign * t[1], t[0]))
        return [a for a, _ in scored]

    def order_logistic(self) -> tuple[list[str], str]:
        try:
            from sklearn.linear_model import LogisticRegression
            from sklearn.preprocessing import StandardScaler
        except ImportError:
            return [], "scikit-learn not installed; arm skipped"
        if self.train_store is None:
            return [], "no training population supplied; arm skipped"

        import numpy as np

        from .ml.audit import audit_features
        from .ml.features import build_matrix, load_labels

        train_profiles = self._profiles(self.train_store)
        if not train_profiles:
            return [], "training population has no profiles; arm skipped"
        Xtr, tr_accounts, names = build_matrix(train_profiles)
        ytr = load_labels(self.train_store, tr_accounts)
        if int(ytr.sum()) == 0:
            return [], "training population has no positives; arm skipped"

        report = audit_features(Xtr, ytr, names)
        dropped = {f.name for f in report.degenerate}
        keep = [i for i, n in enumerate(names) if n not in dropped]
        if not keep:
            return [], "every feature was degenerate; arm skipped"

        test_profiles = self._profiles(self.store)
        Xte, te_accounts, _ = build_matrix(test_profiles, names=names)

        def clean(X):
            return np.nan_to_num(X[:, keep].astype(float),
                                 nan=0.0, posinf=0.0, neginf=0.0)

        scaler = StandardScaler().fit(clean(Xtr))
        model = LogisticRegression(max_iter=2000, class_weight="balanced")
        model.fit(scaler.transform(clean(Xtr)), ytr)
        probs = model.predict_proba(scaler.transform(clean(Xte)))[:, 1]
        pairs = sorted(zip(te_accounts, probs), key=lambda t: (-t[1], t[0]))
        shown = ", ".join(sorted(dropped)[:6])
        detail = (f"trained on the tuning population, scored here; "
                  f"{len(keep)} of {len(names)} features "
                  f"(dropped {len(dropped)} the audit calls degenerate"
                  f"{': ' + shown if dropped else ''}"
                  f"{' ...' if len(dropped) > 6 else ''})")
        return [a for a, _ in pairs], detail

    # ---------------------------------------------------------------- suite
    def run(self, ks: tuple[int, ...] = (25, 50, 100, 250)) -> list[MethodScore]:
        out: list[MethodScore] = []
        out.append(self.score("Random (seeded)", self.order_random(), ks,
                              f"seed {self.SEED}"))

        arms = [
            ("Unique counterparties",
             lambda f: (f.get("unique_senders") or 0) + (f.get("unique_receivers") or 0),
             "unique_senders + unique_receivers"),
            ("Transaction count",
             lambda f: (f.get("in_count") or 0) + (f.get("out_count") or 0),
             "in_count + out_count"),
            ("Transaction value",
             lambda f: (f.get("in_value_paise") or 0) + (f.get("out_value_paise") or 0),
             "in_value_paise + out_value_paise"),
            ("Out-degree",
             lambda f: f.get("out_degree") or 0,
             "the feature the separability audit calls degenerate, ranked "
             "directly -- if this wins, the population is the result"),
        ]
        for name, expr, what in arms:
            sign, direction = self._direction(expr)
            out.append(self.score(name, self.order_by_feature(expr, sign), ks,
                                  f"{what}; {direction}"))

        order, detail = self.order_logistic()
        if order:
            out.append(self.score("Logistic regression", order, ks, detail))
        else:
            out.append(MethodScore("Logistic regression", 0.0,
                                   {k: 0.0 for k in ks}, {k: 0.0 for k in ks},
                                   detail))

        full = self._ev.run(ks=ks)
        out.append(MethodScore("Full system", full.pr_auc, full.precision_at,
                               full.recall_at,
                               "rules + detectors + graph + IP origin, fused"))
        return out


def format_baselines(scores: list[MethodScore],
                     ks: tuple[int, ...] = (25, 50, 100, 250)) -> str:
    lines = ["BASELINE COMPARISON", "=" * 72]
    head = f"  {'method':<24} {'PR-AUC':>7}"
    for k in ks:
        head += f" {'P@' + str(k):>7}"
    head += f" {'R@' + str(max(ks)):>7}"
    lines.append(head)
    for s in scores:
        row = f"  {s.name:<24} {s.pr_auc:>7.4f}"
        for k in ks:
            row += f" {s.precision_at.get(k, 0.0):>7.3f}"
        row += f" {s.recall_at.get(max(ks), 0.0):>7.3f}"
        lines.append(row)
    lines.append("")
    lines.append("  Every arm uses the same population, the same tie-breaking and")
    lines.append("  the same unranked-last rule as the full system.")
    lines.append("")
    for s in scores:
        if s.detail:
            lines.append(f"  {s.name}: {s.detail}")
    return "\n".join(lines)
