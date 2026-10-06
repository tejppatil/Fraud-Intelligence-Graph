"""Separability audit: catch features that give the answer away.

This exists because of a specific failure that happened here and would
otherwise have been reported as a result.

The first trained classifier scored PR-AUC 0.9998 on a held-out generator
seed, against 0.26 for the rule engine on the same data. That is not a better
model; it is a model that found a shortcut. The shortcut was `out_degree`:
in the synthetic population every network member has an out-degree of 33 or
below and every benign account has 32 or above, so a single threshold
separates the classes almost perfectly. `ip_count` and `k_core` behave the
same way.

None of that transfers. Real people frequently pay only a handful of
counterparties, and a detector built on "this account has few payees" would
flag an enormous share of ordinary customers. The artefact is a property of
the generator, not of fraud.

The dataset manifest already carries a `max_single_feature_auc` check, and it
reports 0.52 -- reassuringly close to chance. It only tests two features. This
module tests all of them, which is what it takes for that reassurance to mean
anything.

A flagged feature is excluded from training by default and the exclusion is
recorded in the model card, so a reader can see what the model was not allowed
to use and why.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import numpy as np

#: A feature whose single-feature AUC is at least this far from chance
#: separates the classes on its own. In a population where fraud is a few
#: percent and adversaries are actively hiding, no real behavioural feature
#: does this; one that appears to is describing how the data was made.
DEGENERATE_MARGIN = 0.45

#: Reported but not excluded. Strong single features are plausible and useful;
#: the point of the band is to make them visible.
SUSPICIOUS_MARGIN = 0.30


@dataclass
class FeatureAudit:
    name: str
    auc: float
    coverage: float                  # share of rows where the feature is present
    verdict: str                     # ok | suspicious | degenerate

    @property
    def margin(self) -> float:
        return abs(self.auc - 0.5)

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "auc": round(self.auc, 4),
                "coverage": round(self.coverage, 4),
                "margin": round(self.margin, 4), "verdict": self.verdict}


@dataclass
class AuditReport:
    features: list[FeatureAudit] = field(default_factory=list)
    n_rows: int = 0
    n_positive: int = 0

    @property
    def degenerate(self) -> list[FeatureAudit]:
        return [f for f in self.features if f.verdict == "degenerate"]

    @property
    def suspicious(self) -> list[FeatureAudit]:
        return [f for f in self.features if f.verdict == "suspicious"]

    def as_dict(self) -> dict[str, Any]:
        return {
            "n_rows": self.n_rows,
            "n_positive": self.n_positive,
            "degenerate": [f.as_dict() for f in self.degenerate],
            "suspicious": [f.as_dict() for f in self.suspicious],
            "max_single_feature_auc_margin": round(
                max((f.margin for f in self.features), default=0.0), 4
            ),
        }

    def report(self) -> str:
        lines = [
            f"separability audit over {len(self.features)} features "
            f"({self.n_rows} accounts, {self.n_positive} positive)",
        ]
        if not self.degenerate and not self.suspicious:
            lines.append("  no feature separates the classes on its own.")
            return "\n".join(lines)
        for group, label in ((self.degenerate, "DEGENERATE"),
                             (self.suspicious, "suspicious")):
            for f in sorted(group, key=lambda x: -x.margin):
                lines.append(
                    f"  {label:<11} {f.name:<28} AUC {f.auc:.4f} "
                    f"(margin {f.margin:.2f}, coverage {f.coverage:.2f})"
                )
        if self.degenerate:
            lines.append(
                "  Degenerate features separate the classes almost perfectly "
                "on their own. In a\n  synthetic population that means the "
                "generator, not the fraud. They are excluded\n  from training; "
                "pass --keep-degenerate to override."
            )
        return "\n".join(lines)


def _auc(y: np.ndarray, x: np.ndarray) -> float | None:
    """Rank-based AUC, tolerant of missing values and constant columns."""
    m = ~np.isnan(x)
    if m.sum() < 20:
        return None
    yy, xx = y[m], x[m]
    if len(np.unique(yy)) < 2 or len(np.unique(xx)) < 2:
        return None
    order = np.argsort(xx, kind="mergesort")
    ranks = np.empty(len(xx), dtype=np.float64)
    ranks[order] = np.arange(1, len(xx) + 1)
    # average ranks within ties, so a column of few distinct values is not
    # credited with separation it does not have
    _, inv, counts = np.unique(xx, return_inverse=True, return_counts=True)
    sums = np.zeros(len(counts))
    np.add.at(sums, inv, ranks)
    ranks = (sums / counts)[inv]

    n_pos = int((yy == 1).sum())
    n_neg = int((yy == 0).sum())
    if n_pos == 0 or n_neg == 0:
        return None
    return float((ranks[yy == 1].sum() - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg))


def audit_features(X: np.ndarray, y: np.ndarray, names: list[str]) -> AuditReport:
    """Score every feature's ability to separate the classes on its own."""
    rep = AuditReport(n_rows=int(len(y)), n_positive=int(y.sum()))
    for i, name in enumerate(names):
        col = X[:, i]
        auc = _auc(y, col)
        if auc is None:
            continue
        margin = abs(auc - 0.5)
        verdict = (
            "degenerate" if margin >= DEGENERATE_MARGIN
            else "suspicious" if margin >= SUSPICIOUS_MARGIN
            else "ok"
        )
        rep.features.append(
            FeatureAudit(name, auc, float((~np.isnan(col)).mean()), verdict)
        )
    return rep
