"""Evaluation harness.

Measures the ranked investigation queue against ground truth. This module is the
only place in the system permitted to read the `ground_truth` table; no
detector, rule, feature or model may touch it.

Metrics are chosen to match how the platform is actually used:

  precision@k        an analyst works down a ranked queue, so what matters is
                     the quality of the top k, not global accuracy
  recall@k           of the accounts that were part of a network, how many
                     surfaced in the top k
  PR-AUC             primary summary metric under severe class imbalance,
                     where ROC-AUC is misleadingly optimistic
  network recall     whether at least one member of each network surfaced;
                     catching one member is enough to find the rest by
                     traversal, so this is arguably the metric that matters
  FP composition     which benign segments generate false positives; a
                     diagnostic rather than a score, because if most false
                     positives are merchants the fix is a suppression rule
                     rather than a better model
"""
from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from .db.store import Store


@dataclass
class Evaluation:
    n_scored: int
    n_positive: int
    prevalence: float
    pr_auc: float
    precision_at: dict[int, float]
    recall_at: dict[int, float]
    network_recall_at: dict[int, float]
    role_recall_at: dict[int, dict[str, float]]
    band_precision: dict[str, dict[str, Any]]
    fp_composition: dict[str, int]
    sophistication_recall: dict[str, float]
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "scored_accounts": self.n_scored,
            "positive_accounts": self.n_positive,
            "prevalence": round(self.prevalence, 5),
            "pr_auc": round(self.pr_auc, 4),
            "precision_at_k": {k: round(v, 4) for k, v in self.precision_at.items()},
            "recall_at_k": {k: round(v, 4) for k, v in self.recall_at.items()},
            "network_recall_at_k": {
                k: round(v, 4) for k, v in self.network_recall_at.items()
            },
            "role_recall_at_k": {
                k: {r: round(v, 4) for r, v in d.items()}
                for k, d in self.role_recall_at.items()
            },
            "band_precision": self.band_precision,
            "false_positive_composition": self.fp_composition,
            "recall_by_sophistication": {
                k: round(v, 4) for k, v in self.sophistication_recall.items()
            },
            "notes": self.notes,
        }


class Evaluator:
    def __init__(self, store: Store) -> None:
        self.store = store

    # ------------------------------------------------------------------ data
    def _ranked(self) -> list[tuple[str, int, str]]:
        """Latest score per account, ranked. Ties broken by account id so the
        ranking is deterministic and the metrics are reproducible."""
        rows = self.store.query(
            """SELECT subject_id, priority_score, band FROM risk_scores r
               WHERE subject_type='account'
                 AND score_id = (SELECT MAX(score_id) FROM risk_scores r2
                                 WHERE r2.subject_id = r.subject_id
                                   AND r2.subject_type='account')
               ORDER BY priority_score DESC, subject_id"""
        )
        return [(r["subject_id"], int(r["priority_score"]), r["band"]) for r in rows]

    def _truth(self) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
        role: dict[str, str] = {}
        network: dict[str, str] = {}
        soph: dict[str, str] = {}
        for r in self.store.query(
            "SELECT account_id, role, network_id, sophistication FROM ground_truth"
        ):
            role[r["account_id"]] = r["role"]
            network[r["account_id"]] = r["network_id"]
            soph[r["account_id"]] = r["sophistication"]
        return role, network, soph

    # ------------------------------------------------------------------ run
    def run(self, ks: tuple[int, ...] = (25, 50, 100, 250)) -> Evaluation:
        ranked = self._ranked()
        role, network, soph = self._truth()
        if not ranked:
            raise RuntimeError("no risk scores; run `analyse` first")
        if not role:
            raise RuntimeError("no ground truth; this dataset cannot be evaluated")

        notes: list[str] = []

        # Accounts that were never scored are treated as ranked last, which is
        # what an analyst working a queue would experience.
        all_accounts = [
            r[0] for r in self.store.query("SELECT account_id FROM accounts")
        ]
        scored_ids = {a for a, _, _ in ranked}
        unscored = [a for a in all_accounts if a not in scored_ids]
        order = [a for a, _, _ in ranked] + sorted(unscored)
        if unscored:
            notes.append(
                f"{len(unscored)} accounts produced no signal and are ranked last"
            )

        positives = set(role)
        n_pos = len(positives)
        prevalence = n_pos / max(1, len(order))

        precision_at, recall_at, net_recall_at, role_recall_at = {}, {}, {}, {}
        total_networks = len(set(network.values()))

        for k in ks:
            top = order[:k]
            hits = [a for a in top if a in positives]
            precision_at[k] = len(hits) / max(1, len(top))
            recall_at[k] = len(hits) / max(1, n_pos)
            net_recall_at[k] = len({network[a] for a in hits}) / max(1, total_networks)

            by_role: dict[str, float] = {}
            for r in ("COLLECTION", "LAYERING", "DISTRIBUTION", "CASHOUT"):
                denom = sum(1 for a, rr in role.items() if rr == r)
                if denom:
                    by_role[r] = sum(1 for a in hits if role[a] == r) / denom
            role_recall_at[k] = by_role

        pr_auc = self._pr_auc(order, positives)

        # precision by band, which is what calibrates the escalation thresholds
        band_precision: dict[str, dict[str, Any]] = {}
        by_band: dict[str, list[str]] = defaultdict(list)
        for acct, _, band in ranked:
            by_band[band].append(acct)
        for band in ("CRITICAL", "HIGH", "ELEVATED", "MODERATE", "LOW"):
            members = by_band.get(band, [])
            if not members:
                continue
            tp = sum(1 for a in members if a in positives)
            band_precision[band] = {
                "accounts": len(members),
                "true_positives": tp,
                "precision": round(tp / len(members), 4),
            }

        # which benign populations generate the false positives
        segments = {
            r["account_id"]: (r["segment"] or "UNKNOWN")
            for r in self.store.query("SELECT account_id, segment FROM accounts")
        }
        fp_composition: dict[str, int] = defaultdict(int)
        for acct in order[: max(ks)]:
            if acct not in positives:
                fp_composition[segments.get(acct, "UNKNOWN")] += 1

        # detection difficulty by adversarial sophistication
        k_ref = max(ks)
        top_ref = set(order[:k_ref])
        soph_recall: dict[str, float] = {}
        by_soph: dict[str, list[str]] = defaultdict(list)
        for acct, level in soph.items():
            by_soph[level or "?"].append(acct)
        for level, members in sorted(by_soph.items()):
            soph_recall[level] = sum(1 for a in members if a in top_ref) / len(members)

        return Evaluation(
            n_scored=len(ranked),
            n_positive=n_pos,
            prevalence=prevalence,
            pr_auc=pr_auc,
            precision_at=precision_at,
            recall_at=recall_at,
            network_recall_at=net_recall_at,
            role_recall_at=role_recall_at,
            band_precision=band_precision,
            fp_composition=dict(sorted(fp_composition.items(), key=lambda kv: -kv[1])),
            sophistication_recall=soph_recall,
            notes=notes,
        )

    @staticmethod
    def _pr_auc(order: list[str], positives: set[str]) -> float:
        """Average precision over the ranking."""
        n_pos = len(positives)
        if n_pos == 0:
            return 0.0
        tp = 0
        total = 0.0
        for i, acct in enumerate(order, start=1):
            if acct in positives:
                tp += 1
                total += tp / i          # precision at this recall step
        return total / n_pos

    # --------------------------------------------------------------- ablation
    def baseline_random(self, ks: tuple[int, ...] = (25, 50, 100, 250)) -> dict[int, float]:
        """Precision a random ordering would achieve, as the floor to beat."""
        n_pos = self.store.scalar("SELECT COUNT(*) FROM ground_truth") or 0
        n_all = self.store.scalar("SELECT COUNT(*) FROM accounts") or 1
        rate = n_pos / n_all
        return {k: round(rate, 4) for k in ks}


def format_report(ev: Evaluation, baseline: dict[int, float]) -> str:
    d = ev.as_dict()
    lines: list[str] = []
    lines.append("EVALUATION AGAINST GROUND TRUTH")
    lines.append("=" * 72)
    lines.append(f"  scored accounts     {d['scored_accounts']}")
    lines.append(f"  network members     {d['positive_accounts']}")
    lines.append(f"  prevalence          {d['prevalence']:.2%}")
    lines.append(f"  PR-AUC              {d['pr_auc']:.4f}")
    lines.append("")
    lines.append(f"  {'k':>5}  {'precision':>10}  {'random':>8}  {'lift':>6}  "
                 f"{'recall':>8}  {'networks':>9}")
    for k, p in d["precision_at_k"].items():
        rand = baseline.get(k, 0.0)
        lift = (p / rand) if rand else float("inf")
        lines.append(
            f"  {k:>5}  {p:>10.3f}  {rand:>8.3f}  {lift:>5.1f}x  "
            f"{d['recall_at_k'][k]:>8.3f}  {d['network_recall_at_k'][k]:>9.3f}"
        )
    lines.append("")
    lines.append("  recall by role (at k=%d):" % max(d["precision_at_k"]))
    for r, v in d["role_recall_at_k"][max(d["role_recall_at_k"])].items():
        lines.append(f"    {r:<14} {v:.3f}")
    lines.append("")
    lines.append("  recall by adversarial sophistication:")
    for level, v in d["recall_by_sophistication"].items():
        lines.append(f"    {level:<14} {v:.3f}")
    lines.append("")
    lines.append("  precision by band:")
    for band, s in d["band_precision"].items():
        lines.append(f"    {band:<10} {s['true_positives']:>4}/{s['accounts']:<5} "
                     f"= {s['precision']:.3f}")
    lines.append("")
    lines.append("  false positives by benign segment (diagnostic, not a score):")
    for seg, n in list(d["false_positive_composition"].items())[:8]:
        lines.append(f"    {seg:<16} {n}")
    for note in d["notes"]:
        lines.append(f"\n  note: {note}")
    return "\n".join(lines)
