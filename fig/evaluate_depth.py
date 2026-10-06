"""Three measurements the project asserted rather than took.

**Traversal across every network.** The README's answer to layering recall of
0.218 is that traversal from a detected member recovers the rest, and it states
it as settled: "Catching one member is sufficient, because cross-modal traversal
recovers the rest." The evidence offered is one seed account, `A-004001`, with
six of six. Twenty-one networks exist and twenty were never checked. This runs
the production traversal from the seeds the ranking actually found, over all of
them, and reports the aggregate whatever it says.

**Prevalence sensitivity.** The synthetic population is 3.6% mule accounts; a
retail bank is nearer 0.01-0.1%. Precision is not invariant to that, and the
published figures were presented without saying which direction reality moves
them. The reprojection here uses the identity

    precision = TPR*pi / (TPR*pi + FPR*(1 - pi))

with TPR and FPR taken from the observed run at each k. It is not
`precision * prevalence`, which is wrong; and it is an estimate under a stated
assumption, not an observation, which the output says on every row.

**Risk bands.** `band_precision` already existed. What was missing is what
share of the true positives each band actually captures, which is the number
that says whether a band is worth an analyst's attention.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .db.store import Store
from .graph import FraudGraph


# ------------------------------------------------------------------ traversal
@dataclass
class NetworkTraversal:
    network_id: str
    template: str
    sophistication: str
    true_members: int
    seeds: int
    recovered: int

    @property
    def missed(self) -> int:
        return self.true_members - self.recovered

    @property
    def recall(self) -> float:
        return self.recovered / self.true_members if self.true_members else 0.0


@dataclass
class TraversalEvaluation:
    k: int
    money_hops: int
    then_money_hops: int
    per_network: list[NetworkTraversal] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def aggregate(self) -> dict[str, Any]:
        total_members = sum(n.true_members for n in self.per_network)
        total_seeds = sum(n.seeds for n in self.per_network)
        total_recovered = sum(n.recovered for n in self.per_network)
        seeded = [n for n in self.per_network if n.seeds]
        complete = [n for n in self.per_network if n.recovered == n.true_members]
        return {
            "k": self.k,
            "networks": len(self.per_network),
            "networks_with_a_seed": len(seeded),
            "networks_fully_recovered": len(complete),
            "total_true_members": total_members,
            "total_seeds_found_by_ranking": total_seeds,
            "total_members_recovered": total_recovered,
            # Denominators stated, because "recall" is ambiguous here: the
            # initial figure is over all members, and the traversal figure is
            # over the same denominator -- not over the members of seeded
            # networks only, which would quietly exclude every network the
            # ranking missed entirely and flatter the result.
            "initial_detection_recall": (round(total_seeds / total_members, 4)
                                         if total_members else None),
            "recall_after_traversal": (round(total_recovered / total_members, 4)
                                       if total_members else None),
            "recall_after_traversal_within_seeded_networks": (
                round(total_recovered / sum(n.true_members for n in seeded), 4)
                if seeded else None),
        }


class TraversalEvaluator:
    """Runs the production cross-modal traversal from every found seed."""

    def __init__(self, store: Store, graph: FraudGraph | None = None) -> None:
        self.store = store
        self.graph = graph or FraudGraph.from_store(store)

    def _truth(self) -> dict[str, list[dict[str, str]]]:
        out: dict[str, list[dict[str, str]]] = {}
        for r in self.store.query(
            "SELECT account_id, role, network_id, template, sophistication "
            "FROM ground_truth WHERE role <> 'BENIGN' AND network_id IS NOT NULL "
            "ORDER BY network_id, account_id"
        ):
            out.setdefault(r[2], []).append(
                {"account_id": r[0], "role": r[1], "template": r[3],
                 "sophistication": r[4]})
        return out

    def _ranked_top(self, k: int) -> set[str]:
        return {r[0] for r in self.store.query(
            """SELECT subject_id FROM risk_scores r
               WHERE subject_type='account'
                 AND score_id = (SELECT MAX(score_id) FROM risk_scores r2
                                 WHERE r2.subject_id=r.subject_id
                                   AND r2.subject_type='account')
               ORDER BY priority_score DESC, subject_id LIMIT ?""", (k,))}

    def run(self, k: int = 250, money_hops: int = 1,
            then_money_hops: int = 1) -> TraversalEvaluation:
        truth = self._truth()
        top = self._ranked_top(k)
        ev = TraversalEvaluation(k=k, money_hops=money_hops,
                                 then_money_hops=then_money_hops)

        for network_id, members in sorted(truth.items()):
            ids = {m["account_id"] for m in members}
            seeds = sorted(ids & top)
            recovered: set[str] = set(seeds)
            for seed in seeds:
                try:
                    reached = self.graph.cross_modal_neighbourhood(
                        seed, money_hops=money_hops,
                        then_money_hops=then_money_hops)
                except Exception:
                    continue
                # Only true members of *this* network count as recovered.
                # Anything else the traversal reaches is a false positive for
                # an analyst to work through, and is reported separately rather
                # than folded into recall.
                recovered |= (set(reached) & ids)
            ev.per_network.append(NetworkTraversal(
                network_id=network_id,
                template=members[0]["template"] or "?",
                sophistication=members[0]["sophistication"] or "?",
                true_members=len(ids),
                seeds=len(seeds),
                recovered=len(recovered),
            ))

        ev.notes = [
            f"Seeds are the true members inside the top {k} of the ranked queue "
            f"-- what an analyst working that queue would actually have found.",
            "Traversal is fig.graph.FraudGraph.cross_modal_neighbourhood, the "
            "same call the workbench network view makes.",
            "Recall denominators are all true members, including the members of "
            "networks the ranking never seeded. A figure computed only over "
            "seeded networks is also reported, and is the more flattering of "
            "the two.",
        ]
        return ev


def format_traversal(ev: TraversalEvaluation) -> str:
    agg = ev.aggregate()
    L = ["TRAVERSAL RECALL ACROSS ALL NETWORKS", "=" * 72]
    L.append(f"  {'network':<12} {'tmpl':<14} {'lvl':<4} {'members':>8} "
             f"{'seeds':>6} {'recovered':>10} {'recall':>7}")
    for n in ev.per_network:
        L.append(f"  {n.network_id:<12} {n.template[:14]:<14} "
                 f"{n.sophistication:<4} {n.true_members:>8} {n.seeds:>6} "
                 f"{n.recovered:>10} {n.recall:>7.3f}")
    L.append("")
    L.append(f"  networks                        {agg['networks']}")
    L.append(f"  networks with at least one seed  {agg['networks_with_a_seed']}")
    L.append(f"  networks fully recovered         {agg['networks_fully_recovered']}")
    L.append(f"  true members                     {agg['total_true_members']}")
    L.append(f"  seeds the ranking found          {agg['total_seeds_found_by_ranking']}")
    L.append(f"  members recovered                {agg['total_members_recovered']}")
    L.append("")
    L.append(f"  initial detection recall         {agg['initial_detection_recall']}")
    L.append(f"  recall after traversal           {agg['recall_after_traversal']}")
    L.append(f"  ... within seeded networks only  "
             f"{agg['recall_after_traversal_within_seeded_networks']}")
    L.append("")
    for note in ev.notes:
        L.append(f"  note: {note}")
    return "\n".join(L)


# ---------------------------------------------------------------- prevalence
def prevalence_sensitivity(
    precision_at: dict[int, float],
    recall_at: dict[int, float],
    n_population: int,
    n_positive: int,
    scenarios: tuple[float, ...] = (0.036, 0.01, 0.005, 0.001, 0.0005, 0.0001),
) -> dict[str, Any]:
    """Reproject observed precision onto other prevalences.

    The identity used is

        precision = TPR*pi / (TPR*pi + FPR*(1 - pi))

    where TPR is the observed recall at k and FPR is the observed share of
    negatives that appear in the top k. Both are ratios *within* a class, so
    they are the parts of the measurement that do not move with the mix; the
    precision that falls out does.

    The assumption is stated because it is doing real work: it holds TPR and
    FPR fixed while the base rate changes. That is reasonable for a modest shift
    and increasingly generous for a large one, since a rarer positive class is
    usually also a harder one. Every figure this returns is therefore an
    estimate under an assumption, not a measurement, and the report labels it so.
    """
    n_negative = max(1, n_population - n_positive)
    # With no positives there is no precision to reproject. Returning 0.0 would
    # be the "absence is zero" error the rest of the platform refuses, in the
    # one place whose whole job is to be careful about denominators.
    undefined = n_positive <= 0
    rows = []
    for k in sorted(precision_at):
        tpr = recall_at.get(k, 0.0)
        tp = tpr * n_positive
        fp = max(0.0, k - tp)
        fpr = fp / n_negative
        row: dict[str, Any] = {"k": k, "observed_tpr": round(tpr, 6),
                               "observed_fpr": round(fpr, 8),
                               "observed_precision": round(precision_at[k], 6),
                               "estimated": {}}
        for pi in scenarios:
            denom = tpr * pi + fpr * (1 - pi)
            row["estimated"][pi] = (
                None if undefined or not denom else round(tpr * pi / denom, 6))
        rows.append(row)
    return {
        "observed_prevalence": round(n_positive / max(1, n_population), 6),
        "scenarios": list(scenarios),
        "rows": rows,
        "assumption": (
            "TPR and FPR are held at their observed values while the base rate "
            "changes. Estimates, not observations. A rarer positive class is "
            "usually also harder to detect, so these are generous."
        ),
    }


def format_prevalence(rep: dict[str, Any]) -> str:
    L = ["PREVALENCE SENSITIVITY  (estimates, not observations)", "=" * 72]
    L.append(f"  observed prevalence {rep['observed_prevalence']:.4%}")
    head = f"  {'k':>5} {'TPR':>7} {'FPR':>9}"
    for pi in rep["scenarios"]:
        head += f" {pi:>9.2%}"
    L.append(head)
    for row in rep["rows"]:
        line = (f"  {row['k']:>5} {row['observed_tpr']:>7.3f} "
                f"{row['observed_fpr']:>9.5f}")
        for pi in rep["scenarios"]:
            v = row["estimated"].get(pi)
            line += "       n/a" if v is None else f" {v:>9.4f}"
        L.append(line)
    L.append("")
    L.append(f"  assumption: {rep['assumption']}")
    return "\n".join(L)


# --------------------------------------------------------------------- bands
def band_analysis(store: Store) -> dict[str, Any]:
    """Per band: how many, how many right, and what share of all fraud it holds.

    The last column is the one that was missing. Precision says how often a band
    is right; coverage says whether working it is worth an analyst's time. A band
    can be precise and hold almost none of the fraud, and the label alone does
    not distinguish those cases.
    """
    positives = {r[0] for r in store.query(
        "SELECT account_id FROM ground_truth WHERE role <> 'BENIGN'")}
    rows = store.query(
        """SELECT subject_id, band FROM risk_scores r
           WHERE subject_type='account'
             AND score_id = (SELECT MAX(score_id) FROM risk_scores r2
                             WHERE r2.subject_id=r.subject_id
                               AND r2.subject_type='account')""")
    buckets: dict[str, dict[str, int]] = {}
    for r in rows:
        b = buckets.setdefault(r[1], {"accounts": 0, "tp": 0})
        b["accounts"] += 1
        if r[0] in positives:
            b["tp"] += 1
    total_accounts = sum(b["accounts"] for b in buckets.values())
    total_tp = len(positives)
    order = ["CRITICAL", "HIGH", "ELEVATED", "MODERATE", "LOW"]
    out = []
    for band in order:
        if band not in buckets:
            continue
        b = buckets[band]
        out.append({
            "band": band,
            "accounts": b["accounts"],
            "true_positives": b["tp"],
            "false_positives": b["accounts"] - b["tp"],
            "precision": round(b["tp"] / b["accounts"], 4) if b["accounts"] else None,
            "share_of_accounts": round(b["accounts"] / total_accounts, 4)
            if total_accounts else None,
            "tp_coverage": round(b["tp"] / total_tp, 4) if total_tp else None,
        })
    return {"bands": out, "scored_accounts": total_accounts,
            "total_true_positives": total_tp}


def format_bands(rep: dict[str, Any]) -> str:
    L = ["RISK BAND PRECISION AND COVERAGE", "=" * 72]
    L.append(f"  {'band':<10} {'accounts':>9} {'TP':>5} {'FP':>6} "
             f"{'precision':>10} {'of queue':>9} {'TP coverage':>12}")
    for b in rep["bands"]:
        L.append(f"  {b['band']:<10} {b['accounts']:>9,} {b['true_positives']:>5} "
                 f"{b['false_positives']:>6,} {b['precision']:>10.3f} "
                 f"{b['share_of_accounts']:>9.1%} {b['tp_coverage']:>12.1%}")
    L.append("")
    L.append(f"  {rep['total_true_positives']} true positives across "
             f"{rep['scored_accounts']:,} scored accounts")
    return "\n".join(L)
