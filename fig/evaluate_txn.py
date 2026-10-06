"""Evaluating the authorisation layer: were the *payment* decisions right?

This module exists because of a gap rather than an idea. The platform's
distinctive claim is that it does not merely rank accounts for investigation --
it rules on payments before they settle, and the answer is binding. Every
published metric, though, measured account ranking: precision@k, network recall,
role recall. `fig/evaluate.py` never mentions `txn_decisions`, because it
could not. Two things were missing.

**There was no transaction-level ground truth.** `ground_truth` is keyed by
account. The generator knew which payments were the fraud -- `NetworkBuilder`
constructs every leg -- and discarded it. It now writes
`ground_truth_transactions`, and the distinction that makes it worth having is
the `leg` column: a mule account also makes ordinary payments, deliberately,
to dilute its profile. On the held-out population 2,579 transactions touch a
network member and only **547** are fraud. Inferring the label from "who sent
it" would have inflated the positive class 4.7-fold with real grocery payments.

**No decisions existed on any evaluated database.** Batch ingestion never routes
through `Authoriser`; the only decisions in the project came from demonstration
payments. So the decisions have to be produced, by replaying transactions
through the real production authoriser rather than a reimplementation of it.

## Why the replay needs a point-in-time cut

`TransactionAssessor` reads `risk_scores` -- the payee's account-level priority.
On a full database that score was computed from the whole period, including
activity *after* the payment being judged. Replaying against it would let the
platform assess a payment using knowledge of what the payee did next, which is
the most flattering possible error and would be invisible in the output.

So the evaluation builds a second database from the same source files
containing only the transactions up to a cut, analyses it, and replays the
transactions *after* the cut against that state. Nothing the assessor can reach
postdates the payment it is judging.

## What this measures, and what it does not

The replay passes `session=None`, because a batch transaction has no session:
there is no device, no originating address and no authentication history
attached to a CSV row. The assessor reports the whole digital layer as
*unavailable* rather than clean -- which is the platform's own rule, absence is
not zero -- so these results measure the **financial and graph arms only**.

A live payment through FigPay carries device and address telemetry and would be
assessed on more evidence. That makes these numbers a floor for the live path,
not an estimate of it, and the difference is not quantified here because there
is no labelled population of live payments to quantify it against.
"""
from __future__ import annotations

import csv
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .config import SETTINGS
from .db.store import Store
from .risk.decision import AUTHORISED, DECLINED, HELD, Authoriser
from .risk.rules import RuleEngine
from .risk.transaction import TransactionAssessor

OUTCOMES = (AUTHORISED, HELD, DECLINED)


def _median(values: list[int]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[mid])
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def _quantile(values: list[int], q: float) -> int | None:
    """Nearest-rank, so every reported figure is a score something actually got."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, min(len(ordered), int(-(-q * len(ordered) // 1))))
    return ordered[rank - 1]

#: `HOLD` and `DECLINE` are not the same act and are not scored as though they
#: were. A declined payment moves no money; a held one is stopped and reserved
#: and reaches a person who can release it. Both are "the platform intervened",
#: which is the useful positive class for detection metrics -- but the cost of a
#: wrong hold and a wrong decline are different, and the report keeps them apart.
STOPPED = (HELD, DECLINED)


@dataclass
class TxnEvaluation:
    """Measured decisions over one replay window."""

    cut_epoch: int
    history_transactions: int
    replayed: int
    fraud: int
    legitimate: int
    #: ground truth -> outcome -> count
    matrix: dict[str, dict[str, int]] = field(default_factory=dict)
    by_leg: dict[str, dict[str, int]] = field(default_factory=dict)
    by_sophistication: dict[str, dict[str, int]] = field(default_factory=dict)
    latency: dict[str, Any] = field(default_factory=dict)
    #: Every replayed payment's priority, kept apart by label. Thresholded
    #: outcomes alone cannot distinguish "the platform saw nothing" from "the
    #: platform saw something and the threshold was above it", and those call
    #: for completely different work. The distribution can.
    fraud_priorities: list[int] = field(default_factory=list)
    legit_priorities: list[int] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def ranking(self, ks: tuple[int, ...] = (100, 250, 1000)) -> dict[str, Any]:
        """Threshold-free quality of the per-payment priority.

        The decision bands are a policy choice laid over a score. If the score
        ranks fraud above legitimate traffic, a 0% recall is a calibration
        problem and the thresholds can move. If it does not, the score carries
        no information about fraud and no threshold will help. These numbers
        say which it is.
        """
        scored = ([(p, 1) for p in self.fraud_priorities]
                  + [(p, 0) for p in self.legit_priorities])
        if not scored or not self.fraud_priorities:
            return {"pr_auc": None, "precision_at_k": {}, "recall_at_k": {},
                    "note": "no labelled positives in the replay window"}
        # Ties broken pessimistically: a fraud payment sharing a score with
        # legitimate ones is ranked *below* them. Anything else would let a
        # score that separates nothing look like it separates perfectly.
        scored.sort(key=lambda t: (-t[0], t[1]))
        positives = len(self.fraud_priorities)

        precision_at: dict[int, float] = {}
        recall_at: dict[int, float] = {}
        for k in ks:
            top = scored[:k]
            hits = sum(lbl for _, lbl in top)
            precision_at[k] = round(hits / len(top), 6) if top else 0.0
            recall_at[k] = round(hits / positives, 6)

        # Average precision over the ranking.
        hits = 0
        total = 0.0
        for i, (_, lbl) in enumerate(scored, start=1):
            if lbl:
                hits += 1
                total += hits / i
        return {
            "pr_auc": round(total / positives, 6),
            "random_baseline": round(positives / len(scored), 6),
            "precision_at_k": precision_at,
            "recall_at_k": recall_at,
            "fraud_priority_median": _median(self.fraud_priorities),
            "legit_priority_median": _median(self.legit_priorities),
            "fraud_priority_p90": _quantile(self.fraud_priorities, 0.90),
            "legit_priority_p90": _quantile(self.legit_priorities, 0.90),
            "fraud_priority_max": max(self.fraud_priorities),
            "legit_priority_max": max(self.legit_priorities) if self.legit_priorities else 0,
        }

    # ------------------------------------------------------------- derived
    def _n(self, truth: str, outcome: str) -> int:
        return int(self.matrix.get(truth, {}).get(outcome, 0))

    @property
    def fraud_authorised(self) -> int:
        return self._n("FRAUD", AUTHORISED)

    @property
    def fraud_held(self) -> int:
        return self._n("FRAUD", HELD)

    @property
    def fraud_declined(self) -> int:
        return self._n("FRAUD", DECLINED)

    @property
    def legit_authorised(self) -> int:
        return self._n("LEGITIMATE", AUTHORISED)

    @property
    def legit_held(self) -> int:
        return self._n("LEGITIMATE", HELD)

    @property
    def legit_declined(self) -> int:
        return self._n("LEGITIMATE", DECLINED)

    @property
    def fraud_stopped(self) -> int:
        return self.fraud_held + self.fraud_declined

    @property
    def legit_stopped(self) -> int:
        return self.legit_held + self.legit_declined

    def metrics(self) -> dict[str, Any]:
        """Every rate the report needs, each with its denominator stated.

        `_rate` returns None rather than 0.0 for an empty denominator. A rate
        over nothing is not zero -- it is undefined - and printing 0.000 for it
        would be the same "absence is zero" error the rest of the platform
        refuses to make.
        """
        def rate(num: int, den: int) -> float | None:
            return round(num / den, 6) if den else None

        stopped_total = self.fraud_stopped + self.legit_stopped
        correct = self.fraud_stopped + self.legit_authorised
        return {
            "transactions_evaluated": self.replayed,
            "fraudulent": self.fraud,
            "legitimate": self.legitimate,
            "fraud_prevalence": rate(self.fraud, self.replayed),

            "authorised": self.fraud_authorised + self.legit_authorised,
            "held": self.fraud_held + self.legit_held,
            "declined": self.fraud_declined + self.legit_declined,
            "authorised_share": rate(self.fraud_authorised + self.legit_authorised,
                                     self.replayed),
            "held_share": rate(self.fraud_held + self.legit_held, self.replayed),
            "declined_share": rate(self.fraud_declined + self.legit_declined,
                                   self.replayed),

            # "Correct" treats stopping fraud and letting legitimate payments
            # through as the right answers. It is reported because it was asked
            # for and it is the least informative number here: at 0.14%
            # prevalence a platform that authorised everything would score
            # 0.9986, which is why precision and recall follow immediately.
            "correct_decisions": correct,
            "incorrect_decisions": self.replayed - correct,
            "decision_accuracy": rate(correct, self.replayed),
            "accuracy_of_authorise_everything": rate(self.legitimate, self.replayed),

            "fraud_precision": rate(self.fraud_stopped, stopped_total),
            "fraud_recall": rate(self.fraud_stopped, self.fraud),
            "false_positive_rate": rate(self.legit_stopped, self.legitimate),
            "false_negative_rate": rate(self.fraud_authorised, self.fraud),

            "legit_hold_rate": rate(self.legit_held, self.legitimate),
            "legit_decline_rate": rate(self.legit_declined, self.legitimate),
            "fraud_authorise_rate": rate(self.fraud_authorised, self.fraud),
            "fraud_hold_rate": rate(self.fraud_held, self.fraud),
            "fraud_decline_rate": rate(self.fraud_declined, self.fraud),

            # Per outcome state, because a hold and a decline are different acts.
            "precision_of_hold": rate(self.fraud_held,
                                      self.fraud_held + self.legit_held),
            "precision_of_decline": rate(self.fraud_declined,
                                         self.fraud_declined + self.legit_declined),
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "cut_epoch": self.cut_epoch,
            "history_transactions": self.history_transactions,
            "confusion": self.matrix,
            "metrics": self.metrics(),
            "ranking": self.ranking(),
            "by_leg": self.by_leg,
            "by_sophistication": self.by_sophistication,
            "latency": self.latency,
            "notes": self.notes,
        }


# --------------------------------------------------------------- the replay
def split_dataset(source: Path, out: Path, cut_epoch: int) -> tuple[int, int]:
    """Copy a generated dataset, keeping only transactions up to `cut_epoch`.

    Every other file is copied unchanged. Rebuilding from the source CSVs
    rather than deleting rows from an analysed database matters: `risk_scores`
    is append-only and re-analysing a truncated copy would leave the
    whole-period scores sitting beside the truncated ones, which is the very
    contamination the cut exists to remove.
    """
    out.mkdir(parents=True, exist_ok=True)
    kept = held_back = 0
    keep_ids: set[str] = set()

    src_txns = source / "transactions.csv"
    with src_txns.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        fields = reader.fieldnames or []
        rows = []
        for row in reader:
            if int(row["ts_epoch"]) <= cut_epoch:
                rows.append(row)
                keep_ids.add(row["transaction_id"])
                kept += 1
            else:
                held_back += 1
    with (out / "transactions.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    for path in sorted(source.iterdir()):
        if path.name == "transactions.csv" or not path.is_file():
            continue
        if path.name == "ground_truth_transactions.csv":
            # Filtered to what survives the cut. The foreign key to
            # `transactions` is what caught this: labels for the replay period
            # must not be loaded into the history database, both because the
            # reference would dangle and because the point of the cut is that
            # the history knows nothing about the payments being replayed. The
            # replay reads its labels from the full database instead.
            with path.open(newline="", encoding="utf-8") as fh:
                reader = csv.DictReader(fh)
                gt_fields = reader.fieldnames or []
                gt_rows = [r for r in reader
                           if r["transaction_id"] in keep_ids]
            with (out / path.name).open("w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=gt_fields)
                w.writeheader()
                w.writerows(gt_rows)
            continue
        shutil.copy2(path, out / path.name)
    return kept, held_back


def replay_rows(full: Store, cut_epoch: int) -> Iterable[dict[str, Any]]:
    """The transactions after the cut, in the order they happened."""
    for r in full.query(
        """SELECT transaction_id, ts_epoch, src_account_id, dst_account_id,
                  amount_paise, channel, txn_type
           FROM transactions WHERE ts_epoch > ?
           ORDER BY ts_epoch, transaction_id""",
        (cut_epoch,),
    ):
        yield {
            "transaction_id": r[0],
            "ts_epoch": int(r[1]),
            "src_account_id": r[2],
            "dst_account_id": r[3],
            "amount_paise": int(r[4]),
            "channel": r[5],
            "txn_type": r[6],
        }


class TransactionEvaluator:
    """Replays post-cut transactions through the production authoriser."""

    def __init__(self, history: Store, full: Store, cut_epoch: int,
                 policy=None) -> None:
        self.history = history
        self.full = full
        self.cut_epoch = cut_epoch
        self.policy = policy or SETTINGS.decision

    def truth(self) -> dict[str, dict[str, str]]:
        """Transaction id -> its label. Read only here, as with `ground_truth`."""
        return {
            r[0]: {"leg": r[1], "network_id": r[2], "sophistication": r[3]}
            for r in self.full.query(
                "SELECT transaction_id, leg, network_id, sophistication "
                "FROM ground_truth_transactions"
            )
        }

    def run(self, limit: int | None = None,
            on_progress=None) -> TxnEvaluation:
        truth = self.truth()
        authoriser = Authoriser(
            TransactionAssessor(self.history,
                                ruleset_version=RuleEngine.load().version),
            policy=self.policy,
        )

        matrix: dict[str, dict[str, int]] = {
            "LEGITIMATE": {o: 0 for o in OUTCOMES},
            "FRAUD": {o: 0 for o in OUTCOMES},
        }
        by_leg: dict[str, dict[str, int]] = {}
        by_soph: dict[str, dict[str, int]] = {}
        latencies: list[int] = []
        fraud_pri: list[int] = []
        legit_pri: list[int] = []
        degraded = 0
        n = 0

        for txn in replay_rows(self.full, self.cut_epoch):
            if limit is not None and n >= limit:
                break
            decision = authoriser.decide(txn, session=None)
            label = truth.get(txn["transaction_id"])
            bucket = "FRAUD" if label else "LEGITIMATE"
            matrix[bucket][decision.outcome] += 1
            (fraud_pri if label else legit_pri).append(int(decision.priority or 0))
            latencies.append(int(decision.latency_ms))
            if decision.degraded:
                degraded += 1
            if label:
                by_leg.setdefault(label["leg"], {o: 0 for o in OUTCOMES})
                by_leg[label["leg"]][decision.outcome] += 1
                soph = label["sophistication"] or "UNKNOWN"
                by_soph.setdefault(soph, {o: 0 for o in OUTCOMES})
                by_soph[soph][decision.outcome] += 1
            n += 1
            if on_progress and n % 20000 == 0:
                on_progress(f"  {n:,} replayed ...")

        latencies.sort()

        def pct(q: float) -> int:
            if not latencies:
                return 0
            rank = max(1, min(len(latencies), int(-(-q * len(latencies) // 1))))
            return latencies[rank - 1]

        fraud = sum(matrix["FRAUD"].values())
        legit = sum(matrix["LEGITIMATE"].values())
        ev = TxnEvaluation(
            cut_epoch=self.cut_epoch,
            history_transactions=self.history.count("transactions"),
            replayed=n,
            fraud=fraud,
            legitimate=legit,
            matrix=matrix,
            by_leg=by_leg,
            by_sophistication=by_soph,
            fraud_priorities=fraud_pri,
            legit_priorities=legit_pri,
            latency={
                "budget_ms": self.policy.budget_ms,
                "p50_ms": pct(0.50), "p95_ms": pct(0.95), "p99_ms": pct(0.99),
                "max_ms": latencies[-1] if latencies else 0,
                "over_budget": sum(1 for v in latencies if v > self.policy.budget_ms),
                "decided_while_degraded": degraded,
            },
            notes=[
                "Replayed through fig.risk.decision.Authoriser -- the same code "
                "path the live payment app uses, not a reimplementation.",
                "session=None: a batch transaction carries no device, address or "
                "authentication history, so the digital-infrastructure component "
                "is reported unavailable rather than clean. These figures "
                "therefore measure the financial and graph arms only, and are a "
                "floor for the live path rather than an estimate of it.",
                f"Point-in-time: the assessor could only see transactions up to "
                f"{self.cut_epoch}. Account scores, profiles and rule hits were "
                f"rebuilt from that history alone, because the assessor reads "
                f"risk_scores and a whole-period score would have let it judge a "
                f"payment using the payee's future.",
                "Ground truth is the generator's own leg labels. COVER legs -- "
                "ordinary traffic the generator adds to dilute a mule's profile "
                "-- are not counted as fraud.",
            ],
        )
        return ev


# ------------------------------------------------------------------- report
def format_report(ev: TxnEvaluation) -> str:
    m = ev.metrics()
    L = []

    def pc(v: float | None) -> str:
        return "n/a" if v is None else f"{v * 100:.2f}%"

    L.append("TRANSACTION AUTHORISATION AGAINST GROUND TRUTH")
    L.append("=" * 72)
    L.append(f"  history transactions   {ev.history_transactions:,}"
             f"   (state the assessor could see)")
    L.append(f"  replayed               {ev.replayed:,}")
    L.append(f"  fraudulent             {ev.fraud:,}  ({pc(m['fraud_prevalence'])})")
    L.append(f"  legitimate             {ev.legitimate:,}")
    L.append("")
    L.append("  decisions")
    L.append(f"    AUTHORISED           {m['authorised']:>7,}  {pc(m['authorised_share'])}")
    L.append(f"    HELD                 {m['held']:>7,}  {pc(m['held_share'])}")
    L.append(f"    DECLINED             {m['declined']:>7,}  {pc(m['declined_share'])}")
    L.append("")
    L.append(f"  {'ground truth':<14} {'AUTHORISE':>10} {'HOLD':>8} {'DECLINE':>9}")
    for truth in ("LEGITIMATE", "FRAUD"):
        row = ev.matrix.get(truth, {})
        L.append(f"  {truth:<14} {row.get(AUTHORISED, 0):>10,} "
                 f"{row.get(HELD, 0):>8,} {row.get(DECLINED, 0):>9,}")
    L.append("")
    L.append("  detection  (positive class = stopped, i.e. HELD or DECLINED)")
    L.append(f"    fraud recall         {pc(m['fraud_recall'])}"
             f"   ({ev.fraud_stopped} of {ev.fraud})")
    L.append(f"    fraud precision      {pc(m['fraud_precision'])}"
             f"   ({ev.fraud_stopped} of {ev.fraud_stopped + ev.legit_stopped} stopped)")
    L.append(f"    false positive rate  {pc(m['false_positive_rate'])}"
             f"   ({ev.legit_stopped} of {ev.legitimate:,} legitimate)")
    L.append(f"    false negative rate  {pc(m['false_negative_rate'])}"
             f"   ({ev.fraud_authorised} of {ev.fraud})")
    L.append("")
    L.append("  per decision state")
    L.append(f"    precision of HOLD    {pc(m['precision_of_hold'])}")
    L.append(f"    precision of DECLINE {pc(m['precision_of_decline'])}")
    L.append(f"    legit hold rate      {pc(m['legit_hold_rate'])}")
    L.append(f"    legit decline rate   {pc(m['legit_decline_rate'])}")
    L.append(f"    fraud authorise rate {pc(m['fraud_authorise_rate'])}")
    L.append(f"    fraud hold rate      {pc(m['fraud_hold_rate'])}")
    L.append(f"    fraud decline rate   {pc(m['fraud_decline_rate'])}")
    L.append("")
    L.append(f"  accuracy               {pc(m['decision_accuracy'])}")
    L.append(f"    authorise-everything {pc(m['accuracy_of_authorise_everything'])}"
             f"   <- the number accuracy must be read against")

    if ev.by_leg:
        L.append("")
        L.append("  fraud decisions by leg")
        L.append(f"    {'leg':<10} {'n':>5} {'AUTH':>6} {'HOLD':>6} {'DECL':>6} {'stopped':>9}")
        for leg in sorted(ev.by_leg):
            row = ev.by_leg[leg]
            tot = sum(row.values())
            stopped = row[HELD] + row[DECLINED]
            L.append(f"    {leg:<10} {tot:>5} {row[AUTHORISED]:>6} {row[HELD]:>6} "
                     f"{row[DECLINED]:>6} {stopped / tot * 100 if tot else 0:>8.1f}%")

    if ev.by_sophistication:
        L.append("")
        L.append("  fraud decisions by adversarial sophistication")
        L.append(f"    {'level':<10} {'n':>5} {'stopped':>9}")
        for lvl in sorted(ev.by_sophistication):
            row = ev.by_sophistication[lvl]
            tot = sum(row.values())
            stopped = row[HELD] + row[DECLINED]
            L.append(f"    {lvl:<10} {tot:>5} {stopped / tot * 100 if tot else 0:>8.1f}%")

    r = ev.ranking()
    L.append("")
    L.append("  the score underneath the decision  (threshold-free)")
    if r.get("pr_auc") is None:
        L.append(f"    {r.get('note')}")
    else:
        L.append(f"    PR-AUC               {r['pr_auc']:.4f}"
                 f"   (random {r['random_baseline']:.4f})")
        L.append(f"    priority, fraud      median {r['fraud_priority_median']}"
                 f"  p90 {r['fraud_priority_p90']}  max {r['fraud_priority_max']}")
        L.append(f"    priority, legitimate median {r['legit_priority_median']}"
                 f"  p90 {r['legit_priority_p90']}  max {r['legit_priority_max']}")
        L.append(f"    {'k':>6} {'precision':>10} {'recall':>8}")
        for k in sorted(r["precision_at_k"]):
            L.append(f"    {k:>6} {r['precision_at_k'][k]:>10.4f} "
                     f"{r['recall_at_k'][k]:>8.4f}")
        L.append(f"    HOLD band begins at priority {SETTINGS.decision.hold_at}; "
                 f"DECLINE at {SETTINGS.decision.decline_at}")

    lat = ev.latency
    L.append("")
    L.append(f"  decision latency       p50 {lat['p50_ms']}ms  p95 {lat['p95_ms']}ms "
             f"p99 {lat['p99_ms']}ms  max {lat['max_ms']}ms")
    L.append(f"    budget {lat['budget_ms']}ms, exceeded {lat['over_budget']:,} times; "
             f"{lat['decided_while_degraded']:,} decided while degraded")
    L.append("")
    for note in ev.notes:
        L.append(f"  note: {note}")
    return "\n".join(L)


def evaluate_transactions(
    dataset: Path,
    full_db: Path,
    work_dir: Path,
    cut_fraction: float = 0.5,
    limit: int | None = None,
    on_progress=None,
) -> TxnEvaluation:
    """End to end: cut the dataset, analyse the history, replay the rest.

    `dataset` is the generated source directory, `full_db` the analysed database
    built from all of it. The cut database is built beside it in `work_dir`.
    """
    from .ingest import Ingestor
    from .pipeline import run_analysis

    say = on_progress or (lambda _m: None)
    full = Store(full_db)
    lo, hi = full.one("SELECT MIN(ts_epoch), MAX(ts_epoch) FROM transactions")
    cut = int(lo + (hi - lo) * cut_fraction)

    cut_dir = work_dir / "history"
    say(f"cutting the dataset at {cut} ({cut_fraction:.0%} of the window) ...")
    kept, held_back = split_dataset(dataset, cut_dir, cut)
    say(f"  history {kept:,} transactions, {held_back:,} held back to replay")

    cut_db = work_dir / "history.db"
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(cut_db) + suffix)
        if p.exists():
            p.unlink()
    history = Store(cut_db)
    history.reset()
    say("ingesting the history ...")
    Ingestor(history).ingest_dataset(cut_dir)
    say("analysing the history ...")
    t = time.time()
    run_analysis(history)
    say(f"  analysed in {time.time() - t:.1f}s")

    say("replaying the payments the platform had not seen ...")
    t = time.time()
    ev = TransactionEvaluator(history, full, cut).run(limit=limit,
                                                     on_progress=say)
    say(f"  {ev.replayed:,} decisions in {time.time() - t:.1f}s")
    history.close()
    full.close()
    return ev
