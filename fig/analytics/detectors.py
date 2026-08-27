"""Pattern detectors.

Each detector converts graph structure into a named, explainable signal. Every
one is specified together with the *legitimate look-alike* it must survive and
the feature that discriminates between them, because a detector that cannot
tell a collection mule from a merchant is an alert cannon rather than a signal.

    detector            look-alike              discriminator
    ------------------  ----------------------  ------------------------------
    fan_in              merchant, collector     novel counterparties, age,
                                                merchant registration
    fan_out             payroll, refund batch   novel recipients, irregular
                                                timing, account age
    rapid_pass_through  sweep, gig payout       varied third-party recipients
    structuring         EMI, subscription       varied counterparties, burst
    circular_flow       refund, correction      excludes REFUND/REVERSAL types
    dormant_reactivation seasonal business      immediate high forward ratio

Detectors return findings with the contributing records attached. A detector
that reports only a count is not investigable.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from ..graph.projection import FinancialGraph

DAY = 86400
HOUR = 3600


@dataclass
class Finding:
    detector: str
    account: str
    severity: str
    score: float                      # 0-100 contribution to its component
    values: dict[str, Any]
    explanation: str
    sample_txns: list[str] = field(default_factory=list)
    suppressed_by: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "detector": self.detector,
            "account": self.account,
            "severity": self.severity,
            "score": round(self.score, 2),
            "values": self.values,
            "explanation": self.explanation,
            "sample_transactions": self.sample_txns[:20],
            "suppressed_by": self.suppressed_by,
        }


def _clamp(x: float, lo: float = 0.0, hi: float = 100.0) -> float:
    return max(lo, min(hi, x))


class DetectorSuite:
    def __init__(self, graph: FinancialGraph, profiles: dict[str, dict]) -> None:
        self.g = graph
        self.p = profiles

    def run_all(self) -> dict[str, list[Finding]]:
        out: dict[str, list[Finding]] = defaultdict(list)
        for fn in (
            self.fan_in,
            self.fan_out,
            self.rapid_pass_through,
            self.structuring,
            self.circular_flow,
            self.dormant_reactivation,
        ):
            for finding in fn():
                out[finding.account].append(finding)
        return dict(out)

    # ------------------------------------------------------------- fan-in
    def fan_in(self, min_senders: int = 8) -> list[Finding]:
        """Many distinct senders into one account inside the window.

        Merchants look identical on the raw count, so the score is driven by
        *novelty* of the counterparties and account age rather than by degree.
        """
        found = []
        for acct, p in self.p.items():
            senders = p.get("unique_senders", 0)
            if senders < min_senders:
                continue
            novelty = p.get("new_counterparty_ratio", 0.0)
            age = p.get("account_age_days", 9999)
            suppress = None
            if p.get("merchant_registered"):
                suppress = "merchant_registered"
            elif p.get("account_type") in ("MERCHANT", "ESCROW"):
                suppress = f"account_type={p.get('account_type')}"

            score = _clamp(
                18 * (senders / max(1, min_senders))
                + 45 * novelty
                + (30 if age < 60 else 0)
                - (25 if novelty < 0.5 else 0)
            )
            if score < 25:
                continue
            as_of = p.get("as_of_epoch", 0)
            ins = self.g.incoming(acct, as_of - DAY, as_of)
            found.append(
                Finding(
                    "fan_in", acct,
                    "HIGH" if score >= 65 else "MEDIUM",
                    score,
                    {
                        "unique_senders": senders,
                        "new_counterparty_ratio": novelty,
                        "account_age_days": age,
                        "in_value_paise": p.get("in_value_paise", 0),
                    },
                    f"{senders} distinct senders in 24h, {novelty:.0%} of counterparties "
                    f"previously unseen, account {age:.0f} days old",
                    [e.txn_id for e in ins[:20]],
                    suppress,
                )
            )
        return found

    # ------------------------------------------------------------ fan-out
    def fan_out(self, min_receivers: int = 8) -> list[Finding]:
        """One account dispersing value across many recipients."""
        found = []
        for acct, p in self.p.items():
            recv = p.get("unique_receivers", 0)
            if recv < min_receivers:
                continue
            novelty = p.get("new_counterparty_ratio", 0.0)
            age = p.get("account_age_days", 9999)
            entropy = p.get("counterparty_entropy_out", 1.0)
            suppress = "merchant_registered" if p.get("merchant_registered") else None

            score = _clamp(
                16 * (recv / max(1, min_receivers))
                + 40 * novelty
                + (25 if age < 60 else 0)
                + (15 if entropy > 0.85 else 0)      # evenly split: fragmentation
                - (25 if novelty < 0.5 else 0)
            )
            if score < 25:
                continue
            as_of = p.get("as_of_epoch", 0)
            outs = self.g.outgoing(acct, as_of - DAY, as_of)
            found.append(
                Finding(
                    "fan_out", acct,
                    "HIGH" if score >= 65 else "MEDIUM",
                    score,
                    {
                        "unique_receivers": recv,
                        "new_counterparty_ratio": novelty,
                        "out_entropy": entropy,
                        "account_age_days": age,
                    },
                    f"{recv} distinct recipients in 24h with {novelty:.0%} novel "
                    f"counterparties and evenly distributed amounts",
                    [e.txn_id for e in outs[:20]],
                    suppress,
                )
            )
        return found

    # ------------------------------------------------ rapid pass-through
    def rapid_pass_through(
        self, max_retention_s: int = 3 * HOUR, min_forward: float = 0.80
    ) -> list[Finding]:
        """Value arriving and departing quickly, with little retained.

        Gig-worker payouts and sweep accounts do this legitimately; the
        discriminator is whether the money goes to a *fixed, small* destination
        set (legitimate) or to varied third parties (layering).
        """
        found = []
        for acct, p in self.p.items():
            retention = p.get("median_retention_s")
            forward = p.get("forward_ratio", 0.0)
            samples = p.get("retention_samples", 0)
            if retention is None or samples < 3:
                continue
            if retention > max_retention_s or forward < min_forward:
                continue

            recv = p.get("unique_receivers", 0)
            novelty = p.get("new_counterparty_ratio", 0.0)
            age = p.get("account_age_days", 9999)
            # a sweep to one or two fixed destinations is ordinary treasury
            suppress = "single_destination_sweep" if recv <= 2 and novelty < 0.5 else None

            score = _clamp(
                45 * (1 - retention / max_retention_s)
                + 25 * min(1.0, forward)
                + 25 * novelty
                + (20 if age < 60 else 0)
            )
            if score < 30:
                continue
            found.append(
                Finding(
                    "rapid_pass_through", acct,
                    "HIGH" if score >= 65 else "MEDIUM",
                    score,
                    {
                        "median_retention_s": retention,
                        "forward_ratio": forward,
                        "unique_receivers": recv,
                        "account_age_days": age,
                    },
                    f"median fund retention {retention/60:.0f} min with "
                    f"{forward:.0%} of received value forwarded onward across "
                    f"{recv} recipients",
                    [],
                    suppress,
                )
            )
        return found

    # -------------------------------------------------------- structuring
    def structuring(self, min_events: int = 6, tolerance: float = 0.06) -> list[Finding]:
        """Many similar amounts clustered just below a salient threshold.

        The account's own amount distribution is the control, so a business that
        genuinely transacts near a threshold is not penalised for consistency.
        """
        thresholds = [5_000_00, 10_000_00, 50_000_00, 100_000_00, 200_000_00]
        found = []
        for acct, p in self.p.items():
            as_of = p.get("as_of_epoch", 0)
            outs = self.g.outgoing(acct, as_of - DAY, as_of)
            if len(outs) < min_events:
                continue
            amounts = [e.amount for e in outs]
            for thr in thresholds:
                lo = int(thr * (1 - tolerance))
                band = [a for a in amounts if lo <= a < thr]
                if len(band) < min_events:
                    continue
                share = len(band) / len(amounts)
                if share < 0.4:
                    continue
                spread = (max(band) - min(band)) / max(1, thr)
                score = _clamp(35 * share * 2 + 30 * (1 - spread * 10) + 20)
                if score < 35:
                    continue
                found.append(
                    Finding(
                        "structuring", acct, "MEDIUM", score,
                        {
                            "threshold_paise": thr,
                            "events_in_band": len(band),
                            "share_of_outflow": round(share, 3),
                        },
                        f"{len(band)} outgoing transactions ({share:.0%} of outflow) "
                        f"fall within {tolerance:.0%} below Rs. {thr/100:,.0f}",
                        [e.txn_id for e in outs if lo <= e.amount < thr][:20],
                    )
                )
                break
        return found

    # ------------------------------------------------------ circular flow
    def circular_flow(
        self, max_len: int = 5, min_return: float = 0.5, max_degree: int = 60,
    ) -> list[Finding]:
        """Value returning to its origin through intermediaries.

        Refunds and reversals are excluded by transaction type; without that
        exclusion ordinary merchant refunds dominate the results and the
        detector is useless.

        Cycle search is restricted to accounts of modest degree. An unbounded
        depth-first search from a high-degree node is combinatorially explosive
        (a node with 800 counterparties branches 800 ways at every level), and
        such nodes are settlement and aggregator accounts that participate in
        cycles for entirely structural reasons.
        """
        found: list[Finding] = []
        seen_cycles: set[frozenset] = set()

        candidates = [
            a for a in self.p
            if self.g.total_degree(a) <= max_degree and self.g.out.get(a)
        ]
        for acct in candidates:
            cycle = self._find_cycle(acct, max_len)
            if not cycle:
                continue
            key = frozenset(e.txn_id for e in cycle)
            if key in seen_cycles:
                continue
            seen_cycles.add(key)
            start_amount = cycle[0].amount
            bottleneck = min(e.amount for e in cycle)
            if bottleneck / max(1, start_amount) < min_return:
                continue
            elapsed = cycle[-1].ts - cycle[0].ts
            score = _clamp(
                40 * (bottleneck / max(1, start_amount))
                + 30 * (1 - min(1.0, elapsed / (12 * HOUR)))
                + 20
            )
            found.append(
                Finding(
                    "circular_flow", acct, "MEDIUM", score,
                    {
                        "cycle_length": len(cycle),
                        "circulating_paise": bottleneck,
                        "elapsed_seconds": elapsed,
                    },
                    f"value returned to origin through {len(cycle)} hops in "
                    f"{elapsed/3600:.1f}h, retaining {bottleneck/max(1,start_amount):.0%} "
                    f"of the originating amount",
                    [e.txn_id for e in cycle],
                )
            )
        return found

    def _find_cycle(
        self, start: str, max_len: int, branch_cap: int = 12, budget: int = 4000,
    ) -> list | None:
        """Bounded DFS for a time-consistent cycle returning to `start`.

        Three bounds keep this tractable: a per-node branching cap, a global
        node-expansion budget, and hub suppression. Without them a single
        high-degree node makes the search effectively non-terminating.
        """
        stack: list[tuple[str, list, int]] = [(start, [], 0)]
        expansions = 0
        while stack:
            node, path, last_ts = stack.pop()
            if len(path) >= max_len:
                continue
            expansions += 1
            if expansions > budget:
                return None
            edges = self.g.outgoing(node, last_ts if path else None, None)
            if len(edges) > branch_cap:
                edges = sorted(edges, key=lambda e: -e.amount)[:branch_cap]
            for e in edges:
                if e.txn_type in ("REFUND", "REVERSAL"):
                    continue
                if e.dst == start and len(path) >= 1:
                    return path + [e]
                if self.g.is_hub(e.dst):
                    continue
                if any(e.dst == p.src for p in path) or len(path) + 1 >= max_len:
                    continue
                stack.append((e.dst, path + [e], e.ts))
        return None

    # ------------------------------------------------ dormant reactivation
    def dormant_reactivation(
        self, dormant_days: int = 60, min_value: int = 100_000_00
    ) -> list[Finding]:
        """Long inactivity followed by sudden material movement.

        A returning legitimate user spends; a reactivated mule forwards, so the
        forward ratio is the discriminator.
        """
        found = []
        for acct, p in self.p.items():
            as_of = p.get("as_of_epoch", 0)
            prior = self.g.outgoing(acct, None, as_of - DAY) + self.g.incoming(acct, None, as_of - DAY)
            if not prior:
                continue
            last_prior = max(e.ts for e in prior)
            gap_days = (as_of - DAY - last_prior) / DAY
            if gap_days < dormant_days:
                continue
            burst = p.get("in_value_paise", 0) + p.get("out_value_paise", 0)
            if burst < min_value:
                continue
            forward = p.get("forward_ratio", 0.0)
            score = _clamp(30 + 25 * min(1.0, gap_days / 180) + 40 * min(1.0, forward))
            if score < 40:
                continue
            found.append(
                Finding(
                    "dormant_reactivation", acct,
                    "HIGH" if forward > 0.8 else "MEDIUM", score,
                    {
                        "dormant_days": round(gap_days, 1),
                        "burst_value_paise": burst,
                        "forward_ratio": forward,
                    },
                    f"inactive for {gap_days:.0f} days then moved "
                    f"Rs. {burst/100:,.0f} with {forward:.0%} forwarded onward",
                )
            )
        return found
