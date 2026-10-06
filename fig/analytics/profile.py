"""Account behavioural profiling and the feature store.

Two design commitments carry through this module.

**Peer-relative normalisation.** A raw feature value is close to useless without
a comparison population: twelve addresses in a day is unremarkable for a
commuting mobile user and remarkable for a fixed-line business account. Every
continuous feature is therefore also stored as a robust z-score against a peer
cohort, using median and MAD rather than mean and standard deviation, because
financial features are heavy-tailed and a handful of extreme accounts would
otherwise set the scale for everyone.

**As-of semantics.** Features for an evaluation at time *t* use only data with
timestamp < *t*. The builder requires an as-of timestamp and refuses to serve
without one, which is the mechanical control against feature leakage.
"""
from __future__ import annotations

import json
import math
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Iterable

from ..db.store import Store, utc_now
from ..graph.projection import DigitalGraph, FinancialGraph

DAY = 86400
HOUR = 3600

WINDOWS: dict[str, int] = {
    "24h": DAY,
    "7d": 7 * DAY,
    "30d": 30 * DAY,
}

# Features that must never be used by rules or models, enforced at build time.
FORBIDDEN_FEATURES = {"role", "network_id", "template", "sophistication", "is_fraud"}


def _entropy(values: Iterable[float]) -> float:
    vals = [v for v in values if v > 0]
    total = sum(vals)
    if total <= 0 or len(vals) <= 1:
        return 0.0
    h = -sum((v / total) * math.log(v / total) for v in vals)
    return h / math.log(len(vals))       # normalised to [0, 1]


def _median(xs: list[float]) -> float:
    if not xs:
        return 0.0
    s = sorted(xs)
    n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def _percentile(xs: list[float], p: float) -> float:
    if not xs:
        return 0.0
    s = sorted(xs)
    k = min(len(s) - 1, max(0, int(round((len(s) - 1) * p))))
    return s[k]


def robust_z(x: float, med: float, mad: float) -> float:
    if mad <= 1e-9:
        return 0.0
    return (x - med) / (1.4826 * mad)


@dataclass
class ProfileBuilder:
    """Builds account feature profiles as of a point in time.

    `as_of_mode` controls when each account is evaluated:

    ``PEAK``  (default) each account is profiled over its own busiest window.
        The platform runs continuously, rescoring an account whenever new
        activity arrives, so what an analyst eventually sees is the window in
        which the account looked most unusual. Batch-scoring a historical
        dataset must reproduce that, or a burst of activity three weeks ago
        becomes invisible.

    ``ACTIVITY``  each account is profiled at the moment of its last activity.

    ``GLOBAL``  every account is profiled at the same timestamp. Used when a
        genuine point-in-time snapshot is required.
    """

    store: Store
    financial: FinancialGraph
    digital: DigitalGraph
    as_of: int                       # required: no as-of, no features
    as_of_mode: str = "PEAK"

    def _events(self, acct: str) -> list[int]:
        ts = [e.ts for e in self.financial.out.get(acct, ())]
        ts += [e.ts for e in self.financial.inn.get(acct, ())]
        ts.sort()
        return ts

    def _as_of_for(self, acct: str, span: int) -> int:
        if self.as_of_mode == "GLOBAL":
            return self.as_of
        ts = self._events(acct)
        if not ts:
            return self.as_of
        if self.as_of_mode == "ACTIVITY":
            return min(self.as_of, ts[-1])

        # PEAK: slide a window of `span` and take the end of the densest one.
        best_end, best_count, lo = ts[-1], 0, 0
        for hi in range(len(ts)):
            while ts[hi] - ts[lo] > span:
                lo += 1
            count = hi - lo + 1
            if count > best_count:
                best_count, best_end = count, ts[hi]
        return min(self.as_of, best_end)

    def build_all(self, window: str = "24h") -> dict[str, dict[str, Any]]:
        span = WINDOWS[window]
        profiles: dict[str, dict[str, Any]] = {}

        meta = {
            r["account_id"]: r
            for r in self.store.query(
                "SELECT account_id, account_type, opened_epoch, merchant_registered,"
                " institution_id FROM accounts"
            )
        }

        for acct, row in meta.items():
            acct_as_of = self._as_of_for(acct, span)
            profiles[acct] = self._one(acct, row, acct_as_of - span, span, acct_as_of)

        self._add_peer_z(profiles, meta)
        self._add_graph_features(profiles)
        return profiles

    # ---------------------------------------------------------------- single
    def _one(self, acct: str, meta: Any, t0: int, span: int,
             as_of: int) -> dict[str, Any]:
        ins = self.financial.incoming(acct, t0, as_of)
        outs = self.financial.outgoing(acct, t0, as_of)
        all_ins = self.financial.incoming(acct, None, as_of)

        in_value = sum(e.amount for e in ins)
        out_value = sum(e.amount for e in outs)
        senders = {e.src for e in ins}
        receivers = {e.dst for e in outs}

        # counterparties seen before this window: novelty needs a prior baseline
        prior = {e.src for e in self.financial.incoming(acct, None, t0)}
        prior |= {e.dst for e in self.financial.outgoing(acct, None, t0)}
        new_cps = (senders | receivers) - prior
        novelty = len(new_cps) / max(1, len(senders | receivers))

        by_sender: dict[str, int] = defaultdict(int)
        for e in ins:
            by_sender[e.src] += e.amount
        by_receiver: dict[str, int] = defaultdict(int)
        for e in outs:
            by_receiver[e.dst] += e.amount

        retentions = self._retentions(ins, outs)
        night = sum(
            e.amount for e in outs
            if 0 <= ((e.ts + 19800) % DAY) // HOUR < 5      # IST offset
        )
        amounts = [e.amount for e in outs]
        round_amounts = sum(1 for a in amounts if a % 100_000 == 0)

        age_days = max(0.0, (as_of - int(meta["opened_epoch"])) / DAY)

        return {
            "as_of_epoch": as_of,
            "account_type": meta["account_type"],
            "merchant_registered": int(meta["merchant_registered"] or 0),
            "account_age_days": round(age_days, 2),
            "in_count": len(ins),
            "out_count": len(outs),
            "in_value_paise": in_value,
            "out_value_paise": out_value,
            "unique_senders": len(senders),
            "unique_receivers": len(receivers),
            "counterparty_entropy_in": round(_entropy(by_sender.values()), 4),
            "counterparty_entropy_out": round(_entropy(by_receiver.values()), 4),
            "new_counterparty_ratio": round(novelty, 4),
            # Of the value received in this window, how much left again. This is
            # bounded at 1.0 by construction: an account that sends more than it
            # received is spending a prior balance, which is ordinary behaviour
            # and not "forwarding 1200% of received value". The unbounded ratio
            # is kept separately because a large excess is its own signal.
            "forward_ratio": round(min(1.0, out_value / in_value), 4) if in_value else 0.0,
            "outflow_inflow_ratio": round(out_value / in_value, 4) if in_value else 0.0,
            "median_retention_s": round(_median(retentions), 1) if retentions else None,
            "p10_retention_s": round(_percentile(retentions, 0.10), 1) if retentions else None,
            "retention_samples": len(retentions),
            "night_value_ratio": round(night / out_value, 4) if out_value else 0.0,
            "burstiness": round(self._burstiness([e.ts for e in outs]), 4),
            "channel_diversity": round(
                _entropy(self._tally(e.channel for e in outs).values()), 4
            ),
            "amount_roundness": round(round_amounts / len(amounts), 4) if amounts else 0.0,
            "max_single_in_paise": max((e.amount for e in ins), default=0),
            "cashout_value_paise": sum(e.amount for e in outs if e.channel == "CASHOUT"),
            "lifetime_in_count": len(all_ins),
            "device_count": self.digital.device_count(acct),
            "ip_count": self.digital.ip_churn(acct),
            "has_telemetry": int(self.digital.has_telemetry(acct)),
            "shared_device_peers": len(self.digital.device_peers(acct)),
            "shared_ip_peers": len(self.digital.ip_peers(acct)),
            **self.digital.intel_counts(acct),
        }

    @staticmethod
    def _tally(items: Iterable[str]) -> dict[str, int]:
        out: dict[str, int] = defaultdict(int)
        for i in items:
            out[i] += 1
        return out

    @staticmethod
    def _retentions(ins: list, outs: list) -> list[float]:
        """Seconds between a credit and the next debit.

        Pairs each inflow with the first subsequent outflow; this is the
        quantity that separates pass-through behaviour from holding funds.
        """
        if not ins or not outs:
            return []
        out_ts = [e.ts for e in outs]
        res: list[float] = []
        import bisect

        for e in ins:
            k = bisect.bisect_right(out_ts, e.ts)
            if k < len(out_ts):
                res.append(float(out_ts[k] - e.ts))
        return res

    @staticmethod
    def _burstiness(timestamps: list[int]) -> float:
        """Fano-style dispersion of inter-arrival times.

        Separates steady legitimate use from episodic operation; 0 is perfectly
        regular, higher values mean activity arrives in bursts.
        """
        if len(timestamps) < 3:
            return 0.0
        ts = sorted(timestamps)
        gaps = [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]
        mean = sum(gaps) / len(gaps)
        if mean <= 0:
            return 0.0
        var = sum((g - mean) ** 2 for g in gaps) / len(gaps)
        return math.sqrt(var) / mean

    # ------------------------------------------------------------- peer z
    def _add_peer_z(self, profiles: dict[str, dict], meta: dict) -> None:
        """Robust z-scores against a peer cohort.

        The cohort is (account type, activity decile). Note that the generator's
        `segment` column is deliberately NOT used: it would be a proxy for the
        label and has no counterpart in a real deployment.
        """
        numeric = [
            "unique_senders", "unique_receivers", "forward_ratio",
            "median_retention_s", "new_counterparty_ratio", "ip_count",
            "device_count", "burstiness", "in_value_paise", "out_value_paise",
            "shared_device_peers", "night_value_ratio",
        ]
        cohorts: dict[tuple, list[str]] = defaultdict(list)
        activity = {a: p["in_count"] + p["out_count"] for a, p in profiles.items()}
        ranked = sorted(activity.items(), key=lambda kv: kv[1])
        decile_of = {
            a: min(9, int(10 * i / max(1, len(ranked)))) for i, (a, _) in enumerate(ranked)
        }
        for acct, p in profiles.items():
            cohorts[(p["account_type"], decile_of[acct])].append(acct)

        for cohort_key, members in cohorts.items():
            for feat in numeric:
                vals = [
                    float(profiles[m][feat]) for m in members
                    if profiles[m].get(feat) is not None
                ]
                if len(vals) < 5:
                    continue
                med = _median(vals)
                mad = _median([abs(v - med) for v in vals])
                for m in members:
                    v = profiles[m].get(feat)
                    if v is None:
                        continue
                    profiles[m][f"{feat}_z"] = round(robust_z(float(v), med, mad), 3)
            for m in members:
                profiles[m]["peer_cohort"] = f"{cohort_key[0]}/d{cohort_key[1]}"

    # ------------------------------------------------------- graph features
    def _add_graph_features(self, profiles: dict[str, dict]) -> None:
        import networkx as nx

        g = self.financial.to_networkx()
        if g.number_of_nodes() == 0:
            return
        pr = nx.pagerank(g, weight="weight", max_iter=60, tol=1e-6)
        und = g.to_undirected()
        core = nx.core_number(und)

        # Betweenness is O(VE) and dominates the whole pipeline if computed
        # exactly. It is approximated by sampling pivots, with the sample size
        # falling as the graph grows: the feature is used as a rank signal, and
        # rank is stable under sampling well before the absolute value is.
        n = g.number_of_nodes()
        if n <= 400:
            k = None
        elif n <= 2000:
            k = 64
        else:
            k = 32
        try:
            btw = nx.betweenness_centrality(g, k=k, weight=None, seed=42)
        except Exception:
            btw = {node: 0.0 for node in g}

        communities = self._communities(und)

        for acct, p in profiles.items():
            p["pagerank"] = round(pr.get(acct, 0.0), 8)
            p["betweenness"] = round(btw.get(acct, 0.0), 8)
            p["k_core"] = int(core.get(acct, 0))
            p["in_degree"] = int(g.in_degree(acct)) if acct in g else 0
            p["out_degree"] = int(g.out_degree(acct)) if acct in g else 0
            cid = communities.get(acct)
            p["community_id"] = cid
            p["community_size"] = (
                sum(1 for v in communities.values() if v == cid) if cid is not None else 0
            )

    @staticmethod
    def _communities(und) -> dict[str, int]:
        """Leiden guarantees well-connected communities; NetworkX ships Louvain,
        which is the same family and adequate at this scale."""
        import networkx as nx

        try:
            parts = nx.community.louvain_communities(und, weight="weight", seed=42)
        except Exception:
            parts = nx.connected_components(und)
        # Community ids are derived from membership, not from the order Louvain
        # happened to return the partitions in. `enumerate` made the id an
        # artefact of list position, so a partition that was found second one
        # run and third the next changed every member's `community_id` without
        # any account's community actually changing. Keying on the lowest member
        # makes the id a property of the community itself, and therefore
        # comparable between runs and between databases.
        out: dict[str, int] = {}
        for i, comm in enumerate(sorted(parts, key=lambda c: min(c) if c else "")):
            for node in comm:
                out[node] = i
        return out

    # ------------------------------------------------------------- persist
    def persist(self, profiles: dict[str, dict], window: str = "24h") -> int:
        rows = []
        now = utc_now()
        for acct, feats in profiles.items():
            leaked = FORBIDDEN_FEATURES & set(feats)
            if leaked:
                raise ValueError(f"label leakage in profile features: {sorted(leaked)}")
            rows.append((acct, window, self.as_of, json.dumps(feats), now))
        self.store.executemany(
            """INSERT OR REPLACE INTO account_profiles
               (account_id, window, as_of_epoch, features, computed_at)
               VALUES (?,?,?,?,?)""",
            rows,
        )
        self.store.conn.commit()
        return len(rows)


def load_profiles(store: Store, window: str = "24h") -> dict[str, dict[str, Any]]:
    as_of = store.scalar(
        "SELECT MAX(as_of_epoch) FROM account_profiles WHERE window=?", (window,)
    )
    if as_of is None:
        return {}
    rows = store.query(
        "SELECT account_id, features FROM account_profiles WHERE window=? AND as_of_epoch=?",
        (window, as_of),
    )
    return {r["account_id"]: json.loads(r["features"]) for r in rows}
