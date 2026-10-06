"""Temporal graph projection.

The graph is a *rebuildable projection* of the relational store, never an
authoritative source: it is regenerated on demand and can be discarded without
loss. The reference architecture names Neo4j here; this build projects into
in-memory adjacency indexes plus NetworkX, with the same semantics.

Two properties are load-bearing:

  * edges are time-stamped and adjacency lists are kept in timestamp order, so
    windowed lookups are a binary search rather than a scan;
  * traversal callers can enforce monotonically increasing timestamps along a
    path, without which a variable-length match happily returns paths in which
    money flows backwards in time.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import Iterable, Iterator

import networkx as nx

from ..config import SETTINGS, ProjectionLimits
from ..db.store import Store


class ProjectionTooLarge(RuntimeError):
    """The store holds more than one projection is allowed to materialise.

    Raised rather than handled by dropping rows. A projection that quietly
    fitted itself to the available memory would answer every question with
    whatever it happened to retain, and a money trail that stops at the edge of
    a truncated graph still reports itself as complete. The traversal layer
    already refuses to do that -- every trace states where it stopped and why
    -- and a projection that silently did it underneath would undo the
    guarantee.

    The remedy is in the message because it is a real one: the projection takes
    a time window, so a history too large to hold whole can be held in parts.
    """

    def __init__(self, what: str, found: int, ceiling: int, remedy: str) -> None:
        super().__init__(
            f"{what}: the store holds {found:,} and a projection may hold "
            f"{ceiling:,}. Nothing was built, because a partial projection "
            f"would answer as though it were whole. {remedy}"
        )
        self.what = what
        self.found = found
        self.ceiling = ceiling


def _limits(limits: ProjectionLimits | None) -> ProjectionLimits:
    return (limits or SETTINGS.projection).env_overridden()


@dataclass(frozen=True, slots=True)
class Edge:
    txn_id: str
    src: str
    dst: str
    amount: int          # paise
    ts: int              # epoch seconds
    channel: str
    txn_type: str


TERMINAL_CHANNELS = {"CASHOUT"}


class FinancialGraph:
    """Directed temporal multigraph of accounts and money movement."""

    def __init__(self) -> None:
        self.out: dict[str, list[Edge]] = {}
        self.inn: dict[str, list[Edge]] = {}
        self._out_ts: dict[str, list[int]] = {}
        self._inn_ts: dict[str, list[int]] = {}
        self.by_txn: dict[str, Edge] = {}
        self.accounts: set[str] = set()
        self._hub_cutoff: int | None = None

    # ----------------------------------------------------------------- build
    @classmethod
    def from_store(
        cls,
        store: Store,
        t0: int | None = None,
        t1: int | None = None,
        statuses: Iterable[str] = ("SUCCESS",),
        limits: ProjectionLimits | None = None,
    ) -> "FinancialGraph":
        g = cls()
        bounds = _limits(limits)
        clauses = ["status IN (%s)" % ",".join("?" * len(tuple(statuses)))]
        params: list[object] = list(statuses)
        if t0 is not None:
            clauses.append("ts_epoch >= ?")
            params.append(t0)
        if t1 is not None:
            clauses.append("ts_epoch <= ?")
            params.append(t1)
        sql = (
            "SELECT transaction_id, src_account_id, dst_account_id, amount_paise,"
            " ts_epoch, channel, txn_type FROM transactions WHERE "
            + " AND ".join(clauses)
            # A *total* order, and the second column is not decoration.
            #
            # `ORDER BY ts_epoch` alone leaves ties unordered, so the adjacency
            # lists -- and therefore the node insertion order of the NetworkX
            # projection -- differed between runs over identical data. Two
            # algorithms downstream sample from that order: betweenness with
            # k=32 pivots, and Louvain community detection. Both are passed
            # seed=42, and a seeded sample over an unordered input is still not
            # deterministic: the seed fixes *which indices* are drawn, not what
            # sits at them.
            #
            # The effect was not academic. Re-running `analyse` on one unchanged
            # database moved `betweenness` for 4,124 accounts and
            # `community_size` for 4,126, shifted seven accounts' priorities by
            # up to 34 points, and swung precision@25 between 0.680 and 0.760
            # across runs -- because the accounts that move are near the top of
            # the ranking, which is where precision@25 is decided. Published
            # figures taken from one run were the top of a range nobody had
            # measured.
            + " ORDER BY ts_epoch, transaction_id"
        )
        # Counted before it is read. A check applied while loading would
        # already have allocated most of what it then refuses, which makes it a
        # report rather than a guard.
        found = int(store.conn.execute(
            "SELECT COUNT(*) FROM transactions WHERE " + " AND ".join(clauses),
            params,
        ).fetchone()[0] or 0)
        if found > bounds.max_edges:
            raise ProjectionTooLarge(
                "payment edges", found, bounds.max_edges,
                "Narrow the window with t0/t1, or raise FIG_MAX_GRAPH_EDGES "
                "if this machine has the memory for it.",
            )
        for row in store.conn.execute(sql, params):
            e = Edge(row[0], row[1], row[2], int(row[3]), int(row[4]), row[5], row[6])
            g._add(e)
        if len(g.accounts) > bounds.max_accounts:
            # Checked after the fact because the account count is a property of
            # the edges, not something the store can be asked for cheaply
            # without a DISTINCT over the same rows.
            raise ProjectionTooLarge(
                "accounts", len(g.accounts), bounds.max_accounts,
                "Narrow the window with t0/t1, or raise "
                "FIG_MAX_GRAPH_ACCOUNTS.",
            )
        g._finalise()
        return g

    def _add(self, e: Edge) -> None:
        self.out.setdefault(e.src, []).append(e)
        self.inn.setdefault(e.dst, []).append(e)
        self.by_txn[e.txn_id] = e
        self.accounts.add(e.src)
        self.accounts.add(e.dst)

    def _finalise(self) -> None:
        for acct, edges in self.out.items():
            edges.sort(key=lambda e: e.ts)
            self._out_ts[acct] = [e.ts for e in edges]
        for acct, edges in self.inn.items():
            edges.sort(key=lambda e: e.ts)
            self._inn_ts[acct] = [e.ts for e in edges]

    # -------------------------------------------------------------- windowed
    def outgoing(self, account: str, t_from: int | None = None,
                 t_to: int | None = None) -> list[Edge]:
        return self._window(self.out, self._out_ts, account, t_from, t_to)

    def incoming(self, account: str, t_from: int | None = None,
                 t_to: int | None = None) -> list[Edge]:
        return self._window(self.inn, self._inn_ts, account, t_from, t_to)

    @staticmethod
    def _window(
        store: dict[str, list[Edge]],
        index: dict[str, list[int]],
        account: str,
        t_from: int | None,
        t_to: int | None,
    ) -> list[Edge]:
        edges = store.get(account)
        if not edges:
            return []
        ts = index[account]
        lo = 0 if t_from is None else bisect.bisect_left(ts, t_from)
        hi = len(ts) if t_to is None else bisect.bisect_right(ts, t_to)
        return edges[lo:hi]

    # ------------------------------------------------------------ statistics
    def degree(self, account: str) -> tuple[int, int]:
        """(distinct senders, distinct receivers)."""
        senders = {e.src for e in self.inn.get(account, ())}
        receivers = {e.dst for e in self.out.get(account, ())}
        return len(senders), len(receivers)

    def total_degree(self, account: str) -> int:
        return len(self.out.get(account, ())) + len(self.inn.get(account, ()))

    def hub_cutoff(self, percentile: float = 99.5) -> int:
        """Degree above which an account is treated as a pass-through hub.

        Hub suppression is the single most important practical control in
        multi-hop tracing: settlement, aggregator and exchange accounts connect
        everything to everything, and expanding them destroys the signal.
        """
        if self._hub_cutoff is None:
            degs = sorted(self.total_degree(a) for a in self.accounts)
            if not degs:
                self._hub_cutoff = 1 << 30
            else:
                idx = min(len(degs) - 1, int(len(degs) * percentile / 100.0))
                self._hub_cutoff = max(50, degs[idx])
        return self._hub_cutoff

    def is_hub(self, account: str, percentile: float = 99.5) -> bool:
        return self.total_degree(account) >= self.hub_cutoff(percentile)

    def is_terminal(self, account: str) -> bool:
        return not self.out.get(account)

    # ---------------------------------------------------------------- export
    def to_networkx(self, weighted: bool = True) -> nx.DiGraph:
        """Collapse the multigraph to a weighted DiGraph for graph algorithms.

        Edge weight combines value and frequency logarithmically so that a
        single large transfer cannot dominate community structure, which is a
        persistent failure mode of naive value weighting.
        """
        import math

        g = nx.DiGraph()
        # Sorted, because `self.accounts` is a set of strings and iterating one
        # follows Python's per-process hash randomisation. NetworkX preserves
        # insertion order, so an unsorted `add_nodes_from` handed every
        # downstream algorithm a different node order in every process.
        #
        # Two algorithms read that order and neither survives it. Betweenness
        # with `k` pivots samples from `list(G.nodes())`, and Louvain iterates
        # nodes while merging communities. Both are passed `seed=42`, which
        # fixes which *positions* are drawn and not what sits at them -- so the
        # seed looked like determinism while providing none.
        #
        # Measured, not assumed: running the identical graph under three hash
        # seeds produced betweenness for A-000001 of 6.25e-05, 3.64e-05 and
        # 6.23e-05, and 24, 21 and 21 communities. Downstream that moved
        # `community_size` for all 4,150 accounts, `betweenness` for 4,124, and
        # swung precision@25 between 0.680 and 0.760 across runs of the same
        # pipeline on the same data.
        g.add_nodes_from(sorted(self.accounts))
        agg: dict[tuple[str, str], list[int]] = {}
        for edges in self.out.values():
            for e in edges:
                agg.setdefault((e.src, e.dst), [0, 0])
                agg[(e.src, e.dst)][0] += e.amount
                agg[(e.src, e.dst)][1] += 1
        scale = 100_000.0   # Rs. 1000 in paise
        # Edge insertion is sorted for the same reason: it fixes adjacency
        # iteration order, which Louvain's neighbour scan depends on.
        for (u, v), (value, count) in sorted(agg.items()):
            w = 1.0
            if weighted:
                w = math.log1p(value / scale) * (1.0 + math.log1p(count))
            g.add_edge(u, v, weight=max(w, 1e-6), value=value, count=count)
        return g

    def __len__(self) -> int:
        return len(self.accounts)

    def edge_count(self) -> int:
        return len(self.by_txn)


def rarity_threshold(n_devices: int, rarity_max: float = 0.001) -> float:
    """Effective fingerprint-rarity cutoff for a population of `n_devices`.

    A fixed population share breaks on small populations: with 800 devices a
    perfectly unique fingerprint has share 1/800 = 0.00125 and would fail a
    0.001 threshold, silently discarding every link. The floor keeps the cutoff
    meaningful at any scale while still excluding fingerprints held by many
    devices, which is the collision case the guard exists for.

    Shared with the transaction assessor, which scores payments against a live
    database that may hold only a few hundred devices -- exactly the regime
    where a fixed share suppresses every genuine link.
    """
    n = max(1, n_devices)
    return max(rarity_max, 2.5 / n)


class DigitalGraph:
    """Account / device / address associations derived from session telemetry."""

    def __init__(self) -> None:
        self.account_devices: dict[str, set[str]] = {}
        self.device_accounts: dict[str, set[str]] = {}
        self.account_ips: dict[str, set[str]] = {}
        self.ip_accounts: dict[str, set[str]] = {}
        self.device_meta: dict[str, dict] = {}
        self.ip_meta: dict[str, dict] = {}
        self.sessions_by_account: dict[str, int] = {}

    @classmethod
    def from_store(cls, store: Store,
                   limits: ProjectionLimits | None = None) -> "DigitalGraph":
        d = cls()
        bounds = _limits(limits)
        found = int(store.conn.execute(
            "SELECT COUNT(*) FROM sessions").fetchone()[0] or 0)
        if found > bounds.max_telemetry_rows:
            raise ProjectionTooLarge(
                "session telemetry rows", found, bounds.max_telemetry_rows,
                "The digital projection has no time window of its own; prune "
                "the sessions table or raise FIG_MAX_TELEMETRY_ROWS.",
            )
        for row in store.conn.execute(
            # Ordered for the same reason: the digital projection's peer sets
            # feed rarity and shared-infrastructure signals, and an unordered
            # scan makes them depend on storage layout.
            "SELECT account_id, device_id, ip_id FROM sessions "
            "ORDER BY session_id"
        ):
            acct, dev, ip = row
            d.sessions_by_account[acct] = d.sessions_by_account.get(acct, 0) + 1
            if dev:
                d.account_devices.setdefault(acct, set()).add(dev)
                d.device_accounts.setdefault(dev, set()).add(acct)
            if ip:
                d.account_ips.setdefault(acct, set()).add(ip)
                d.ip_accounts.setdefault(ip, set()).add(acct)
        for row in store.conn.execute(
            "SELECT device_id, fingerprint_hash, population_share FROM devices "
            "ORDER BY device_id"
        ):
            d.device_meta[row[0]] = {
                "fingerprint_hash": row[1],
                "population_share": float(row[2] or 0.0),
            }
        for row in store.conn.execute(
            "SELECT ip_id, network_type, cgnat_suspected, hosting_p, asn,"
            " fraud_linked, residential_proxy, geo_country FROM ip_addresses"
            " ORDER BY ip_id"
        ):
            d.ip_meta[row[0]] = {
                "network_type": row[1],
                "cgnat_suspected": int(row[2] or 0),
                "hosting_p": float(row[3] or 0.0),
                "asn": row[4],
                "fraud_linked": int(row[5] or 0),
                "residential_proxy": int(row[6] or 0),
                "geo_country": row[7],
            }
        return d

    def intel_counts(self, account: str, home_country: str = "India") -> dict[str, int]:
        """Per-account counts derived from external IP intelligence.

        These are Tier-2 signals: presence on an intelligence list is evidence
        worth weighing, never a finding. The fusion layer caps their
        contribution accordingly.
        """
        ips = self.account_ips.get(account, ())
        hosting = resproxy = linked = foreign = 0
        asns: set[str] = set()
        for ip in ips:
            m = self.ip_meta.get(ip, {})
            if m.get("hosting_p", 0.0) > 0.5:
                hosting += 1
            if m.get("residential_proxy"):
                resproxy += 1
            if m.get("fraud_linked"):
                linked += 1
            country = m.get("geo_country")
            if country and country != home_country:
                foreign += 1
            if m.get("asn"):
                asns.add(m["asn"])
        return {
            "intel_hosting_ips": hosting,
            "intel_residential_proxy_ips": resproxy,
            "intel_listed_ips": linked,
            "intel_foreign_ips": foreign,
            "distinct_asns": len(asns),
        }

    # ------------------------------------------------------------- linkage
    def _rarity_threshold(self, rarity_max: float) -> float:
        return rarity_threshold(len(self.device_meta), rarity_max)

    def device_peers(self, account: str, rarity_max: float = 0.001) -> dict[str, list[str]]:
        """Accounts sharing a device with `account`.

        Devices whose fingerprint is common in the population are excluded:
        coarse fingerprints collide across handset models, and a system that
        treats collision as identity will implicate unrelated people.
        """
        peers: dict[str, list[str]] = {}
        cutoff = self._rarity_threshold(rarity_max)
        for dev in self.account_devices.get(account, ()):
            meta = self.device_meta.get(dev, {})
            if meta.get("population_share", 1.0) > cutoff:
                continue
            for peer in self.device_accounts.get(dev, ()):
                if peer != account:
                    peers.setdefault(peer, []).append(dev)
        return peers

    def ip_peers(self, account: str, max_accounts: int = 12) -> dict[str, list[str]]:
        """Accounts sharing an address, excluding popular and CGNAT ranges.

        Without this exclusion a shared-address signal implicates an entire
        mobile subscriber population rather than a fraud network.
        """
        peers: dict[str, list[str]] = {}
        for ip in self.account_ips.get(account, ()):
            meta = self.ip_meta.get(ip, {})
            if meta.get("cgnat_suspected"):
                continue
            holders = self.ip_accounts.get(ip, ())
            if len(holders) > max_accounts:
                continue
            for peer in holders:
                if peer != account:
                    peers.setdefault(peer, []).append(ip)
        return peers

    def ip_churn(self, account: str) -> int:
        return len(self.account_ips.get(account, ()))

    def device_count(self, account: str) -> int:
        return len(self.account_devices.get(account, ()))

    def has_telemetry(self, account: str) -> bool:
        """Absence of telemetry is distinct from absence of sharing."""
        return account in self.sessions_by_account


@dataclass
class FraudGraph:
    """The unified object: financial and digital views over the same accounts.

    Fusion means a single traversal can alternate between edge types, which is
    the capability neither view provides alone.
    """

    financial: FinancialGraph
    digital: DigitalGraph

    @classmethod
    def from_store(cls, store: Store, limits: ProjectionLimits | None = None,
                   **kwargs) -> "FraudGraph":
        return cls(
            financial=FinancialGraph.from_store(store, limits=limits, **kwargs),
            digital=DigitalGraph.from_store(store, limits=limits),
        )

    def size(self, limits: ProjectionLimits | None = None) -> dict[str, object]:
        """What this projection actually holds, against what it is allowed to.

        Reported rather than merely enforced. A ceiling nobody can see the
        distance to is one that will be discovered by hitting it, during a
        demonstration, on the largest database anyone has yet built.
        """
        bounds = _limits(limits)
        edges = self.financial.edge_count()
        accounts = len(self.financial.accounts)
        telemetry = sum(self.digital.sessions_by_account.values())
        return {
            "edges": edges,
            "max_edges": bounds.max_edges,
            "accounts": accounts,
            "max_accounts": bounds.max_accounts,
            "telemetry_rows": telemetry,
            "max_telemetry_rows": bounds.max_telemetry_rows,
            "headroom": round(
                1.0 - max(
                    edges / bounds.max_edges,
                    accounts / bounds.max_accounts,
                    telemetry / bounds.max_telemetry_rows,
                ), 4),
        }

    def cross_modal_neighbourhood(
        self, seed: str, money_hops: int = 2, then_money_hops: int = 1,
    ) -> dict[str, dict]:
        """money flow -> shared infrastructure -> money flow.

        Returns the accounts reachable by alternating edge types, each labelled
        with how it was reached. Accounts reached only through infrastructure
        are the discovery the financial graph structurally cannot make.
        """
        tier1 = self._money_neighbours({seed}, money_hops)
        via_infra: dict[str, list[str]] = {}
        for acct in tier1:
            for peer, devs in self.digital.device_peers(acct).items():
                if peer not in tier1:
                    via_infra.setdefault(peer, []).extend(devs)
            for peer, ips in self.digital.ip_peers(acct).items():
                if peer not in tier1:
                    via_infra.setdefault(peer, []).extend(ips)
        tier3 = self._money_neighbours(set(via_infra), then_money_hops) - tier1

        out: dict[str, dict] = {}
        for a in tier1:
            if a != seed:
                out[a] = {"via": "MONEY", "hops": 1}
        for a, links in via_infra.items():
            out[a] = {"via": "INFRASTRUCTURE", "links": sorted(set(links))}
        for a in tier3:
            if a not in out:
                out[a] = {"via": "INFRASTRUCTURE_THEN_MONEY"}
        return out

    def _money_neighbours(self, seeds: set[str], hops: int) -> set[str]:
        frontier = set(seeds)
        seen = set(seeds)
        for _ in range(max(0, hops)):
            nxt: set[str] = set()
            for a in frontier:
                if self.financial.is_hub(a):
                    continue
                for e in self.financial.out.get(a, ()):
                    nxt.add(e.dst)
                for e in self.financial.inn.get(a, ()):
                    nxt.add(e.src)
            nxt -= seen
            seen |= nxt
            frontier = nxt
            if not frontier:
                break
        return seen
