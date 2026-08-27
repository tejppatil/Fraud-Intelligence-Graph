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

from ..db.store import Store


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
    ) -> "FinancialGraph":
        g = cls()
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
            + " ORDER BY ts_epoch"
        )
        for row in store.conn.execute(sql, params):
            e = Edge(row[0], row[1], row[2], int(row[3]), int(row[4]), row[5], row[6])
            g._add(e)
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
        g.add_nodes_from(self.accounts)
        agg: dict[tuple[str, str], list[int]] = {}
        for edges in self.out.values():
            for e in edges:
                agg.setdefault((e.src, e.dst), [0, 0])
                agg[(e.src, e.dst)][0] += e.amount
                agg[(e.src, e.dst)][1] += 1
        scale = 100_000.0   # Rs. 1000 in paise
        for (u, v), (value, count) in agg.items():
            w = 1.0
            if weighted:
                w = math.log1p(value / scale) * (1.0 + math.log1p(count))
            g.add_edge(u, v, weight=max(w, 1e-6), value=value, count=count)
        return g

    def __len__(self) -> int:
        return len(self.accounts)

    def edge_count(self) -> int:
        return len(self.by_txn)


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
    def from_store(cls, store: Store) -> "DigitalGraph":
        d = cls()
        for row in store.conn.execute(
            "SELECT account_id, device_id, ip_id FROM sessions"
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
            "SELECT device_id, fingerprint_hash, population_share FROM devices"
        ):
            d.device_meta[row[0]] = {
                "fingerprint_hash": row[1],
                "population_share": float(row[2] or 0.0),
            }
        for row in store.conn.execute(
            "SELECT ip_id, network_type, cgnat_suspected, hosting_p, asn,"
            " fraud_linked, residential_proxy, geo_country FROM ip_addresses"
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
        """Effective fingerprint-rarity cutoff.

        A fixed population share breaks on small populations: with 800 devices a
        perfectly unique fingerprint has share 1/800 = 0.00125 and would fail a
        0.001 threshold, silently discarding every link. The floor keeps the
        cutoff meaningful at any scale while still excluding fingerprints held
        by many devices, which is the collision case the guard exists for.
        """
        n = max(1, len(self.device_meta))
        return max(rarity_max, 2.5 / n)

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
    def from_store(cls, store: Store, **kwargs) -> "FraudGraph":
        return cls(
            financial=FinancialGraph.from_store(store, **kwargs),
            digital=DigitalGraph.from_store(store),
        )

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
