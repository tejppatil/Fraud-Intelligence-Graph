"""Money trail engine.

Answers the two questions an investigator asks first: where did the money go,
and where did it come from.

Three things distinguish this from a naive graph walk:

  * **Attribution is explicit.** When an account holds both suspect and
    pre-existing funds, no ledger fact says how much of an outflow is the
    suspect money. Three policies are offered and every result records which
    one produced it. A trace without a stated policy is meaningless.
  * **Traversal is bounded and says so.** Branching caps, materiality floors,
    time windows and hub suppression keep multi-hop traversal tractable, and
    the result carries completeness metadata stating where the walk stopped and
    why. A tool that silently truncates its own results produces false
    confidence.
  * **Causality is enforced.** An outflow can only carry an inflow that
    preceded it.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

from ..config import TraceConfig
from ..db.store import epoch_to_iso
from ..graph.projection import Edge, FinancialGraph

Policy = Literal["FIFO", "PRORATA", "MAXIMAL"]

TERMINAL_CHANNELS = {"CASHOUT"}


@dataclass
class TraceNode:
    account: str
    carried: int              # paise attributed to this node
    t_in: int
    depth: int
    via_txn: str | None
    parent: str | None = None
    retention: int | None = None      # seconds held before forwarding
    fraction: float = 1.0
    terminal_reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "account": self.account,
            "carried_paise": self.carried,
            "t_in": epoch_to_iso(self.t_in),
            "depth": self.depth,
            "via_txn": self.via_txn,
            "parent": self.parent,
            "retention_seconds": self.retention,
            "fraction_of_parent": round(self.fraction, 4),
            "terminal_reason": self.terminal_reason,
        }


@dataclass
class TraceEdge:
    txn_id: str
    src: str
    dst: str
    amount: int
    carried: int
    ts: int
    channel: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "txn_id": self.txn_id,
            "from": self.src,
            "to": self.dst,
            "amount_paise": self.amount,
            "carried_paise": self.carried,
            "ts": epoch_to_iso(self.ts),
            "channel": self.channel,
        }


@dataclass
class TraceResult:
    trace_id: str
    direction: str
    seed: dict[str, str]
    policy: str
    parameters: dict[str, Any]
    nodes: list[TraceNode] = field(default_factory=list)
    edges: list[TraceEdge] = field(default_factory=list)
    branches_truncated: int = 0
    hubs_suppressed: int = 0

    # ------------------------------------------------------------- summaries
    def summary(self) -> dict[str, Any]:
        leaves = [n for n in self.nodes if n.terminal_reason]
        retentions = [n.retention for n in self.nodes if n.retention is not None]
        retentions.sort()
        seed_amount = self.nodes[0].carried if self.nodes else 0
        cashout = sum(
            e.carried for e in self.edges if e.channel in TERMINAL_CHANNELS
        )
        return {
            "accounts_touched": len({n.account for n in self.nodes}),
            "hops": max((n.depth for n in self.nodes), default=0),
            "seed_amount_paise": seed_amount,
            "total_traced_paise": sum(n.carried for n in leaves),
            "traced_fraction": round(
                sum(n.carried for n in leaves) / seed_amount, 4
            ) if seed_amount else 0.0,
            "median_retention_seconds": (
                retentions[len(retentions) // 2] if retentions else None
            ),
            "terminal_cashout_fraction": round(cashout / seed_amount, 4) if seed_amount else 0.0,
            "terminal_reasons": _tally(n.terminal_reason for n in leaves),
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "direction": self.direction,
            "seed": self.seed,
            "policy": self.policy,
            "parameters": self.parameters,
            "summary": self.summary(),
            "nodes": [n.as_dict() for n in self.nodes],
            "edges": [e.as_dict() for e in self.edges],
            "completeness": {
                "branches_truncated": self.branches_truncated,
                "hubs_suppressed": self.hubs_suppressed,
                "complete": self.branches_truncated == 0 and self.hubs_suppressed == 0,
            },
            "reproducible": True,
        }


def _tally(items) -> dict[str, int]:
    out: dict[str, int] = {}
    for i in items:
        if i:
            out[i] = out.get(i, 0) + 1
    return out


class MoneyTrailEngine:
    def __init__(self, graph: FinancialGraph, cfg: TraceConfig | None = None) -> None:
        self.g = graph
        self.cfg = cfg or TraceConfig()

    # ------------------------------------------------------------- forward
    def trace_forward(
        self,
        seed_txn: str | None = None,
        seed_account: str | None = None,
        seed_time: int | None = None,
        seed_amount: int | None = None,
        max_depth: int | None = None,
        window_hours: int | None = None,
        policy: Policy | None = None,
        min_carry: int | None = None,
        branching_cap: int | None = None,
    ) -> TraceResult:
        """Follow value forward from a transaction or an account."""
        depth_limit = max_depth if max_depth is not None else self.cfg.max_depth
        window = (window_hours if window_hours is not None else self.cfg.window_hours) * 3600
        pol: Policy = policy or self.cfg.policy       # type: ignore[assignment]
        floor = min_carry if min_carry is not None else self.cfg.min_carry_paise
        cap = branching_cap if branching_cap is not None else self.cfg.branching_cap

        if seed_txn:
            e = self.g.by_txn.get(seed_txn)
            if e is None:
                raise KeyError(f"unknown transaction {seed_txn}")
            root = TraceNode(e.dst, e.amount, e.ts, 0, e.txn_id)
            seed = {"type": "transaction", "id": seed_txn}
            origin_ts = e.ts
        elif seed_account:
            if seed_time is None:
                ins = self.g.incoming(seed_account)
                if not ins:
                    raise KeyError(f"account {seed_account} has no inflows to trace")
                seed_time = ins[-1].ts
                seed_amount = seed_amount or ins[-1].amount
            root = TraceNode(seed_account, seed_amount or 0, seed_time, 0, None)
            seed = {"type": "account", "id": seed_account}
            origin_ts = seed_time
        else:
            raise ValueError("provide seed_txn or seed_account")

        result = TraceResult(
            trace_id=f"TR-{uuid.uuid4().hex[:12]}",
            direction="FORWARD",
            seed=seed,
            policy=pol,
            parameters={
                "max_depth": depth_limit,
                "window_hours": window // 3600,
                "min_carry_paise": floor,
                "branching_cap": cap,
            },
        )
        result.nodes.append(root)
        horizon = origin_ts + window
        frontier: list[TraceNode] = [root]
        visited_edges: set[str] = set()
        on_path: dict[str, int] = {root.account: 0}

        while frontier:
            node = frontier.pop(0)

            if node.depth >= depth_limit:
                node.terminal_reason = "DEPTH_LIMIT"
                continue
            if node.carried < floor:
                node.terminal_reason = "DUST"
                continue
            if self.g.is_hub(node.account, self.cfg.hub_degree_percentile) and node.depth > 0:
                node.terminal_reason = "HUB_SUPPRESSED"
                result.hubs_suppressed += 1
                continue

            outs = [
                e for e in self.g.outgoing(node.account, node.t_in, horizon)
                if e.txn_id not in visited_edges
            ]
            if not outs:
                node.terminal_reason = "NO_ONWARD_FLOW"
                continue

            # branching cap keeps traversal tractable; expansion is by value
            outs.sort(key=lambda e: (-e.amount, e.ts))
            if len(outs) > cap:
                result.branches_truncated += len(outs) - cap
                outs = outs[:cap]
            outs.sort(key=lambda e: e.ts)     # FIFO consumes in time order

            remaining = node.carried
            balance_out = sum(e.amount for e in outs) or 1
            produced = False

            for e in outs:
                if pol == "FIFO":
                    if remaining <= 0:
                        break
                    carried = min(e.amount, remaining)
                    remaining -= carried
                elif pol == "PRORATA":
                    carried = int(e.amount * (node.carried / balance_out))
                else:  # MAXIMAL: deliberately over-inclusive, for scoping only
                    carried = min(e.amount, node.carried)

                if carried < floor:
                    continue
                visited_edges.add(e.txn_id)
                produced = True
                result.edges.append(
                    TraceEdge(e.txn_id, e.src, e.dst, e.amount, carried, e.ts, e.channel)
                )

                if e.channel in TERMINAL_CHANNELS:
                    leaf = TraceNode(
                        e.dst, carried, e.ts, node.depth + 1, e.txn_id, node.account,
                        retention=e.ts - node.t_in,
                        fraction=carried / max(1, node.carried),
                        terminal_reason="CASHOUT",
                    )
                    result.nodes.append(leaf)
                    continue

                if e.dst in on_path and on_path[e.dst] <= node.depth:
                    cyc = TraceNode(
                        e.dst, carried, e.ts, node.depth + 1, e.txn_id, node.account,
                        retention=e.ts - node.t_in,
                        fraction=carried / max(1, node.carried),
                        terminal_reason="CYCLE",
                    )
                    result.nodes.append(cyc)
                    continue

                child = TraceNode(
                    e.dst, carried, e.ts, node.depth + 1, e.txn_id, node.account,
                    retention=e.ts - node.t_in,
                    fraction=carried / max(1, node.carried),
                )
                on_path.setdefault(e.dst, child.depth)
                result.nodes.append(child)
                frontier.append(child)

            if not produced:
                node.terminal_reason = "DUST"

        return result

    # ------------------------------------------------------------ backward
    def trace_backward(
        self,
        account: str,
        at_time: int | None = None,
        max_depth: int | None = None,
        window_hours: int | None = None,
        min_amount: int | None = None,
    ) -> TraceResult:
        """Find the accounts that funded `account`.

        Along any path the maximum value that can have travelled the whole way
        is bounded by the smallest edge on that path. Reporting this bottleneck
        rather than a path sum avoids the systematic overstatement that naive
        backward tracing produces.
        """
        depth_limit = max_depth if max_depth is not None else self.cfg.max_depth
        window = (window_hours if window_hours is not None else self.cfg.window_hours) * 3600
        floor = min_amount if min_amount is not None else self.cfg.min_carry_paise
        t_end = at_time if at_time is not None else max(
            (e.ts for e in self.g.incoming(account)), default=0
        )
        t_start = t_end - window

        result = TraceResult(
            trace_id=f"TR-{uuid.uuid4().hex[:12]}",
            direction="BACKWARD",
            seed={"type": "account", "id": account},
            policy="BOTTLENECK",
            parameters={
                "max_depth": depth_limit,
                "window_hours": window // 3600,
                "min_amount_paise": floor,
            },
        )
        root = TraceNode(account, 0, t_end, 0, None)
        result.nodes.append(root)

        frontier: list[tuple[TraceNode, int]] = [(root, 1 << 62)]
        visited_edges: set[str] = set()
        seen: set[str] = {account}

        while frontier:
            node, bottleneck = frontier.pop(0)
            if node.depth >= depth_limit:
                node.terminal_reason = "DEPTH_LIMIT"
                continue
            if self.g.is_hub(node.account, self.cfg.hub_degree_percentile) and node.depth > 0:
                node.terminal_reason = "HUB_SUPPRESSED"
                result.hubs_suppressed += 1
                continue

            ins = [
                e for e in self.g.incoming(node.account, t_start, node.t_in)
                if e.txn_id not in visited_edges and e.amount >= floor
            ]
            if not ins:
                node.terminal_reason = "NO_UPSTREAM_SOURCE"
                continue

            ins.sort(key=lambda e: -e.amount)
            if len(ins) > self.cfg.branching_cap:
                result.branches_truncated += len(ins) - self.cfg.branching_cap
                ins = ins[: self.cfg.branching_cap]

            for e in ins:
                visited_edges.add(e.txn_id)
                new_bottleneck = min(bottleneck, e.amount)
                result.edges.append(
                    TraceEdge(e.txn_id, e.src, e.dst, e.amount, new_bottleneck, e.ts, e.channel)
                )
                if e.src in seen:
                    continue
                seen.add(e.src)
                parent = TraceNode(
                    e.src, new_bottleneck, e.ts, node.depth + 1, e.txn_id, node.account,
                    retention=node.t_in - e.ts,
                )
                result.nodes.append(parent)
                frontier.append((parent, new_bottleneck))

        return result

    # -------------------------------------------------------- bidirectional
    def trace_bidirectional(
        self,
        seed_txn: str,
        max_depth: int | None = None,
        window_hours: int | None = None,
        policy: Policy | None = None,
    ) -> dict[str, Any]:
        """From one reported payment, recover co-victims upstream and
        dispersion downstream: the bow-tie of a collection operation.

        The backward arm is centred on the seed rather than bounded by it:
        co-victims who paid *after* the reported payment are exactly as
        relevant as those who paid before, and bounding at the seed time is a
        common way to miss most of them.
        """
        e = self.g.by_txn.get(seed_txn)
        if e is None:
            raise KeyError(f"unknown transaction {seed_txn}")
        window = window_hours if window_hours is not None else self.cfg.window_hours
        fwd = self.trace_forward(
            seed_txn=seed_txn, max_depth=max_depth, window_hours=window, policy=policy
        )
        back = self.trace_backward(
            e.dst,
            at_time=e.ts + window * 3600,
            max_depth=max_depth,
            window_hours=window * 2,
        )
        upstream = {n.account for n in back.nodes if n.depth == 1}
        return {
            "seed": seed_txn,
            "collection_account": e.dst,
            "co_payers": sorted(upstream - {e.src}),
            "co_payer_count": len(upstream - {e.src}),
            "forward": fwd.as_dict(),
            "backward": back.as_dict(),
        }
