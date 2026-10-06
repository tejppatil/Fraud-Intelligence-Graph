"""Mule chains: settled money followed backwards through several accounts.

The pass-through check in `fig.risk.transaction` asks one question about one
account: did this money just arrive? A mule operation is a *sequence* of those,
usually across several phones held by the same handful of people, and the
payment that completes the third hop is the first point at which the pattern
exists at all. This module finds it.

Starting from the account about to pay, it walks inbound payments backwards,
following a hop only when

  * it **settled** -- a held or declined payment is money that did not move,
    and a chain built through one would describe something that never happened;
  * it falls inside the window, measured from the payment being assessed;
  * the money sent on is at least `min_ratio` of the money that arrived, so
    an account that received a salary and paid a small bill is not a hop.

The longest path found is the chain. Each hop carries the phone it was sent
from and how the account came to be on that phone, because "three accounts,
two phones, one of them added to a handset yesterday" is what an investigator
needs to read, and a list of account ids is not.

Nothing here decides anything. The walk returns a description; the assessor
weighs it.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from ..config import ChainConfig
from ..db.store import Store


@dataclass
class Hop:
    transaction_id: str | None      # None for the payment being assessed
    src: str
    dst: str
    amount_paise: int
    ts_epoch: int
    device_id: str | None = None
    method: str | None = None       # REGISTERED | ADDED | None (no app session)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Chain:
    hops: list[Hop] = field(default_factory=list)
    truncated: bool = False

    @property
    def length(self) -> int:
        return len(self.hops)

    @property
    def accounts(self) -> list[str]:
        if not self.hops:
            return []
        return [self.hops[0].src] + [h.dst for h in self.hops]

    @property
    def total_paise(self) -> int:
        return sum(h.amount_paise for h in self.hops)

    @property
    def added_hops(self) -> int:
        return sum(1 for h in self.hops if h.method == "ADDED")

    @property
    def shared_phone(self) -> bool:
        """One handset sent two or more hops from different accounts."""
        senders: dict[str, set[str]] = {}
        for h in self.hops:
            if h.device_id:
                senders.setdefault(h.device_id, set()).add(h.src)
        return any(len(v) > 1 for v in senders.values())

    def as_dict(self) -> dict[str, Any]:
        return {
            "length": self.length,
            "accounts": self.accounts,
            "total_paise": self.total_paise,
            "first_epoch": self.hops[0].ts_epoch if self.hops else None,
            "last_epoch": self.hops[-1].ts_epoch if self.hops else None,
            "added_hops": self.added_hops,
            "shared_phone": self.shared_phone,
            "truncated": self.truncated,
            "hops": [h.as_dict() for h in self.hops],
        }


def _sender_device(store: Store, transaction_id: str,
                   src: str) -> tuple[str | None, str | None]:
    """The phone a settled payment was sent from, and how the account got there."""
    row = store.one(
        "SELECT s.device_id FROM txn_assessments a "
        "JOIN sessions s ON s.session_id = a.session_id "
        "WHERE a.transaction_id=? ORDER BY a.rowid DESC LIMIT 1",
        (transaction_id,),
    )
    if row is None or not row["device_id"]:
        return None, None
    return row["device_id"], binding_method(store, row["device_id"], src)


def binding_method(store: Store, device_id: str | None, account_id: str) -> str | None:
    if not device_id:
        return None
    return store.scalar(
        "SELECT method FROM app_device_bindings WHERE device_id=? AND account_id=?",
        (device_id, account_id),
    )


def walk(store: Store, candidate: Hop, cfg: ChainConfig) -> Chain:
    """The longest chain of settled hops ending in `candidate`.

    Returns a chain of length 1 (just the candidate) when nothing qualifies.
    """
    earliest = candidate.ts_epoch - cfg.window_seconds
    truncated = False

    def inbound(account: str, out_amount: int, before: int) -> list[Any]:
        return store.query(
            "SELECT transaction_id, src_account_id, amount_paise, ts_epoch "
            "FROM transactions WHERE dst_account_id=? AND status='SUCCESS' "
            "AND ts_epoch BETWEEN ? AND ? AND amount_paise <= ? "
            "ORDER BY ts_epoch DESC LIMIT ?",
            (account, earliest, before,
             int(out_amount / cfg.min_ratio) if cfg.min_ratio > 0 else 10**15,
             cfg.max_fanout + 1),
        )

    def longest(account: str, out_amount: int, before: int,
                seen: frozenset[str], depth: int) -> list[Hop]:
        nonlocal truncated
        if depth >= cfg.max_depth:
            truncated = True
            return []
        rows = inbound(account, out_amount, before)
        if len(rows) > cfg.max_fanout:
            truncated = True
            rows = rows[:cfg.max_fanout]
        best: list[Hop] = []
        for r in rows:
            sender = r["src_account_id"]
            if sender in seen:
                continue          # a cycle is not a longer chain
            upstream = longest(sender, int(r["amount_paise"]), int(r["ts_epoch"]),
                               seen | {sender}, depth + 1)
            device, method = _sender_device(store, r["transaction_id"], sender)
            path = upstream + [Hop(r["transaction_id"], sender, account,
                                   int(r["amount_paise"]), int(r["ts_epoch"]),
                                   device, method)]
            if len(path) > len(best):
                best = path
        return best

    upstream = longest(candidate.src, candidate.amount_paise, candidate.ts_epoch,
                       frozenset({candidate.src, candidate.dst}), 1)
    return Chain(hops=upstream + [candidate], truncated=truncated)
