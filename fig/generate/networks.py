"""Fraud network templates and adversarial sophistication levels.

Each template builds a set of accounts with assigned roles and emits the
transactions that move value through them. Victim payments are drawn from the
benign population, so a fraud network is grafted onto ordinary activity rather
than existing in isolation.

Sophistication controls how hard the network is to detect:

    L0 NAIVE      round amounts, instant forwarding, one device, one address
    L1 BASIC      jittered amounts and retention, a few shared devices
    L2 MODERATE   retention past common thresholds, degree capped, per-account IPs
    L3 ADVANCED   one device per account, proxy pool, cover traffic, staged timing
    L4 ADAPTIVE   L3 plus parameters tuned against published detector thresholds
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Callable

from .segments import rupees

MINUTE = 60
HOUR = 3600
DAY = 86400

ROLES = ("COLLECTION", "LAYERING", "DISTRIBUTION", "CASHOUT")


@dataclass(frozen=True)
class Sophistication:
    name: str
    # seconds of fund retention before forwarding (min, max)
    retention: tuple[int, int]
    # fraction of received value forwarded onward
    forward_ratio: tuple[float, float]
    # how many accounts share one device (1 = one device per account)
    accounts_per_device: int
    # probability an account gets its own IP rather than the shared pool
    own_ip_prob: float
    # cover transactions per account per day, mimicking ordinary activity
    cover_txns: float
    # amounts rounded to this many rupees (1 = no rounding artefact)
    round_to: int
    # maximum counterparties a collection account will accept per day
    fan_cap: int


LEVELS: dict[str, Sophistication] = {
    "L0": Sophistication("L0", (5, 90), (0.96, 0.99), 99, 0.00, 0.0, 1000, 999),
    "L1": Sophistication("L1", (60, 900), (0.90, 0.97), 8, 0.10, 0.3, 100, 999),
    "L2": Sophistication("L2", (600, 3600), (0.85, 0.95), 4, 0.55, 1.2, 10, 18),
    "L3": Sophistication("L3", (3600, 21600), (0.75, 0.92), 1, 0.95, 3.0, 1, 12),
    "L4": Sophistication("L4", (7200, 43200), (0.70, 0.88), 1, 1.00, 4.5, 1, 9),
}

#: Adversarial levels for the robustness population.
#:
#: Each value moves for a stated reason, and every reason is a rule the
#: `scripts/rule_coupling.py` map showed depends on that dial. The point is not
#: to add noise -- it is to evaluate the detector at parameter values other than
#: the ones its rules were written against.
#:
#:   retention up           RULE-001 and RULE-002 key on short retention
#:                          (`p10_retention_s`). Real layering is not always
#:                          fast; a day of dwell is still layering.
#:   forward_ratio down     RULE-001, RULE-002, RULE-006 and RULE-014 key on
#:                          near-total forwarding. A mule that keeps a third
#:                          looks less like a pass-through and is still a mule.
#:   cover_txns up          RULE-014 keys on thin history. More ordinary traffic
#:                          makes the mule's profile less distinguishable, which
#:                          is exactly what a competent operator would arrange.
#:   own_ip_prob to 1.0     RULE-008 and RULE-013 key on address sharing.
#:   accounts_per_device 1  RULE-003 and RULE-015 key on device sharing.
#:   round_to 1            removes the rounding artefact entirely.
#:   fan_cap tighter        RULE-001 and RULE-006 key on high fan-in.
HARD_LEVELS: dict[str, Sophistication] = {
    "L0": Sophistication("L0", (600, 7200), (0.80, 0.94), 6, 0.40, 1.5, 100, 40),
    "L1": Sophistication("L1", (3600, 28800), (0.72, 0.90), 3, 0.70, 3.0, 10, 20),
    "L2": Sophistication("L2", (10800, 86400), (0.62, 0.85), 2, 0.90, 5.0, 1, 12),
    "L3": Sophistication("L3", (43200, 259200), (0.55, 0.80), 1, 1.00, 7.5, 1, 8),
    "L4": Sophistication("L4", (86400, 432000), (0.45, 0.75), 1, 1.00, 10.0, 1, 5),
}


@dataclass
class FraudNetwork:
    network_id: str
    template: str
    sophistication: str
    members: dict[str, str]          # account_id -> role
    transactions: list[dict]
    victims: list[str]


class NetworkBuilder:
    """Builds one fraud network and its transactions."""

    def __init__(
        self,
        rng: random.Random,
        network_id: str,
        template: str,
        level: Sophistication,
        new_account: Callable[[str, int], str],
        pick_victim: Callable[[], str],
        pick_external: Callable[[], str],
        t0: int,
        t_end: int,
    ) -> None:
        self.rng = rng
        self.network_id = network_id
        self.template = template
        self.lv = level
        self.new_account = new_account
        self.pick_victim = pick_victim
        self.pick_external = pick_external
        self.t0 = t0
        self.t_end = t_end
        self.members: dict[str, str] = {}
        self.txns: list[dict] = []
        self.victims: list[str] = []
        self._seq = 0

    # ------------------------------------------------------------- utilities
    def _account(self, role: str) -> str:
        """Create a mule account. Age is short: procurement is recent."""
        age_days = self.rng.randint(3, 45)
        opened = self.t0 - age_days * DAY
        acct = self.new_account(role, opened)
        self.members[acct] = role
        return acct

    def _amount(self, base: int) -> int:
        r = self.lv.round_to
        if r > 1:
            return max(rupees(100), rupees(round(base / 100 / r) * r))
        jitter = self.rng.uniform(0.94, 1.06)
        return max(rupees(100), int(base * jitter))

    def _retention(self) -> int:
        lo, hi = self.lv.retention
        return self.rng.randint(lo, hi)

    def _forward(self, amount: int) -> int:
        lo, hi = self.lv.forward_ratio
        return self._amount(int(amount * self.rng.uniform(lo, hi)))

    def _emit(self, src: str, dst: str, amount: int, ts: int,
              channel: str = "UPI", txn_type: str = "P2P",
              leg: str = "LAYER") -> None:
        """Record one transaction, saying which part of the network it is.

        `leg` is the label this builder has always known and never written
        down, and the absence of it made the platform's central claim
        unmeasurable. Every number in the evaluation was about ranking
        *accounts*, because account membership was the only ground truth that
        survived generation -- so the authorisation layer, which rules on
        *payments*, had nothing to be scored against.

        Four legs, and the distinction between them matters:

          COLLECT  a victim's money entering the network. Fraudulent.
          LAYER    movement between members to obscure the trail. Fraudulent.
          CASHOUT  the exit. Fraudulent.
          COVER    ordinary traffic the generator adds to dilute a mule's
                   profile. **Not** fraudulent, and this is the reason a label
                   cannot be inferred from "who sent it": a mule account's
                   grocery payment is a real grocery payment. Treating every
                   transaction touching a member as fraud would inflate the
                   positive class by an order of magnitude and measure nothing.
        """
        if amount <= 0 or ts > self.t_end:
            return
        self._seq += 1
        self.txns.append(
            {
                "src": src,
                "dst": dst,
                "amount_paise": int(amount),
                "ts_epoch": int(ts),
                "channel": channel,
                "txn_type": txn_type,
                "status": "SUCCESS",
                "narration": "",
                "leg": leg,
            }
        )

    def _cover_traffic(self, account: str, start: int) -> None:
        """Ordinary-looking transactions that dilute the account profile."""
        n = int(self.lv.cover_txns * max(1, (self.t_end - start) // DAY))
        for _ in range(n):
            ts = self.rng.randint(start, self.t_end)
            amount = rupees(self.rng.uniform(120, 2_400))
            if self.rng.random() < 0.5:
                self._emit(self.pick_external(), account, amount, ts,
                           leg="COVER")
            else:
                self._emit(account, self.pick_external(), amount, ts,
                           leg="COVER")

    def _collect(self, target: str, n_victims: int, start: int) -> tuple[int, int]:
        """Victims pay into a collection account. Returns (total, last_ts)."""
        n_victims = min(n_victims, self.lv.fan_cap)
        total = 0
        last = start
        for _ in range(n_victims):
            victim = self.pick_victim()
            self.victims.append(victim)
            amount = self._amount(rupees(self.rng.lognormvariate(10.4, 0.8)))
            amount = min(amount, rupees(480_000))
            ts = start + self.rng.randint(0, 6 * HOUR)
            self._emit(victim, target, amount, ts, leg="COLLECT")
            total += amount
            last = max(last, ts)
        return total, last

    def _cashout(self, account: str, amount: int, ts: int) -> None:
        sink = self.pick_external()
        self._emit(account, sink, amount, ts, channel="CASHOUT",
                   txn_type="CASHOUT", leg="CASHOUT")

    # ------------------------------------------------------------- templates
    def build(self) -> FraudNetwork:
        fn = getattr(self, f"_t_{self.template}", None)
        if fn is None:
            raise ValueError(f"unknown template: {self.template}")
        fn()
        for acct in self.members:
            self._cover_traffic(acct, self.t0 - 2 * DAY)
        return FraudNetwork(
            network_id=self.network_id,
            template=self.template,
            sophistication=self.lv.name,
            members=self.members,
            transactions=self.txns,
            victims=self.victims,
        )

    def _t_collection(self) -> None:
        """Many victims into one account, then a single onward transfer."""
        col = self._account("COLLECTION")
        out = self._account("CASHOUT")
        total, last = self._collect(col, self.rng.randint(15, 40), self.t0)
        self._emit(col, out, self._forward(total), last + self._retention())
        self._cashout(out, self._forward(int(total * 0.9)), last + self._retention() * 2)

    def _t_chain(self) -> None:
        """Linear layering chain with short retention at each hop."""
        col = self._account("COLLECTION")
        n_hops = self.rng.randint(3, 6)
        chain = [self._account("LAYERING") for _ in range(n_hops)]
        out = self._account("CASHOUT")
        total, ts = self._collect(col, self.rng.randint(8, 20), self.t0)
        amount, prev = total, col
        for node in chain:
            ts += self._retention()
            amount = self._forward(amount)
            self._emit(prev, node, amount, ts)
            prev = node
        ts += self._retention()
        amount = self._forward(amount)
        self._emit(prev, out, amount, ts)
        self._cashout(out, self._forward(amount), ts + self._retention())

    def _t_split_merge(self) -> None:
        """Value splits across parallel paths that reconverge: classic layering."""
        col = self._account("COLLECTION")
        branches = [self._account("LAYERING") for _ in range(self.rng.randint(3, 5))]
        merge = self._account("LAYERING")
        out = self._account("CASHOUT")
        total, ts = self._collect(col, self.rng.randint(10, 25), self.t0)
        ts += self._retention()
        share = total // len(branches)
        merged = 0
        for b in branches:
            amt = self._forward(share)
            self._emit(col, b, amt, ts + self.rng.randint(0, 300))
            fwd = self._forward(amt)
            self._emit(b, merge, fwd, ts + self._retention() + self.rng.randint(0, 600))
            merged += fwd
        ts += self._retention() * 2
        final = self._forward(merged)
        self._emit(merge, out, final, ts)
        self._cashout(out, self._forward(final), ts + self._retention())

    def _t_fan_out(self) -> None:
        """One account fragments value across many recipients."""
        col = self._account("COLLECTION")
        dist = self._account("DISTRIBUTION")
        n = min(self.rng.randint(12, 30), self.lv.fan_cap * 2)
        leaves = [self._account("CASHOUT") for _ in range(min(n, 8))]
        total, ts = self._collect(col, self.rng.randint(10, 22), self.t0)
        ts += self._retention()
        self._emit(col, dist, self._forward(total), ts)
        pot = self._forward(total)
        ts += self._retention()
        for i in range(n):
            amt = self._amount(int(pot / n * self.rng.uniform(0.6, 1.4)))
            dest = leaves[i % len(leaves)] if i < len(leaves) * 2 else self.pick_external()
            self._emit(dist, dest, amt, ts + self.rng.randint(0, 2 * HOUR))
        for leaf in leaves:
            self._cashout(leaf, self._amount(int(pot / len(leaves) * 0.8)),
                          ts + self.rng.randint(HOUR, 6 * HOUR))

    def _t_smurfing(self) -> None:
        """Value fragmented into many similar sub-threshold amounts."""
        col = self._account("COLLECTION")
        smurfs = [self._account("LAYERING") for _ in range(self.rng.randint(6, 14))]
        out = self._account("CASHOUT")
        total, ts = self._collect(col, self.rng.randint(8, 18), self.t0)
        threshold = rupees(50_000)
        ts += self._retention()
        n_slices = max(4, total // int(threshold * 0.9))
        n_slices = int(min(n_slices, 60))
        slice_amt = int(threshold * self.rng.uniform(0.90, 0.98))
        for i in range(n_slices):
            dest = smurfs[i % len(smurfs)]
            self._emit(col, dest, self._amount(slice_amt),
                       ts + i * self.rng.randint(60, 400))
        ts += self._retention() * 2
        for s in smurfs:
            self._emit(s, out, self._amount(int(slice_amt * 0.9)),
                       ts + self.rng.randint(0, 2 * HOUR))
        self._cashout(out, self._amount(int(slice_amt * len(smurfs) * 0.8)),
                      ts + 3 * HOUR)

    def _t_circular(self) -> None:
        """Funds return to origin through intermediaries."""
        ring = [self._account("LAYERING") for _ in range(self.rng.randint(3, 5))]
        col = ring[0]
        self.members[col] = "COLLECTION"
        total, ts = self._collect(col, self.rng.randint(6, 15), self.t0)
        amount = total
        for i in range(len(ring)):
            src = ring[i]
            dst = ring[(i + 1) % len(ring)]
            ts += self._retention()
            amount = self._forward(amount)
            self._emit(src, dst, amount, ts)
        out = self._account("CASHOUT")
        ts += self._retention()
        self._emit(col, out, self._forward(amount), ts)
        self._cashout(out, self._forward(amount), ts + self._retention())

    def _t_dormant(self) -> None:
        """Long-dormant accounts activate simultaneously."""
        n = self.rng.randint(4, 10)
        accts = []
        for _ in range(n):
            age_days = self.rng.randint(180, 900)
            acct = self.new_account("LAYERING", self.t0 - age_days * DAY)
            self.members[acct] = "LAYERING"
            accts.append(acct)
        col = accts[0]
        self.members[col] = "COLLECTION"
        out = self._account("CASHOUT")
        total, ts = self._collect(col, self.rng.randint(8, 18), self.t0)
        ts += self._retention()
        share = total // max(1, len(accts) - 1)
        for a in accts[1:]:
            self._emit(col, a, self._forward(share), ts + self.rng.randint(0, 900))
        ts += self._retention()
        for a in accts[1:]:
            self._emit(a, out, self._forward(int(share * 0.9)),
                       ts + self.rng.randint(0, 2 * HOUR))
        self._cashout(out, self._forward(total), ts + 3 * HOUR)

    def _t_shared_sink(self) -> None:
        """Several independent collection points draining into one shared exit.

        Held out deliberately. Every existing template is a single connected
        operation: one collection point, one flow, one cash-out, so the fan-in
        and pass-through rules see a structure built around a single hub. Real
        operations rent a cash-out channel and several otherwise-unrelated
        collectors use it, which produces a network whose members share almost
        no money path with each other -- they meet only at the sink, and only
        after a delay.

        No rule in `rules.yaml` describes this. `RULE-001` and `RULE-006` look
        for fan-in at the collector, which here is modest and spread across
        several accounts; the chain rules look for a path, and there is no path
        between collectors at all. It is structurally valid under the project's
        model -- the roles, the legs and the ground truth are the existing ones
        -- and it is not the shape the rules were written for.
        """
        sink = self._account("CASHOUT")
        n_arms = self.rng.randint(3, 5)
        pooled = 0
        last = self.t0
        for _ in range(n_arms):
            col = self._account("COLLECTION")
            # Modest fan-in per collector, deliberately under the fan_cap the
            # collection rules key on.
            total, ts = self._collect(col, self.rng.randint(3, 8), self.t0)
            # One intermediate hop, so the money does not walk straight in.
            hop = self._account("LAYERING")
            ts += self._retention()
            carried = self._forward(total)
            self._emit(col, hop, carried, ts)
            # A long, staggered delay before the shared exit: the arms arrive at
            # the sink days apart, so nothing about the sink looks bursty.
            ts += self._retention() * self.rng.randint(2, 6)
            carried = self._forward(carried)
            self._emit(hop, sink, carried, ts)
            pooled += carried
            last = max(last, ts)
        # The sink drains in several tranches rather than one, so no single
        # cash-out is large relative to the account's own history.
        tranches = self.rng.randint(2, 4)
        for i in range(tranches):
            self._cashout(sink, self._forward(pooled // tranches),
                          last + self._retention() * (i + 1))

    def _t_multi_tier(self) -> None:
        """Complete operation: collection -> layering -> distribution -> cash-out."""
        collectors = [self._account("COLLECTION") for _ in range(self.rng.randint(2, 4))]
        layer1 = [self._account("LAYERING") for _ in range(self.rng.randint(3, 6))]
        layer2 = [self._account("LAYERING") for _ in range(self.rng.randint(3, 6))]
        dist = [self._account("DISTRIBUTION") for _ in range(self.rng.randint(2, 4))]
        outs = [self._account("CASHOUT") for _ in range(self.rng.randint(2, 3))]

        pot = 0
        ts = self.t0
        for c in collectors:
            total, last = self._collect(c, self.rng.randint(12, 28), self.t0)
            pot += total
            ts = max(ts, last)

        # collection -> layer 1
        for c in collectors:
            share = self._forward(pot // len(collectors))
            for node in self.rng.sample(layer1, k=min(2, len(layer1))):
                self._emit(c, node, self._amount(share // 2),
                           ts + self._retention() + self.rng.randint(0, 600))
        ts += self._retention() * 2

        # layer 1 -> layer 2
        for a in layer1:
            for b in self.rng.sample(layer2, k=min(2, len(layer2))):
                self._emit(a, b, self._amount(pot // (len(layer1) * 3)),
                           ts + self._retention() + self.rng.randint(0, 900))
        ts += self._retention() * 2

        # layer 2 -> distribution
        for b in layer2:
            d = self.rng.choice(dist)
            self._emit(b, d, self._amount(pot // (len(layer2) * 3)),
                       ts + self._retention() + self.rng.randint(0, 900))
        ts += self._retention() * 2

        # distribution -> cash-out
        for d in dist:
            for o in outs:
                self._emit(d, o, self._amount(pot // (len(dist) * len(outs) * 2)),
                           ts + self.rng.randint(0, 2 * HOUR))
        ts += self._retention()
        for o in outs:
            self._cashout(o, self._amount(pot // (len(outs) * 2)),
                          ts + self.rng.randint(0, 3 * HOUR))


TEMPLATES = (
    "collection",
    "chain",
    "split_merge",
    "fan_out",
    "smurfing",
    "circular",
    "dormant",
    "multi_tier",
    # Held out for the robustness population: several unrelated collectors
    # draining into one rented exit. No rule in rules.yaml describes it.
    "shared_sink",
)
