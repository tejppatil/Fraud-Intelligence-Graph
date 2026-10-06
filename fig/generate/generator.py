"""Synthetic scenario generator.

Produces a reproducible evaluation dataset with exact ground truth: a benign
population across eight behavioural segments, fraud networks drawn from eight
topologies at five sophistication levels, and digital telemetry with realistic
noise. Everything derives from a single seed.

Ground truth is written to its own file and is never read by any detector,
rule or model; only the evaluation harness may use it.
"""
from __future__ import annotations

import csv
import json
import math
import random
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

from .networks import LEVELS, NetworkBuilder, TEMPLATES
from .segments import SEGMENTS, Segment, normalised_shares, rupees
from .telemetry import TelemetryConfig, TelemetryGenerator

DAY = 86400
HOUR = 3600


@dataclass
class NetworkSpec:
    template: str
    count: int
    sophistication: str = "L2"


#: The robustness population's network mix.
#:
#: Three deliberate differences from DEFAULT_NETWORKS, each aimed at an
#: assumption the coupling map showed the rules rest on:
#:
#:   * `shared_sink` is a topology no rule describes -- several unrelated
#:     collectors draining into one rented exit, meeting nowhere else.
#:   * L4 appears, which the standard population never generates, so the
#:     hardest arm is genuinely held out rather than merely rare.
#:   * the easy arms are thinned. L0 dominated the standard mix at five
#:     networks; here it is one, because a population whose fraud is mostly
#:     unsophisticated flatters any detector.
HARD_NETWORKS: list[NetworkSpec] = [
    NetworkSpec("shared_sink", 4, "L3"),
    NetworkSpec("shared_sink", 2, "L4"),
    NetworkSpec("multi_tier", 3, "L3"),
    NetworkSpec("chain", 4, "L2"),
    NetworkSpec("chain", 2, "L4"),
    NetworkSpec("split_merge", 3, "L4"),
    NetworkSpec("smurfing", 2, "L3"),
    NetworkSpec("fan_out", 2, "L2"),
    NetworkSpec("circular", 2, "L3"),
    NetworkSpec("dormant", 2, "L4"),
    NetworkSpec("collection", 1, "L1"),
]

DEFAULT_NETWORKS: list[NetworkSpec] = [
    NetworkSpec("multi_tier", 3, "L2"),
    NetworkSpec("chain", 6, "L1"),
    NetworkSpec("collection", 5, "L0"),
    NetworkSpec("split_merge", 3, "L3"),
    NetworkSpec("smurfing", 2, "L2"),
    NetworkSpec("fan_out", 2, "L1"),
    NetworkSpec("circular", 2, "L2"),
    NetworkSpec("dormant", 2, "L3"),
]


# DEFAULT_NETWORKS is calibrated for this population size; counts are scaled
# proportionally for other sizes so that prevalence stays realistic.
REFERENCE_POPULATION = 5_000


@dataclass
class GeneratorConfig:
    seed: int = 20260819
    n_accounts: int = 5_000
    n_days: int = 30
    start_date: str = "2026-07-01"
    networks: list[NetworkSpec] = field(default_factory=lambda: list(DEFAULT_NETWORKS))
    telemetry: TelemetryConfig = field(default_factory=TelemetryConfig)
    #: How an inbound-stream transaction chooses who paid it.
    #:
    #: ``circles``  each merchant / gig / self-employed account keeps a stable
    #:              customer circle and its inbound stream draws from that.
    #:              Mule accounts are eligible customers.
    #: ``uniform``  the original behaviour, kept only so the published baseline
    #:              population stays reproducible. It drew the payer uniformly
    #:              from every benign account, which drafted each of them as
    #:              somebody's payer 39 times or more and put a hard floor under
    #:              benign out-degree that no mule could reach. That floor, not
    #:              any property of fraud, is what made `out_degree` a perfect
    #:              classifier. See `scripts/rule_coupling.py` and the README.
    payer_model: str = "circles"
    #: ``standard`` reproduces the published population's network mix and
    #: adversarial parameters. ``hard`` swaps in HARD_NETWORKS and HARD_LEVELS:
    #: a held-out topology, L4, and every dial the rules depend on moved to a
    #: different but semantically valid value. The detector is not changed.
    profile: str = "standard"
    # scale network counts with population so prevalence is size-independent
    scale_networks: bool = True
    out_dir: Path | None = None

    def levels(self) -> dict:
        from .networks import HARD_LEVELS, LEVELS
        return HARD_LEVELS if self.profile == "hard" else LEVELS

    def scaled_networks(self) -> list[NetworkSpec]:
        specs = (HARD_NETWORKS if self.profile == "hard" and
                 self.networks == DEFAULT_NETWORKS else self.networks)
        if not self.scale_networks:
            return specs
        factor = self.n_accounts / REFERENCE_POPULATION
        out: list[NetworkSpec] = []
        for spec in specs:
            n = max(1, int(round(spec.count * factor)))
            out.append(NetworkSpec(spec.template, n, spec.sophistication))
        return out

    def to_json(self) -> str:
        d = asdict(self)
        d["out_dir"] = str(self.out_dir) if self.out_dir else None
        return json.dumps(d, indent=2, default=str)


class ValidationError(RuntimeError):
    pass


class Generator:
    def __init__(self, cfg: GeneratorConfig) -> None:
        self.cfg = cfg
        self.rng = random.Random(cfg.seed)
        start = datetime.fromisoformat(cfg.start_date).replace(tzinfo=timezone.utc)
        self.t0 = int(start.timestamp())
        self.t_end = self.t0 + cfg.n_days * DAY
        self.accounts: list[dict] = []
        self.transactions: list[dict] = []
        self.ground_truth: list[dict] = []
        # Transaction-level ground truth. The account-level table says who was
        # in a network; this says which *payments* were the fraud. Without it
        # the authorisation layer -- the part of this platform that rules on
        # payments before they settle -- has nothing to be scored against, and
        # every published number is about ranking accounts instead.
        self.ground_truth_transactions: list[dict] = []
        self._acct_seq = 0
        self._txn_seq = 0
        self._benign_ids: list[str] = []
        self._circles: dict[str, list[str]] = {}
        self._merchants: list[str] = []
        #: sink account -> the customers who pay it. Stable for the run.
        self._sink_customers: dict[str, list[str]] = {}
        self.telemetry = TelemetryGenerator(self.rng, cfg.telemetry)
        self.stats: dict[str, object] = {}

    # ------------------------------------------------------------- accounts
    def _mk_account(
        self, segment: str, account_type: str, opened_epoch: int,
        merchant_registered: bool = False,
    ) -> str:
        self._acct_seq += 1
        aid = f"A-{self._acct_seq:06d}"
        self.accounts.append(
            {
                "account_id": aid,
                "institution_id": f"BANK{self.rng.randint(1, 12):02d}",
                "account_type": account_type,
                "segment": segment,
                "opened_epoch": max(0, opened_epoch),
                "status": "ACTIVE",
                "kyc_tier": self.rng.choice([1, 2, 2, 3]),
                "merchant_registered": 1 if merchant_registered else 0,
                "vpa": f"user{self._acct_seq}@bank{self.rng.randint(1, 12)}",
            }
        )
        return aid

    def _build_population(self) -> None:
        shares = normalised_shares()
        counts = [int(self.cfg.n_accounts * s) for s in shares]
        counts[0] += self.cfg.n_accounts - sum(counts)
        for seg, n in zip(SEGMENTS, counts):
            for _ in range(n):
                # benign accounts have a plausible spread of ages, mostly mature
                age_days = int(abs(self.rng.gauss(700, 500))) + 20
                aid = self._mk_account(
                    seg.name, seg.account_type, self.t0 - age_days * DAY,
                    seg.merchant_registered,
                )
                self._benign_ids.append(aid)
                if seg.merchant_registered:
                    self._merchants.append(aid)
        # each account keeps a circle of familiar counterparties
        for seg, aid in zip(self._segments_iter(counts), self._benign_ids):
            lo, hi = seg.circle
            k = self.rng.randint(lo, hi)
            self._circles[aid] = [self.rng.choice(self._benign_ids) for _ in range(k)]

        # ... and each account that *receives* a stream keeps a customer circle.
        #
        # This is the correction. The inbound stream used to draw its payer
        # uniformly from all benign accounts, so with enough inbound traffic
        # every benign account was drafted as somebody's payer dozens of times
        # -- measured at a minimum of 39 -- regardless of its own segment. A
        # DORMANT account, specified at 0.03 payments a day, ended up with a
        # median out-degree of 60 of which its own behaviour contributed zero.
        # Mule accounts were never in the draw pool, so they sat below the floor
        # and `out_degree` separated the classes perfectly with no overlap.
        #
        # A circle concentrates that traffic instead of smearing it: an account
        # in nobody's circle is paid by nobody, which is what lets a dormant
        # account actually look dormant and lets the two populations overlap.
        if self.cfg.payer_model == "circles":
            for seg, aid in zip(self._segments_iter(counts), self._benign_ids):
                if seg.inbound_rate <= 0:
                    continue
                # Size scales with how much inbound the segment receives, so a
                # busy merchant has many customers and a gig worker fewer,
                # rather than every sink drawing from the whole population.
                lo = max(4, int(seg.inbound_rate * 3))
                hi = max(lo + 4, int(seg.inbound_rate * 12))
                k = self.rng.randint(lo, hi)
                self._sink_customers[aid] = [
                    self.rng.choice(self._benign_ids) for _ in range(k)
                ]

    def _sink_payer(self, sink: str) -> str:
        """Who paid this sink. Drawn from its own customers, not the population."""
        pool = self._sink_customers.get(sink)
        if not pool:
            return self.rng.choice(self._benign_ids)
        return self.rng.choice(pool)

    def _segments_iter(self, counts: list[int]):
        for seg, n in zip(SEGMENTS, counts):
            for _ in range(n):
                yield seg

    # ---------------------------------------------------------- transactions
    def _emit(self, src: str, dst: str, amount: int, ts: int,
              channel: str, txn_type: str, status: str = "SUCCESS",
              leg: str = "BENIGN", network_id: str | None = None,
              template: str | None = None,
              sophistication: str | None = None) -> None:
        if src == dst or amount <= 0:
            return
        self._txn_seq += 1
        self.transactions.append(
            {
                "transaction_id": f"TX{self._txn_seq:08d}",
                # Carried on the row in memory and deliberately not written to
                # transactions.csv: `dump` uses extrasaction="ignore", so the
                # ingested transaction table stays exactly what it was and no
                # detector, rule or model can reach a label.
                "leg": leg,
                "network_id": network_id,
                "template": template,
                "sophistication": sophistication,
                "ts_epoch": int(ts),
                "src_account_id": src,
                "dst_account_id": dst,
                "amount_paise": int(amount),
                "currency": "INR",
                "channel": channel,
                "txn_type": txn_type,
                "status": status,
                "narration": "",
            }
        )

    def _hour_of(self, day_start: int, seg: Segment) -> int:
        weights = seg.hours
        hour = self.rng.choices(range(24), weights=weights, k=1)[0]
        return day_start + hour * HOUR + self.rng.randint(0, 3599)

    def _counterparty(self, aid: str, seg: Segment) -> str:
        if self.rng.random() < seg.novelty or not self._circles.get(aid):
            return self.rng.choice(self._benign_ids)
        return self.rng.choice(self._circles[aid])

    def _generate_benign(self) -> None:
        seg_of = {a["account_id"]: a["segment"] for a in self.accounts}
        for aid in self._benign_ids:
            seg = next(s for s in SEGMENTS if s.name == seg_of[aid])
            received: list[tuple[int, int]] = []   # (ts, amount) for sweeping

            for day in range(self.cfg.n_days):
                day_start = self.t0 + day * DAY

                # monthly income credit
                if seg.salary and datetime.fromtimestamp(
                    day_start, tz=timezone.utc
                ).day == 1:
                    amt = rupees(self.rng.lognormvariate(
                        math.log(seg.salary[0]), seg.salary[1]))
                    payer = self.rng.choice(self._merchants or self._benign_ids)
                    ts = day_start + 10 * HOUR + self.rng.randint(0, 4 * HOUR)
                    self._emit(payer, aid, amt, ts, "NEFT", "SALARY")
                    received.append((ts, amt))

                # inbound stream (merchants, gig platforms, self-employed)
                if seg.inbound_rate > 0:
                    n_in = max(0, int(self.rng.gauss(seg.inbound_rate, seg.inbound_rate * 0.4)))
                    for _ in range(n_in):
                        amt = rupees(max(20.0, self.rng.lognormvariate(
                            math.log(seg.inbound_amount[0]),
                            seg.inbound_amount[1])))
                        ts = self._hour_of(day_start, seg)
                        payer = self._sink_payer(aid)
                        self._emit(payer, aid, amt, ts, "UPI", "P2M"
                                   if seg.merchant_registered else "P2P")
                        received.append((ts, amt))

                # outgoing activity
                n_out = max(0, int(self.rng.lognormvariate(
                    math.log(max(0.05, seg.out_per_day[0])),
                    seg.out_per_day[1])))
                for _ in range(min(n_out, 40)):
                    amt = rupees(max(10.0, self.rng.lognormvariate(
                        math.log(seg.out_amount[0]), seg.out_amount[1])))
                    ts = self._hour_of(day_start, seg)
                    self._emit(aid, self._counterparty(aid, seg), amt, ts,
                               self.rng.choice(seg.channels), "P2P")

                # gig-worker style same-day sweep: legitimate rapid pass-through
                if seg.sweep_ratio > 0:
                    todays = [a for t, a in received if day_start <= t < day_start + DAY]
                    if todays:
                        total = int(sum(todays) * seg.sweep_ratio)
                        if total > rupees(50):
                            ts = day_start + 20 * HOUR + self.rng.randint(0, 3 * HOUR)
                            self._emit(aid, self.rng.choice(self._benign_ids), total,
                                       ts, "UPI", "P2P")

                # merchant sweep to a settlement counterparty
                if seg.merchant_registered and day % 2 == 0:
                    todays = [a for t, a in received if day_start - DAY <= t < day_start + DAY]
                    if todays:
                        total = int(sum(todays) * 0.85)
                        if total > rupees(100):
                            ts = day_start + 21 * HOUR
                            settle = self._circles[aid][0] if self._circles.get(aid) \
                                else self.rng.choice(self._benign_ids)
                            self._emit(aid, settle, total, ts, "NEFT", "P2P")

    # ------------------------------------------------------------ fraud nets
    def _generate_fraud(self) -> None:
        net_seq = 0
        for spec in self.cfg.scaled_networks():
            if spec.template not in TEMPLATES:
                raise ValidationError(f"unknown template {spec.template}")
            level = self.cfg.levels()[spec.sophistication]
            for _ in range(spec.count):
                net_seq += 1
                net_id = f"NET-{net_seq:04d}"
                start = self.t0 + self.rng.randint(2 * DAY, max(3 * DAY, (self.cfg.n_days - 3) * DAY))

                def new_account(role: str, opened: int, _net=net_id, _sp=spec) -> str:
                    # A mule account is opened as an ordinary retail account and
                    # is indistinguishable from one on paper. Labelling it as a
                    # mule in the accounts table would leak ground truth into a
                    # feature-bearing column; the true role lives only in the
                    # ground_truth table, which no detector or model may read.
                    cover = self.rng.choices(
                        ["SALARIED", "STUDENT", "SELF_EMPLOYED"],
                        weights=[0.55, 0.30, 0.15], k=1,
                    )[0]
                    return self._mk_account(cover, "SAVINGS", opened)

                builder = NetworkBuilder(
                    rng=self.rng,
                    network_id=net_id,
                    template=spec.template,
                    level=level,
                    new_account=new_account,
                    pick_victim=lambda: self.rng.choice(self._benign_ids),
                    pick_external=lambda: self.rng.choice(self._benign_ids),
                    t0=start,
                    t_end=self.t_end,
                )
                net = builder.build()
                for t in net.transactions:
                    self._emit(t["src"], t["dst"], t["amount_paise"], t["ts_epoch"],
                               t["channel"], t["txn_type"], t["status"],
                               leg=t["leg"], network_id=net_id,
                               template=spec.template,
                               sophistication=spec.sophistication)
                for acct, role in net.members.items():
                    self.ground_truth.append(
                        {
                            "account_id": acct,
                            "role": role,
                            "network_id": net_id,
                            "template": spec.template,
                            "sophistication": spec.sophistication,
                        }
                    )

    def _mule_consumer_traffic(self) -> None:
        """Mules also buy things.

        The second half of the payer correction. Sink customer circles are drawn
        during population build, before any mule account exists, so a circle
        cannot contain one -- and under the old uniform draw mules were excluded
        from the pool as well. Either way the generator had made it structurally
        impossible for a mule ever to appear as an ordinary customer, which is
        both unrealistic and part of what kept the two out-degree distributions
        apart.

        This gives each mule a small, varying amount of ordinary consumer
        activity towards the sinks. The legs are `BENIGN`, because that is what
        they are: a mule buying groceries is not a laundering leg, and labelling
        it as one would inflate the positive class exactly as counting cover
        traffic would.

        The count varies per account and is often zero. A fixed number per mule
        would replace the benign floor this correction removes with a mule floor,
        which is the same defect wearing the other hat.
        """
        if self.cfg.payer_model != "circles":
            return
        sinks = [a for a in self._sink_customers] or self._merchants
        if not sinks:
            return
        mules = [g["account_id"] for g in self.ground_truth]
        for aid in mules:
            # Skewed low: most mules make a handful of ordinary payments, some
            # make none at all, a few behave like an ordinary customer.
            n = int(abs(self.rng.gauss(0, 6)))
            for _ in range(min(n, 30)):
                sink = self.rng.choice(sinks)
                amount = rupees(max(20.0, self.rng.lognormvariate(math.log(420), 1.1)))
                ts = self.rng.randint(self.t0, self.t_end)
                self._emit(aid, sink, amount, ts, "UPI", "P2M")
                # Registered as a customer, so later inbound draws can pick it.
                self._sink_customers.setdefault(sink, []).append(aid)

    # ------------------------------------------------------------- telemetry
    def _generate_telemetry(self) -> None:
        mule_ids = [g["account_id"] for g in self.ground_truth]
        by_network: dict[str, list[str]] = {}
        for g in self.ground_truth:
            by_network.setdefault(g["network_id"], []).append(g["account_id"])

        home = self.telemetry.assign_benign(self._benign_ids)
        soph_of = {g["network_id"]: g["sophistication"] for g in self.ground_truth}
        for net_id, members in by_network.items():
            lv = self.cfg.levels()[soph_of[net_id]]
            home.update(
                self.telemetry.assign_network(members, lv.accounts_per_device, lv.own_ip_prob)
            )

        # session bursts follow the account's own outgoing activity
        activity: dict[str, list[int]] = {}
        for t in self.transactions:
            activity.setdefault(t["src_account_id"], []).append(t["ts_epoch"])
        for acct, epochs in activity.items():
            h = home.get(acct)
            if h is None:
                continue
            if len(epochs) > 400:
                epochs = self.rng.sample(epochs, 400)
            self.telemetry.emit_sessions(acct, h, epochs)
        self.telemetry.finalise()

    # ------------------------------------------------------------ validation
    def validate(self) -> dict[str, object]:
        """Invariants that must hold or the dataset is not usable."""
        issues: list[str] = []
        ids = {a["account_id"] for a in self.accounts}
        seen_txn: set[str] = set()
        for t in self.transactions:
            if t["src_account_id"] not in ids or t["dst_account_id"] not in ids:
                issues.append(f"dangling account reference in {t['transaction_id']}")
                break
            if t["transaction_id"] in seen_txn:
                issues.append(f"duplicate transaction id {t['transaction_id']}")
                break
            seen_txn.add(t["transaction_id"])
            if t["amount_paise"] <= 0:
                issues.append(f"non-positive amount in {t['transaction_id']}")
                break
            if not (self.t0 - 2 * DAY <= t["ts_epoch"] <= self.t_end + DAY):
                issues.append(f"timestamp outside window in {t['transaction_id']}")
                break

        mule = {g["account_id"] for g in self.ground_truth}
        prevalence = len(mule) / max(1, len(self.accounts))
        if not 0.001 <= prevalence <= 0.20:
            issues.append(f"implausible prevalence {prevalence:.4f}")

        # separability sanity: no single raw feature may trivially separate the
        # classes, otherwise the dataset is too easy and results are meaningless
        sep = self._separability()
        if sep["max_single_feature_auc"] > 0.97:
            issues.append(
                f"dataset too easy: single feature AUC {sep['max_single_feature_auc']:.3f}"
            )

        if issues:
            raise ValidationError("; ".join(issues))

        self.stats = {
            "accounts": len(self.accounts),
            "transactions": len(self.transactions),
            "sessions": len(self.telemetry.sessions),
            "devices": len(self.telemetry.devices),
            "ips": len(self.telemetry.ips),
            "mule_accounts": len(mule),
            "networks": len({g["network_id"] for g in self.ground_truth}),
            "prevalence": round(prevalence, 5),
            "separability": sep,
        }
        return self.stats

    def _separability(self) -> dict[str, object]:
        """Cheap single-feature AUC check on two obvious features."""
        mule = {g["account_id"] for g in self.ground_truth}
        inflow: dict[str, int] = {}
        outflow: dict[str, int] = {}
        senders: dict[str, set] = {}
        for t in self.transactions:
            inflow[t["dst_account_id"]] = inflow.get(t["dst_account_id"], 0) + t["amount_paise"]
            outflow[t["src_account_id"]] = outflow.get(t["src_account_id"], 0) + t["amount_paise"]
            senders.setdefault(t["dst_account_id"], set()).add(t["src_account_id"])

        def auc(scores: dict[str, float]) -> float:
            pos = [scores.get(a, 0.0) for a in mule]
            neg_ids = [a["account_id"] for a in self.accounts if a["account_id"] not in mule]
            if len(neg_ids) > 4000:
                neg_ids = self.rng.sample(neg_ids, 4000)
            neg = [scores.get(a, 0.0) for a in neg_ids]
            if not pos or not neg:
                return 0.5
            wins = ties = 0
            for p in pos:
                for n in neg:
                    if p > n:
                        wins += 1
                    elif p == n:
                        ties += 1
            return (wins + 0.5 * ties) / (len(pos) * len(neg))

        fwd = {a: outflow.get(a, 0) / inflow[a] for a, v in inflow.items() if v > 0}
        deg = {a: float(len(s)) for a, s in senders.items()}
        a1, a2 = auc(fwd), auc(deg)
        return {
            "forward_ratio_auc": round(a1, 4),
            "unique_senders_auc": round(a2, 4),
            "max_single_feature_auc": round(max(a1, a2), 4),
        }

    # ---------------------------------------------------------------- output
    def run(self) -> dict[str, object]:
        self._build_population()
        self._generate_benign()
        self._generate_fraud()
        self._mule_consumer_traffic()
        self.transactions.sort(key=lambda t: t["ts_epoch"])
        for i, t in enumerate(self.transactions, start=1):
            t["transaction_id"] = f"TX{i:08d}"
        # Built after the sort, because that is where the identifiers become
        # final. COVER legs are excluded: they are ordinary traffic the
        # generator adds to dilute a mule's profile, and calling them fraud
        # would inflate the positive class with payments that are not fraud.
        self.ground_truth_transactions = [
            {
                "transaction_id": t["transaction_id"],
                "leg": t["leg"],
                "network_id": t["network_id"],
                "template": t["template"],
                "sophistication": t["sophistication"],
            }
            for t in self.transactions
            if t.get("leg") in ("COLLECT", "LAYER", "CASHOUT")
        ]
        self._generate_telemetry()
        return self.validate()

    def write(self, out_dir: Path) -> dict[str, Path]:
        out_dir.mkdir(parents=True, exist_ok=True)
        paths: dict[str, Path] = {}

        def dump(name: str, rows: list[dict], fields: list[str]) -> None:
            p = out_dir / name
            with p.open("w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
                w.writeheader()
                w.writerows(rows)
            paths[name] = p

        dump("accounts.csv", self.accounts,
             ["account_id", "institution_id", "account_type", "segment",
              "opened_epoch", "status", "kyc_tier", "merchant_registered", "vpa"])
        dump("transactions.csv", self.transactions,
             ["transaction_id", "ts_epoch", "src_account_id", "dst_account_id",
              "amount_paise", "currency", "channel", "txn_type", "status", "narration"])
        dump("devices.csv", list(self.telemetry.devices.values()),
             ["device_id", "fingerprint_hash", "os", "model_class", "app_version",
              "population_share"])
        dump("ips.csv", list(self.telemetry.ips.values()),
             ["ip_id", "ip_address", "asn", "isp", "network_type", "proxy_p",
              "vpn_p", "hosting_p", "cgnat_suspected", "geo_region", "account_count"])
        dump("sessions.csv", self.telemetry.sessions,
             ["session_id", "account_id", "device_id", "ip_id", "started_epoch",
              "ended_epoch", "auth_method", "auth_result", "txn_count"])
        dump("ground_truth.csv", self.ground_truth,
             ["account_id", "role", "network_id", "template", "sophistication"])
        dump("ground_truth_transactions.csv", self.ground_truth_transactions,
             ["transaction_id", "leg", "network_id", "template", "sophistication"])

        (out_dir / "manifest.json").write_text(
            json.dumps(
                {
                    "config": json.loads(self.cfg.to_json()),
                    "stats": self.stats,
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                },
                indent=2,
                default=str,
            ),
            encoding="utf-8",
        )
        paths["manifest.json"] = out_dir / "manifest.json"
        return paths
