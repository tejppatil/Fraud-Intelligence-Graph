"""Runtime configuration for the Fraud Intelligence Graph."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(1, int(raw))
    except ValueError:
        return default

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
RULES_DIR = PROJECT_ROOT / "rules"
DB_PATH = DATA_DIR / "fig.db"

RULESET_VERSION = "2026.08.1"

# Investigation Priority Score bands.
#
# These are decision bands. The platform authorises, holds or declines a
# payment according to where its priority falls, and `fig.risk.decision`
# holds the thresholds. A band is therefore consequential: it is not a
# suggestion an analyst may take up later, it is what happened to somebody's
# money. That is the reason every score is required to decompose into named
# reasons with evidence behind them, and the reason a held payment has a
# route to a human who can overturn it.
BANDS: list[tuple[int, int, str]] = [
    (0, 20, "LOW"),
    (21, 40, "MODERATE"),
    (41, 60, "ELEVATED"),
    (61, 80, "HIGH"),
    (81, 100, "CRITICAL"),
]


def band_for(score: int) -> str:
    for lo, hi, name in BANDS:
        if lo <= score <= hi:
            return name
    return "LOW"


@dataclass(frozen=True)
class TraceConfig:
    """Bounds for the money trail engine."""

    max_depth: int = 4
    window_hours: int = 24
    min_carry_paise: int = 10_000          # Rs. 100 materiality floor
    branching_cap: int = 25
    hub_degree_percentile: float = 99.5    # suppress pass-through hubs above this
    policy: str = "FIFO"                   # FIFO | PRORATA | MAXIMAL


@dataclass(frozen=True)
class FusionConfig:
    """Reliability weights for risk fusion.

    Weights reflect source reliability, not importance: settlement records are
    more reliable than inferred infrastructure links, which is why the digital
    component is discounted relative to the financial one.
    """

    weights: dict[str, float] = field(
        default_factory=lambda: {
            "financial_behaviour": 1.00,
            "graph_structure": 0.85,
            "digital_infra": 0.70,
            "entity_linkage": 0.65,
            "model_score": 0.80,
            # IP-origin signal. Weighted below financial behaviour and graph
            # structure on purpose: an address tells you where a session came
            # from, not who authorised it, and VPN, datacenter and foreign
            # addresses all have ordinary legitimate explanations.
            "ip_origin": 0.60,
            "external_intel": 0.40,
        }
    )
    # corroboration bonus coefficient: rewards agreement across independent modes
    alpha: float = 0.35
    # A component counts as "firing" for corroboration above this value.
    # Calibrated against the rule contribution scale: a single strong rule
    # contributes 16-22 points, so a threshold of 35 requires roughly two
    # independent signals within a component before it counts as corroborating.
    # Set too high (55+) the bonus never fires and the fusion degrades to a
    # plain weighted mean, losing the property it exists to provide.
    corroboration_threshold: float = 35.0
    baseline_priority: float = 8.0
    decay_half_life_days: float = 30.0


@dataclass(frozen=True)
class DecisionPolicy:
    """Where the platform stops a payment, and how it behaves when it breaks.

    Kept as data next to the other policy objects rather than as branches in a
    handler, so the operating point is one object a reviewer can read and
    tightening the control is a versioned config change.
    """

    #: At or above this priority the payment is refused outright.
    decline_at: int = 81
    #: At or above this priority the payment is stopped and the funds reserved.
    hold_at: int = 61

    #: Milliseconds the assessment may take before its answer is abandoned.
    #: Real UPI authorisation budgets are of this order, and a control that
    #: overruns one has effectively declined the payment whatever it decides.
    budget_ms: int = 800

    #: On engine failure or timeout, payments at or below this value are let
    #: through and larger ones are held. Failing wholly closed stops every
    #: legitimate payment during an outage; failing wholly open hands an
    #: attacker the whole window. This bounds the loss in both directions.
    fail_open_ceiling_paise: int = 2_500_00      # Rs. 2,500

    #: Stamped into every stored decision, so one taken last month can be read
    #: against the policy that actually produced it.
    version: str = "policy-2026.09.1"

    def outcome_for(self, priority: int) -> str:
        if priority >= self.decline_at:
            return "DECLINED"
        if priority >= self.hold_at:
            return "HELD"
        return "AUTHORISED"


@dataclass(frozen=True)
class ChainConfig:
    """How far back the mule-chain walk looks, and what a chain is worth.

    Every number here is a setting rather than a constant, because what counts
    as suspicious movement depends on the population: payroll accounts forward
    most of what they receive within a day, perfectly legitimately. A
    deployment tunes these against its own ordinary traffic.

    The weights are on the rule-contribution scale (a strong rule is 16-22
    points) and land in the `financial_behaviour` component. `cap` is kept
    below `DecisionPolicy.decline_at`, so that however long a chain is, the
    chain alone cannot refuse a payment: it can only put one in front of a
    person.
    """

    #: The first hop of a chain must fall within this many seconds of the
    #: payment being assessed.
    window_seconds: int = 24 * 3600
    #: A hop only continues the chain if the money sent on is at least this
    #: share of the money that arrived.
    min_ratio: float = 0.5
    #: Longest chain walked, in hops, and inbound payments followed per account.
    max_depth: int = 6
    max_fanout: int = 20
    #: Calibrated so a qualifying three-hop chain reaches HOLD (61) on its own
    #: evidence, whatever the timing of the hops, and stays below DECLINE.
    weight_3: float = 62.0
    weight_4: float = 66.0
    #: Added when a hop was sent from a phone the account was added to rather
    #: than opened on, and when one phone operates two accounts in the chain.
    boost_added: float = 10.0
    boost_shared_phone: float = 10.0
    cap: float = 70.0

    @classmethod
    def from_env(cls) -> ChainConfig:
        """Read at call time. Only the window is exposed; it is the one a
        deployment most needs to move, and the rest follow from it."""
        raw = os.getenv("FIG_CHAIN_WINDOW_HOURS", "").strip()
        try:
            hours = float(raw) if raw else None
        except ValueError:
            hours = None
        if hours is None or hours <= 0:
            return cls()
        return cls(window_seconds=max(1, round(hours * 3600)))


@dataclass(frozen=True)
class ProjectionLimits:
    """A ceiling on how large one graph projection may be, and what to do at it.

    The projection is rebuilt from the relational store on every analysis pass,
    so it does not leak the way a long-lived incrementally-updated graph does.
    What it does do is grow with the history it is built from, without anything
    watching: each pass allocates adjacency for every transaction the database
    holds, and nothing in the platform had an opinion about how many that could
    be. The failure mode is the process being killed by the operating system,
    which is the least informative way to discover a limit.

    So there is a limit, and reaching it is an answer rather than a crash.

    **It refuses; it does not truncate.** Dropping the oldest edges to fit would
    keep the platform running and make it wrong: a money trail that silently
    stops at the edge of what happened to be retained still reports itself as
    complete, and a trace that confidently returns the wrong answer is worse
    than one that declines to run. This is the same commitment the traversal
    layer already makes when it reports where it stopped and why.

    The remedy the error names is real: `FinancialGraph.from_store` takes `t0`
    and `t1`, so a population too large to project whole can be projected over
    a window. "Analyse the last 90 days" is an answer. "Buy more memory" is not.
    """

    #: Payment edges one projection may hold. The evaluation dataset is 4,000
    #: accounts and ~390k transactions, so the default leaves roughly five
    #: times that headroom: high enough never to fire on the documented
    #: workload, low enough to fire before a small instance dies.
    max_edges: int = 2_000_000

    #: Accounts one projection may hold.
    max_accounts: int = 500_000

    #: Device and address observations in the digital projection. Lower,
    #: because the digital graph keeps per-account peer sets rather than a flat
    #: edge list and is the more memory-hungry of the two per row.
    max_telemetry_rows: int = 1_000_000

    def env_overridden(self) -> "ProjectionLimits":
        """Limits from the environment, for a deployment with different memory.

        Read at build time rather than at import, so raising the ceiling does
        not require a restart of anything that has already imported this module
        -- which matters when the thing you want to raise it for is a rescore
        worker that is already running.
        """
        return ProjectionLimits(
            max_edges=_env_int("FIG_MAX_GRAPH_EDGES", self.max_edges),
            max_accounts=_env_int("FIG_MAX_GRAPH_ACCOUNTS", self.max_accounts),
            max_telemetry_rows=_env_int("FIG_MAX_TELEMETRY_ROWS",
                                        self.max_telemetry_rows),
        )


@dataclass(frozen=True)
class Settings:
    db_path: Path = DB_PATH
    data_dir: Path = DATA_DIR
    rules_dir: Path = RULES_DIR
    trace: TraceConfig = field(default_factory=TraceConfig)
    fusion: FusionConfig = field(default_factory=FusionConfig)
    decision: DecisionPolicy = field(default_factory=DecisionPolicy)
    projection: ProjectionLimits = field(default_factory=ProjectionLimits)

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.rules_dir.mkdir(parents=True, exist_ok=True)


SETTINGS = Settings()
