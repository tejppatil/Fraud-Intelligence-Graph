"""Runtime configuration for the Fraud Intelligence Graph."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
RULES_DIR = PROJECT_ROOT / "rules"
DB_PATH = DATA_DIR / "fig.db"

RULESET_VERSION = "2026.08.1"

# Investigation Priority Score bands. These are attention bands, not verdicts.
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
class Settings:
    db_path: Path = DB_PATH
    data_dir: Path = DATA_DIR
    rules_dir: Path = RULES_DIR
    trace: TraceConfig = field(default_factory=TraceConfig)
    fusion: FusionConfig = field(default_factory=FusionConfig)

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.rules_dir.mkdir(parents=True, exist_ok=True)


SETTINGS = Settings()
