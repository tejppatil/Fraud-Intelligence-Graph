"""Benign population segments.

The realism of the benign population matters more than the realism of the fraud
population. A generator whose legitimate accounts are all similar makes any
detector look excellent. Three segments here are deliberately adversarial to the
detectors and exist to create genuine false-positive pressure:

    MERCHANT    high fan-in            -> challenges the fan-in detector
    GIG_WORKER  rapid pass-through     -> challenges the retention detector
    STUDENT     dense peer transfers   -> challenges community detection
"""
from __future__ import annotations

from dataclasses import dataclass, field

HOUR = 3600
DAY = 86400


def rupees(x: float) -> int:
    """Rupees to integer paise. Money is never floating point downstream."""
    return int(round(x * 100))


@dataclass(frozen=True)
class Segment:
    name: str
    share: float
    account_type: str
    # daily outgoing transaction count, lognormal-ish (mean, sigma)
    out_per_day: tuple[float, float]
    # typical outgoing amount in rupees (median, sigma of lognormal)
    out_amount: tuple[float, float]
    # size of the familiar counterparty circle
    circle: tuple[int, int]
    # probability an outgoing transaction goes to a brand-new counterparty
    novelty: float
    # monthly income credit in rupees, or None
    salary: tuple[float, float] | None = None
    # probability of receiving many small credits (merchant-like inflow)
    inbound_rate: float = 0.0
    inbound_amount: tuple[float, float] = (0.0, 0.0)
    # fraction of received value swept out same-day (gig workers cash out)
    sweep_ratio: float = 0.0
    # activity hour weights, 24 entries
    hours: tuple[float, ...] = field(default=tuple([1.0] * 24))
    merchant_registered: bool = False
    channels: tuple[str, ...] = ("UPI", "UPI", "UPI", "IMPS", "NEFT", "CARD")


_DAY_HOURS = tuple(
    [0.2, 0.1, 0.1, 0.1, 0.2, 0.5, 1.0, 2.0, 3.0, 4.0, 4.5, 4.0,
     3.5, 3.0, 3.0, 3.5, 4.0, 4.5, 5.0, 4.5, 3.5, 2.5, 1.5, 0.7]
)
_NIGHT_OWL = tuple(
    [1.5, 1.0, 0.6, 0.4, 0.3, 0.3, 0.5, 1.0, 1.5, 2.0, 2.5, 3.0,
     3.0, 3.0, 3.0, 3.0, 3.5, 4.0, 4.5, 5.0, 5.0, 4.5, 3.5, 2.5]
)
_BUSINESS = tuple(
    [0.1, 0.1, 0.1, 0.1, 0.1, 0.3, 0.8, 1.5, 3.0, 5.0, 6.0, 6.0,
     5.0, 4.0, 5.5, 6.0, 5.5, 4.5, 3.0, 2.0, 1.0, 0.5, 0.3, 0.2]
)

SEGMENTS: list[Segment] = [
    Segment(
        name="SALARIED", share=0.42, account_type="SAVINGS",
        out_per_day=(1.6, 0.7), out_amount=(900, 1.1), circle=(8, 18),
        novelty=0.10, salary=(55_000, 0.45), hours=_DAY_HOURS,
    ),
    Segment(
        name="SELF_EMPLOYED", share=0.14, account_type="CURRENT",
        out_per_day=(3.0, 0.9), out_amount=(2_600, 1.3), circle=(12, 30),
        novelty=0.22, inbound_rate=2.0, inbound_amount=(4_500, 1.2),
        hours=_BUSINESS,
    ),
    Segment(
        # High fan-in by design. A naive fan-in detector must not flag these.
        name="MERCHANT", share=0.09, account_type="MERCHANT",
        out_per_day=(0.6, 0.6), out_amount=(28_000, 0.9), circle=(4, 9),
        novelty=0.05, inbound_rate=26.0, inbound_amount=(420, 1.0),
        hours=_BUSINESS, merchant_registered=True,
        channels=("UPI", "UPI", "UPI", "CARD", "IMPS"),
    ),
    Segment(
        name="STUDENT", share=0.11, account_type="SAVINGS",
        out_per_day=(2.4, 0.8), out_amount=(260, 1.0), circle=(10, 25),
        novelty=0.18, salary=(9_000, 0.6), hours=_NIGHT_OWL,
    ),
    Segment(
        name="SENIOR", share=0.08, account_type="SAVINGS",
        out_per_day=(0.35, 0.5), out_amount=(1_400, 0.9), circle=(3, 8),
        novelty=0.04, salary=(26_000, 0.3), hours=_DAY_HOURS,
        channels=("UPI", "NEFT", "NEFT", "CARD"),
    ),
    Segment(
        name="HNW", share=0.03, account_type="CURRENT",
        out_per_day=(0.5, 0.8), out_amount=(120_000, 1.4), circle=(6, 14),
        novelty=0.16, inbound_rate=0.6, inbound_amount=(180_000, 1.3),
        hours=_BUSINESS, channels=("NEFT", "RTGS", "IMPS", "UPI"),
    ),
    Segment(
        # Frequent small credits then near-immediate cash-out. Rapid
        # pass-through detectors must survive this population.
        name="GIG_WORKER", share=0.07, account_type="SAVINGS",
        out_per_day=(1.3, 0.5), out_amount=(1_800, 0.8), circle=(5, 12),
        novelty=0.09, inbound_rate=5.5, inbound_amount=(310, 0.8),
        sweep_ratio=0.72, hours=_NIGHT_OWL,
    ),
    Segment(
        name="DORMANT", share=0.06, account_type="SAVINGS",
        out_per_day=(0.03, 0.4), out_amount=(1_100, 1.0), circle=(2, 5),
        novelty=0.10, hours=_DAY_HOURS,
    ),
]

SEGMENTS_BY_NAME = {s.name: s for s in SEGMENTS}


def normalised_shares() -> list[float]:
    total = sum(s.share for s in SEGMENTS)
    return [s.share / total for s in SEGMENTS]
