"""Behavioural IP features computed from the platform's own data.

No external service is involved here. These are the signals that need no
provider at all: rotation rate, address sharing across accounts, and
impossible travel.

**Where the addresses come from.** A transaction record does not carry the
originating client address, and no payment scheme puts one there: the address
is observed at the authentication and session layer and joined to the payment
by session. That is why these queries read `sessions` joined to
`ip_addresses`, and correlate against `transactions` by account and time
window rather than expecting an `ip` column on the payment itself. Modelling it
the other way round produces a system that cannot be deployed against a real
core banking feed.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, asdict, field
from typing import Any

from ..db.store import Store, epoch_to_iso

EARTH_RADIUS_KM = 6371.0

# Above this, travel between two observations is physically implausible for a
# person. Commercial flight cruise is ~900 km/h; the allowance covers airport
# transit and coarse city-level geolocation error.
IMPLAUSIBLE_SPEED_KMH = 1000.0

# Geolocation at city level is routinely tens of kilometres out, so short hops
# are never treated as travel at all.
MIN_TRAVEL_DISTANCE_KM = 120.0

# The reference threshold is expressed as ">5 distinct addresses in 10 minutes",
# so the burst window is measured directly rather than inferred from a rate over
# the whole look-back. A rate averaged across a 60-minute window dilutes a
# 20-minute burst until it disappears, which is precisely the pattern of
# interest.
BURST_MINUTES = 10

# Below this observed span a rate is meaningless: dividing two sessions a few
# seconds apart by the elapsed time yields an absurd hourly figure. The burst
# counter above is the correct instrument at that timescale.
MIN_RATE_SPAN_SECONDS = 120


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance between two points in kilometres."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlam = math.radians(lon2 - lon1)
    a = (math.sin(dphi / 2) ** 2
         + math.cos(p1) * math.cos(p2) * math.sin(dlam / 2) ** 2)
    return 2 * EARTH_RADIUS_KM * math.asin(math.sqrt(a))


@dataclass
class TravelLeg:
    from_ip: str
    to_ip: str
    from_place: str | None
    to_place: str | None
    distance_km: float
    seconds: int
    implied_kmh: float

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IpFeatures:
    account_id: str
    window_minutes: int
    as_of_epoch: int
    session_count: int = 0
    transaction_count_in_window: int = 0
    distinct_ip_count_in_window: int = 0
    distinct_asn_count_in_window: int = 0
    ip_rotation_rate: float = 0.0          # distinct addresses per hour, over
                                           # the observed span, not the window
    max_ips_in_burst: int = 0              # most distinct addresses inside any
                                           # BURST_MINUTES sub-window
    burst_minutes: int = 10
    observed_span_minutes: float = 0.0
    is_impossible_travel: bool = False
    max_implied_speed_kmh: float | None = None
    travel_legs: list[TravelLeg] = field(default_factory=list)
    shared_ip_account_count: int = 0       # peak accounts on any one address
    shared_ip_details: list[dict[str, Any]] = field(default_factory=list)
    addresses: list[str] = field(default_factory=list)
    has_telemetry: bool = True

    def as_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["travel_legs"] = [l.as_dict() if hasattr(l, "as_dict") else l
                            for l in self.travel_legs]
        d["as_of"] = epoch_to_iso(self.as_of_epoch) if self.as_of_epoch else None
        return d


def compute_ip_features(
    store: Store,
    account_id: str,
    time_window_minutes: int = 60,
    as_of_epoch: int | None = None,
    cgnat_counts_as_shared: bool = False,
) -> IpFeatures:
    """Compute behavioural IP features for one account over a window.

    `cgnat_counts_as_shared` defaults to False for a reason that matters in
    India specifically: carrier-grade NAT puts thousands of unrelated mobile
    subscribers behind one address, so counting those as "shared" would flag
    most of the country. Only addresses that are not CGNAT are counted toward
    the sharing signal.
    """
    if as_of_epoch is None:
        as_of_epoch = store.scalar(
            "SELECT MAX(started_epoch) FROM sessions WHERE account_id = ?",
            (account_id,),
        ) or store.scalar("SELECT MAX(ts_epoch) FROM transactions") or 0

    window_seconds = time_window_minutes * 60
    t0 = as_of_epoch - window_seconds

    feats = IpFeatures(
        account_id=account_id,
        window_minutes=time_window_minutes,
        as_of_epoch=int(as_of_epoch),
    )

    rows = store.query(
        """SELECT s.session_id, s.started_epoch, s.ip_id,
                  i.ip_address, i.asn, i.latitude, i.longitude,
                  i.geo_city, i.geo_region, i.geo_country, i.cgnat_suspected
           FROM sessions s
           LEFT JOIN ip_addresses i ON i.ip_id = s.ip_id
           WHERE s.account_id = ?
             AND s.started_epoch >  ?
             AND s.started_epoch <= ?
           ORDER BY s.started_epoch""",
        (account_id, t0, as_of_epoch),
    )

    feats.session_count = len(rows)
    if not rows:
        feats.has_telemetry = bool(
            store.scalar("SELECT COUNT(*) FROM sessions WHERE account_id = ?",
                         (account_id,))
        )
        return feats

    feats.transaction_count_in_window = int(store.scalar(
        """SELECT COUNT(*) FROM transactions
           WHERE (src_account_id = ? OR dst_account_id = ?)
             AND ts_epoch > ? AND ts_epoch <= ?""",
        (account_id, account_id, t0, as_of_epoch),
    ) or 0)

    seen_ips: list[str] = []
    seen_asns: set[str] = set()
    for r in rows:
        if r["ip_id"]:
            if r["ip_id"] not in seen_ips:
                seen_ips.append(r["ip_id"])
            if r["asn"]:
                seen_asns.add(r["asn"])

    feats.distinct_ip_count_in_window = len(seen_ips)
    feats.distinct_asn_count_in_window = len(seen_asns)
    feats.addresses = [r["ip_address"] for r in rows if r["ip_address"]][:50]

    # Rate over the span actually observed, not the window requested: a burst of
    # twelve addresses inside twenty minutes is a rate of 36/hour, and dividing
    # by a 60-minute window would report it as 12/hour and hide it.
    #
    # Two guards, both of which matter. Rotation is undefined below two distinct
    # addresses -- one address is the *absence* of rotation, not an infinite
    # rate. And a span shorter than MIN_RATE_SPAN_SECONDS would divide by
    # almost zero, turning a single session into thousands of addresses per
    # hour and flagging every ordinary customer.
    span_seconds = rows[-1]["started_epoch"] - rows[0]["started_epoch"]
    feats.observed_span_minutes = round(span_seconds / 60.0, 2)
    if len(seen_ips) >= 2 and span_seconds >= MIN_RATE_SPAN_SECONDS:
        feats.ip_rotation_rate = round(len(seen_ips) / (span_seconds / 3600.0), 2)
    else:
        feats.ip_rotation_rate = 0.0
    feats.burst_minutes = BURST_MINUTES
    feats.max_ips_in_burst = _max_ips_in_burst(rows, BURST_MINUTES * 60)

    _impossible_travel(rows, feats)
    _shared_addresses(store, seen_ips, feats, cgnat_counts_as_shared)
    return feats


def _max_ips_in_burst(rows: list, span_seconds: int) -> int:
    """Most distinct addresses seen inside any window of `span_seconds`.

    Two pointers over the time-ordered sessions; the answer is the peak, which
    is what the reference threshold is asking about.
    """
    stamps = [(r["started_epoch"], r["ip_id"]) for r in rows if r["ip_id"]]
    if not stamps:
        return 0
    best, lo = 0, 0
    for hi in range(len(stamps)):
        while stamps[hi][0] - stamps[lo][0] > span_seconds:
            lo += 1
        best = max(best, len({ip for _, ip in stamps[lo:hi + 1]}))
    return best


def _impossible_travel(rows: list, feats: IpFeatures) -> None:
    """Flag consecutive observations that no person could have travelled between.

    Only consecutive pairs with real coordinates on both sides are considered.
    A missing coordinate produces no leg rather than a default of zero, because
    a distance of zero would silently read as "same place".
    """
    prev = None
    max_speed = 0.0
    for r in rows:
        if r["latitude"] is None or r["longitude"] is None:
            continue
        cur = (float(r["latitude"]), float(r["longitude"]),
               int(r["started_epoch"]), r["ip_address"],
               r["geo_city"] or r["geo_region"] or r["geo_country"])
        if prev is not None:
            dist = haversine_km(prev[0], prev[1], cur[0], cur[1])
            dt = max(1, cur[2] - prev[2])
            speed = dist / (dt / 3600.0)
            if dist >= MIN_TRAVEL_DISTANCE_KM and speed > IMPLAUSIBLE_SPEED_KMH:
                feats.travel_legs.append(
                    TravelLeg(
                        from_ip=prev[3], to_ip=cur[3],
                        from_place=prev[4], to_place=cur[4],
                        distance_km=round(dist, 1),
                        seconds=int(dt),
                        implied_kmh=round(speed, 1),
                    )
                )
                max_speed = max(max_speed, speed)
        prev = cur

    feats.is_impossible_travel = bool(feats.travel_legs)
    feats.max_implied_speed_kmh = round(max_speed, 1) if max_speed else None


def _shared_addresses(
    store: Store, ip_ids: list[str], feats: IpFeatures, include_cgnat: bool
) -> None:
    """Count unrelated accounts observed on the same addresses."""
    if not ip_ids:
        return
    placeholders = ",".join("?" * len(ip_ids))
    params: list[Any] = list(ip_ids)
    cgnat_clause = "" if include_cgnat else " AND COALESCE(i.cgnat_suspected, 0) = 0"

    rows = store.query(
        f"""SELECT s.ip_id, i.ip_address, i.asn, i.cgnat_suspected,
                   COUNT(DISTINCT s.account_id) AS accounts
            FROM sessions s
            LEFT JOIN ip_addresses i ON i.ip_id = s.ip_id
            WHERE s.ip_id IN ({placeholders}){cgnat_clause}
            GROUP BY s.ip_id
            HAVING accounts > 1
            ORDER BY accounts DESC
            LIMIT 20""",
        params,
    )
    if not rows:
        return
    feats.shared_ip_account_count = int(rows[0]["accounts"])
    feats.shared_ip_details = [
        {
            "ip_address": r["ip_address"],
            "asn": r["asn"],
            "account_count": int(r["accounts"]),
            "cgnat": bool(r["cgnat_suspected"]),
        }
        for r in rows[:10]
    ]
