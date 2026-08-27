"""Risk scoring for IP-origin signals.

The output is a **risk signal with evidence**, never a verdict. A VPN address,
a datacenter address, even a foreign address, all have entirely ordinary
explanations: corporate egress, a privacy-conscious customer, a subscriber who
travels. So this module returns a 0-100 score and a list of plain-English
reasons, and the platform's fusion engine decides what that is worth alongside
everything else it knows.

Three rules keep the score honest:

1. **Unknown is not negative.** A provider that could not determine whether an
   address is a VPN contributes nothing, rather than contributing "not a VPN".
   The three-state truth from the provider survives all the way to here.
2. **Nothing single-signal reaches the top of the scale.** The heaviest
   individual weight is capped below 100, so an IP signal alone can never
   produce a maximum-priority subject. Corroboration has to come from
   elsewhere, which is the platform's design principle applied locally.
3. **Popular infrastructure is discounted, not counted.** Carrier-grade NAT is
   excluded upstream in feature computation, and shared-address weight decays
   with how many accounts sit on the address, because in India a shared mobile
   address means almost nothing.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any

from .features import IpFeatures
from .providers import CAT_DATACENTER, CAT_PROXY_POOL, CAT_TRUSTED, CAT_VPN, home_country

# Weights implementing the reference risk table. Each is the maximum points a
# signal can contribute; several scale with magnitude below that ceiling.
# Calibrated so that one signal the reference table calls High lands in the HIGH
# band on its own, and a Medium signal lands in MEDIUM. Combination is
# diminishing (see below), so signals still accumulate without any single one
# reaching certainty.
WEIGHTS: dict[str, float] = {
    "tor_exit_node":        58.0,   # High
    "impossible_travel":    56.0,   # High
    "ip_rotation":          55.0,   # High  (>5 distinct IPs in 10 min)
    "shared_ip":            52.0,   # High  (address across >10 accounts)
    "known_proxy_pool":     50.0,   # High - measured in our own telemetry
    "datacenter_asn":       38.0,   # Medium-High
    "provider_reputation":  32.0,   # scales with the provider's own score
    "outside_home_country": 26.0,   # Medium
    "vpn_provider":         24.0,   # Medium
    "asn_churn":            10.0,   # supporting signal
}

# The reference threshold is a count inside a fixed burst window, so it is
# applied as one: more than five distinct addresses inside ten minutes. The
# hourly rate is kept as a secondary, gentler trigger for slower rotation that
# never peaks inside a single burst window.
BURST_IP_TRIGGER = 5               # distinct addresses within burst_minutes
BURST_IP_SATURATE = 15
ROTATION_RATE_TRIGGER = 12.0       # distinct addresses per hour, observed span
ROTATION_RATE_SATURATE = 60.0
SHARED_IP_TRIGGER = 10             # accounts on one address
SHARED_IP_SATURATE = 40
ASN_CHURN_TRIGGER = 4


@dataclass
class RiskSignal:
    code: str
    weight: float
    severity: str
    text: str
    evidence: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _severity(points: float) -> str:
    if points >= 45:
        return "HIGH"
    if points >= 24:
        return "MEDIUM"
    return "LOW"


def _ramp(value: float, trigger: float, saturate: float) -> float:
    """0.0 below the trigger, rising linearly to 1.0 at saturation."""
    if value <= trigger:
        return 0.0
    if value >= saturate:
        return 1.0
    return (value - trigger) / (saturate - trigger)


def score_ip_risk(
    ip_features: IpFeatures | dict[str, Any] | None,
    ip_intel: dict[str, Any] | None,
    home: str | None = None,
) -> dict[str, Any]:
    """Combine enrichment and behaviour into a risk score with reasons.

    Either input may be absent: an address can be scored with no account
    context, and an account can be scored with no enrichment available.
    """
    home = home or home_country()
    feats = ip_features
    if isinstance(feats, dict):
        feats = _features_from_dict(feats)

    signals: list[RiskSignal] = []
    unknowns: list[str] = []
    intel = ip_intel or {}

    # ------------------------------------------------ enrichment signals
    if intel:
        if intel.get("is_tor") is True:
            signals.append(RiskSignal(
                "tor_exit_node", WEIGHTS["tor_exit_node"], "HIGH",
                "Session originated from a Tor exit node.",
                {"asn": intel.get("asn"), "source": intel.get("source")},
            ))
        elif intel.get("is_tor") is None:
            unknowns.append("Tor status could not be determined by this provider.")

        category = intel.get("asn_category")

        if category == CAT_PROXY_POOL:
            signals.append(RiskSignal(
                "known_proxy_pool", WEIGHTS["known_proxy_pool"], "HIGH",
                f"Address belongs to {intel.get('organization') or intel.get('asn')}, "
                f"a network observed operating as a rotating proxy pool.",
                {"asn": intel.get("asn"), "organization": intel.get("organization")},
            ))
        elif intel.get("is_datacenter") is True or category == CAT_DATACENTER:
            signals.append(RiskSignal(
                "datacenter_asn", WEIGHTS["datacenter_asn"], "MEDIUM",
                f"Address is hosting or datacenter infrastructure "
                f"({intel.get('organization') or intel.get('asn') or 'unknown operator'}), "
                f"which is unusual for a retail payment device.",
                {"asn": intel.get("asn"), "isp": intel.get("isp")},
            ))
        elif intel.get("is_vpn") is True or category == CAT_VPN:
            signals.append(RiskSignal(
                "vpn_provider", WEIGHTS["vpn_provider"], "MEDIUM",
                f"Address belongs to a commercial VPN operator "
                f"({intel.get('organization') or intel.get('asn')}). "
                f"VPN use is ordinary consumer behaviour and is weighted accordingly.",
                {"asn": intel.get("asn")},
            ))

        country = intel.get("country")
        if country and country != home:
            signals.append(RiskSignal(
                "outside_home_country", WEIGHTS["outside_home_country"], "MEDIUM",
                f"Session originated in {country}, outside the "
                f"{home}-only service area.",
                {"country": country, "city": intel.get("city")},
            ))
        elif not country:
            unknowns.append("Geolocation was not available for this address.")

        rep = intel.get("reputation_score")
        if rep is not None and rep > 0:
            pts = WEIGHTS["provider_reputation"] * min(1.0, float(rep) / 100.0)
            if pts >= 2.0:
                signals.append(RiskSignal(
                    "provider_reputation", round(pts, 1), _severity(pts),
                    f"External reputation score {rep:.0f}/100 reported by "
                    f"{intel.get('source')}.",
                    {"reputation_score": rep, "source": intel.get("source")},
                ))

        if intel.get("error"):
            unknowns.append(f"Enrichment incomplete: {intel['error']}")
    else:
        unknowns.append("No enrichment data was available for this address.")

    # ------------------------------------------------ behavioural signals
    if feats is not None and feats.session_count:
        burst = getattr(feats, "max_ips_in_burst", 0)
        burst_min = getattr(feats, "burst_minutes", 10)
        rate = feats.ip_rotation_rate
        if burst > BURST_IP_TRIGGER:
            pts = WEIGHTS["ip_rotation"] * (
                0.6 + 0.4 * _ramp(burst, BURST_IP_TRIGGER, BURST_IP_SATURATE)
            )
            signals.append(RiskSignal(
                "ip_rotation", round(pts, 1), _severity(pts),
                f"{burst} distinct addresses within {burst_min} minutes "
                f"({feats.distinct_ip_count_in_window} across "
                f"{feats.observed_span_minutes:.0f} minutes observed). Cell handover "
                f"and WiFi transitions do not produce this.",
                {
                    "max_ips_in_burst": burst,
                    "burst_minutes": burst_min,
                    "distinct_ip_count": feats.distinct_ip_count_in_window,
                    "rate_per_hour": rate,
                },
            ))
        elif rate > ROTATION_RATE_TRIGGER:
            pts = WEIGHTS["ip_rotation"] * 0.45 * (
                0.5 + 0.5 * _ramp(rate, ROTATION_RATE_TRIGGER, ROTATION_RATE_SATURATE)
            )
            signals.append(RiskSignal(
                "ip_rotation", round(pts, 1), _severity(pts),
                f"{feats.distinct_ip_count_in_window} distinct addresses over "
                f"{feats.observed_span_minutes:.0f} minutes ({rate:.0f} per hour), "
                f"above the peer baseline without forming a single burst.",
                {"distinct_ip_count": feats.distinct_ip_count_in_window,
                 "rate_per_hour": rate},
            ))

        if feats.is_impossible_travel and feats.travel_legs:
            leg = max(feats.travel_legs, key=lambda l: l.implied_kmh)
            signals.append(RiskSignal(
                "impossible_travel", WEIGHTS["impossible_travel"], "HIGH",
                f"Sessions from {leg.from_place or leg.from_ip} and "
                f"{leg.to_place or leg.to_ip} are {leg.distance_km:.0f} km apart "
                f"but only {leg.seconds // 60} minutes apart, implying "
                f"{leg.implied_kmh:.0f} km/h.",
                {"legs": [l.as_dict() for l in feats.travel_legs[:3]]},
            ))

        shared = feats.shared_ip_account_count
        if shared >= SHARED_IP_TRIGGER:
            pts = WEIGHTS["shared_ip"] * (
                0.6 + 0.4 * _ramp(shared, SHARED_IP_TRIGGER, SHARED_IP_SATURATE)
            )
            signals.append(RiskSignal(
                "shared_ip", round(pts, 1), _severity(pts),
                f"An address used by this account is shared with {shared - 1} other "
                f"accounts. Carrier-grade NAT ranges are excluded from this count.",
                {"peak_accounts_on_one_address": shared,
                 "addresses": feats.shared_ip_details[:3]},
            ))

        if feats.distinct_asn_count_in_window >= ASN_CHURN_TRIGGER:
            signals.append(RiskSignal(
                "asn_churn", WEIGHTS["asn_churn"], "LOW",
                f"Sessions span {feats.distinct_asn_count_in_window} distinct "
                f"autonomous systems in {feats.window_minutes} minutes.",
                {"distinct_asns": feats.distinct_asn_count_in_window},
            ))
    elif feats is not None and not feats.has_telemetry:
        unknowns.append(
            "No session telemetry exists for this account, so rotation, sharing "
            "and travel could not be evaluated."
        )

    # ------------------------------------------------------------ combine
    # Diminishing returns rather than a plain sum: five medium signals should
    # not add up to a certainty, and correlated signals (datacenter + foreign)
    # should not double-count.
    signals.sort(key=lambda s: -s.weight)
    score = 0.0
    remaining = 100.0
    for s in signals:
        take = s.weight * (remaining / 100.0)
        score += take
        remaining -= take

    risk_score = int(round(min(100.0, score)))

    return {
        "risk_score": risk_score,
        "band": _band(risk_score),
        "signals": [s.as_dict() for s in signals],
        "signal_count": len(signals),
        "unknowns": unknowns,
        "evaluated": {
            "enrichment": bool(intel) and not intel.get("error"),
            "behaviour": bool(feats and feats.session_count),
        },
        "disclaimer": (
            "IP-origin risk signal for use alongside other evidence. A VPN, "
            "datacenter or foreign address has ordinary legitimate explanations. "
            "This is not a determination of fraud."
        ),
    }


def _band(score: int) -> str:
    """Bands chosen so the reference table maps onto them directly: one High
    signal reaches HIGH, one Medium reaches MEDIUM."""
    if score >= 50:
        return "HIGH"
    if score >= 24:
        return "MEDIUM"
    if score >= 10:
        return "LOW"
    return "MINIMAL"


def _features_from_dict(d: dict[str, Any]) -> IpFeatures:
    from .features import TravelLeg

    legs = [TravelLeg(**l) if isinstance(l, dict) else l
            for l in d.get("travel_legs", [])]
    return IpFeatures(
        account_id=d.get("account_id", ""),
        window_minutes=d.get("window_minutes", 60),
        as_of_epoch=d.get("as_of_epoch", 0),
        session_count=d.get("session_count", 0),
        transaction_count_in_window=d.get("transaction_count_in_window", 0),
        distinct_ip_count_in_window=d.get("distinct_ip_count_in_window", 0),
        distinct_asn_count_in_window=d.get("distinct_asn_count_in_window", 0),
        ip_rotation_rate=d.get("ip_rotation_rate", 0.0),
        # These three must be carried across or the burst signal silently
        # vanishes whenever features round-trip through JSON, which is exactly
        # what the API does.
        max_ips_in_burst=d.get("max_ips_in_burst", 0),
        burst_minutes=d.get("burst_minutes", 10),
        observed_span_minutes=d.get("observed_span_minutes", 0.0),
        is_impossible_travel=d.get("is_impossible_travel", False),
        max_implied_speed_kmh=d.get("max_implied_speed_kmh"),
        travel_legs=legs,
        shared_ip_account_count=d.get("shared_ip_account_count", 0),
        shared_ip_details=d.get("shared_ip_details", []),
        addresses=d.get("addresses", []),
        has_telemetry=d.get("has_telemetry", True),
    )
