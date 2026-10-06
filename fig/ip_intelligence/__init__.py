"""IP-origin intelligence.

Produces a risk *signal* about where a session came from, never a verdict. The
module has three independent halves that can each work without the others:

    providers.py   enrichment from IPQualityScore, offline MaxMind GeoLite2, or
                   bundled ASN prefixes. Degrades rather than failing.
    features.py    behaviour computed from our own data: rotation rate, address
                   sharing, impossible travel. No external service involved.
    scoring.py     combines both into 0-100 plus plain-English reasons.

Everything it emits is consumed by the platform's existing risk fusion engine
as one more component, weighted for reliability alongside the rule engine and
the graph. It does not decide anything on its own.
"""

from .cache import IpIntelligenceCache
from .features import IpFeatures, compute_ip_features, haversine_km
from .providers import (
    IPQualityScoreProvider,
    asn_is_cgnat,
    MaxMindProvider,
    StaticAsnProvider,
    build_provider,
    classify_asn,
    enrich_ip,
    home_country,
)
from .scoring import score_ip_risk

__all__ = [
    "IpIntelligenceCache",
    "IpFeatures",
    "compute_ip_features",
    "haversine_km",
    "IPQualityScoreProvider",
    "asn_is_cgnat",
    "MaxMindProvider",
    "StaticAsnProvider",
    "build_provider",
    "classify_asn",
    "enrich_ip",
    "home_country",
    "score_ip_risk",
]
