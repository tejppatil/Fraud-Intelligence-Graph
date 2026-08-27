"""Tests for the IP intelligence module."""
from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fig.db.store import Store                                    # noqa: E402
from fig.ip_intelligence import (                                 # noqa: E402
    IpIntelligenceCache,
    StaticAsnProvider,
    classify_asn,
    compute_ip_features,
    enrich_ip,
    haversine_km,
    score_ip_risk,
)
from fig.ip_intelligence.features import (                        # noqa: E402
    MIN_RATE_SPAN_SECONDS,
    _max_ips_in_burst,
)
from fig.risk.fusion import FusionEngine                          # noqa: E402
from scripts.generate_synthetic_ip_data import build              # noqa: E402


@pytest.fixture(scope="module")
def store(tmp_path_factory) -> Store:
    s = Store(tmp_path_factory.mktemp("ipdb") / "ip.db")
    s.reset()
    build(s, seed=99)
    return s


# ------------------------------------------------------------- providers
def test_static_provider_resolves_known_prefixes():
    r = enrich_ip("103.21.244.10", StaticAsnProvider())
    assert r["asn"] == "AS13335"
    assert r["asn_category"] == "datacenter_hosting"
    assert r["is_datacenter"] is True


def test_static_provider_resolves_indian_isp():
    r = enrich_ip("49.36.12.7", StaticAsnProvider())
    assert r["asn_category"] == "trusted_in_isp"
    assert r["is_residential"] is True


def test_unknown_address_reports_unknown_not_false():
    """The three-state truth has to survive: an unresolvable address must not
    come back asserting it is not a VPN."""
    r = enrich_ip("198.51.100.7", StaticAsnProvider())
    assert r["asn"] is None
    assert r["is_vpn"] is None
    assert r["is_datacenter"] is None
    assert r["error"]


def test_tor_is_never_asserted_false_offline():
    """The offline provider cannot enumerate Tor exits, so it must leave the
    field unknown rather than reporting a negative."""
    for ip in ("103.21.244.10", "49.36.12.7", "138.199.44.9"):
        assert enrich_ip(ip, StaticAsnProvider())["is_tor"] is None


def test_invalid_address_is_an_error_not_a_crash():
    r = enrich_ip("not-an-ip", StaticAsnProvider())
    assert r["error"]


def test_classify_asn_accepts_bare_numbers():
    assert classify_asn("13335")[0] == "datacenter_hosting"
    assert classify_asn("AS13335")[0] == "datacenter_hosting"
    assert classify_asn(None) == (None, None)


# -------------------------------------------------------------- geometry
def test_haversine_matches_known_distance():
    # Mumbai to Delhi is about 1150 km
    d = haversine_km(19.0760, 72.8777, 28.6139, 77.2090)
    assert 1100 < d < 1200


def test_haversine_zero_for_same_point():
    assert haversine_km(19.076, 72.877, 19.076, 72.877) == pytest.approx(0.0, abs=1e-6)


def test_burst_counter_finds_the_peak():
    rows = [{"started_epoch": t, "ip_id": f"IP{i}"}
            for i, t in enumerate([0, 60, 120, 180, 240, 3600, 3660])]
    # first five fall inside ten minutes, the last two are an hour later
    assert _max_ips_in_burst(rows, 600) == 5


def test_burst_counter_handles_missing_addresses():
    assert _max_ips_in_burst([{"started_epoch": 0, "ip_id": None}], 600) == 0


# -------------------------------------------------------------- features
def test_rotation_rate_is_zero_for_a_single_address(store):
    """A single session must not divide by a near-zero span and report
    thousands of addresses per hour, which would flag every ordinary user."""
    feats = compute_ip_features(store, "IPX-NORM-001", time_window_minutes=60)
    assert feats.distinct_ip_count_in_window <= 1
    assert feats.ip_rotation_rate == 0.0


def test_rotation_detected_for_proxy_cohort(store):
    feats = compute_ip_features(store, "IPX-ROT-032", time_window_minutes=60)
    assert feats.distinct_ip_count_in_window >= 8
    assert feats.max_ips_in_burst > 5
    assert feats.ip_rotation_rate > 0
    assert feats.observed_span_minutes >= MIN_RATE_SPAN_SECONDS / 60


def test_impossible_travel_detected(store):
    feats = compute_ip_features(store, "IPX-TRV-038", time_window_minutes=180)
    assert feats.is_impossible_travel
    assert feats.travel_legs
    assert feats.max_implied_speed_kmh > 1000


def test_no_impossible_travel_for_stationary_account(store):
    feats = compute_ip_features(store, "IPX-NORM-002", time_window_minutes=1440)
    assert not feats.is_impossible_travel


def test_shared_address_counted(store):
    feats = compute_ip_features(store, "IPX-SHR-042", time_window_minutes=1440)
    assert feats.shared_ip_account_count >= 10


def test_cgnat_excluded_from_sharing_by_default(store):
    """A shared mobile address in India means almost nothing, so CGNAT ranges
    must not drive the sharing signal unless explicitly asked for."""
    default = compute_ip_features(store, "IPX-NORM-001", time_window_minutes=1440)
    included = compute_ip_features(store, "IPX-NORM-001",
                                   time_window_minutes=1440,
                                   cgnat_counts_as_shared=True)
    assert default.shared_ip_account_count <= included.shared_ip_account_count


def test_account_with_no_telemetry_says_so(store):
    feats = compute_ip_features(store, "does-not-exist", time_window_minutes=60)
    assert feats.session_count == 0
    assert feats.has_telemetry is False


# --------------------------------------------------------------- scoring
def test_normal_traffic_scores_minimal(store):
    feats = compute_ip_features(store, "IPX-NORM-001", time_window_minutes=60)
    intel = enrich_ip(feats.addresses[0], StaticAsnProvider())
    risk = score_ip_risk(feats, intel)
    assert risk["risk_score"] == 0
    assert risk["band"] == "MINIMAL"


def test_rotating_proxy_scores_high(store):
    feats = compute_ip_features(store, "IPX-ROT-032", time_window_minutes=60)
    intel = enrich_ip(feats.addresses[0], StaticAsnProvider())
    risk = score_ip_risk(feats, intel)
    assert risk["band"] == "HIGH"
    assert {s["code"] for s in risk["signals"]} >= {"known_proxy_pool", "ip_rotation"}


def test_cohorts_are_ordered_correctly(store):
    """The corporate-VPN cohort is the deliberate false positive: datacenter
    egress that is entirely benign. It must score below the fraud cohorts."""
    def mean(prefix: str) -> float:
        ids = [r[0] for r in store.query(
            "SELECT account_id FROM accounts WHERE account_id LIKE ?",
            (f"IPX-{prefix}-%",))]
        scores = []
        for a in ids:
            f = compute_ip_features(store, a, time_window_minutes=60)
            i = enrich_ip(f.addresses[0], StaticAsnProvider()) if f.addresses else {}
            scores.append(score_ip_risk(f, i)["risk_score"])
        return sum(scores) / max(1, len(scores))

    normal = mean("NORM")
    corporate = mean("CORP")
    rotating = mean("ROT")
    assert normal < corporate < rotating


def test_score_never_returns_a_verdict(store):
    feats = compute_ip_features(store, "IPX-ROT-032", time_window_minutes=60)
    risk = score_ip_risk(feats, enrich_ip(feats.addresses[0], StaticAsnProvider()))
    assert "is_fraud" not in risk
    assert "verdict" not in risk
    assert "not a determination of fraud" in risk["disclaimer"].lower()


def test_every_signal_carries_readable_text(store):
    feats = compute_ip_features(store, "IPX-TRV-038", time_window_minutes=180)
    risk = score_ip_risk(feats, {})
    for s in risk["signals"]:
        assert s["text"] and len(s["text"]) > 20
        assert s["severity"] in {"LOW", "MEDIUM", "HIGH"}


def test_missing_enrichment_is_recorded_as_unknown(store):
    feats = compute_ip_features(store, "IPX-NORM-001", time_window_minutes=60)
    risk = score_ip_risk(feats, None)
    assert any("No enrichment" in u for u in risk["unknowns"])
    assert risk["evaluated"]["enrichment"] is False


def test_scoring_accepts_a_plain_dict(store):
    feats = compute_ip_features(store, "IPX-ROT-032", time_window_minutes=60)
    from_obj = score_ip_risk(feats, {})["risk_score"]
    from_dict = score_ip_risk(feats.as_dict(), {})["risk_score"]
    assert from_obj == from_dict


# ----------------------------------------------------------------- cache
def test_cache_hit_avoids_a_second_lookup(store):
    cache = IpIntelligenceCache(store, provider=StaticAsnProvider())
    cache.enrich("103.21.244.10", force_refresh=True)
    before = cache.stats.misses
    second = cache.enrich("103.21.244.10")
    assert second["_cache"]["hit"] is True
    assert cache.stats.misses == before
    assert cache.stats.hits >= 1


def test_expired_entry_is_refetched(store):
    cache = IpIntelligenceCache(store, provider=StaticAsnProvider(), ttl_seconds=1)
    cache.enrich("104.16.0.1", force_refresh=True)
    past = int(time.time()) + 5
    assert cache.get_cached("104.16.0.1", now=past) is None


def test_failed_lookup_gets_the_short_negative_ttl(store):
    cache = IpIntelligenceCache(store, provider=StaticAsnProvider(),
                                ttl_seconds=86400, negative_ttl_seconds=60)
    cache.enrich("198.51.100.99", force_refresh=True)
    row = store.one(
        "SELECT expires_epoch - fetched_epoch AS ttl FROM ip_intelligence_cache "
        "WHERE ip_address = ?", ("198.51.100.99",))
    assert row["ttl"] == 60


def test_cache_records_which_provider_answered(store):
    cache = IpIntelligenceCache(store, provider=StaticAsnProvider())
    cache.enrich("172.64.0.1", force_refresh=True)
    assert store.scalar(
        "SELECT provider FROM ip_intelligence_cache WHERE ip_address = ?",
        ("172.64.0.1",)) == "static_asn"


def test_purge_removes_only_expired(store):
    cache = IpIntelligenceCache(store, provider=StaticAsnProvider(), ttl_seconds=1)
    cache.enrich("45.32.0.1", force_refresh=True)
    live = store.count("ip_intelligence_cache")
    removed = cache.purge_expired(now=int(time.time()) + 10)
    assert removed >= 1
    assert store.count("ip_intelligence_cache") == live - removed


# ---------------------------------------------------------------- fusion
def test_ip_risk_enters_fusion_as_its_own_component(store):
    feats = compute_ip_features(store, "IPX-ROT-032", time_window_minutes=60)
    risk = score_ip_risk(feats, enrich_ip(feats.addresses[0], StaticAsnProvider()))

    fused = FusionEngine().fuse(
        "IPX-ROT-032", {"as_of_epoch": feats.as_of_epoch}, [], [], "test", ip_risk=risk
    )
    assert fused.components["ip_origin"]["available"] is True
    assert fused.components["ip_origin"]["score"] == risk["risk_score"]
    assert any(s.source.startswith("ip:") for s in fused.signals)
    assert fused.priority > 0


def test_absent_ip_risk_leaves_the_component_unavailable(store):
    fused = FusionEngine().fuse(
        "IPX-NORM-001", {"as_of_epoch": 0}, [], [], "test", ip_risk=None
    )
    assert fused.components["ip_origin"]["available"] is False
    assert fused.components["ip_origin"]["score"] is None
