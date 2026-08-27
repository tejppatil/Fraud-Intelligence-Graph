"""Pydantic request and response models for the IP intelligence endpoint.

These are the API contract. Note the deliberate use of `bool | None` on every
provider verdict: FastAPI will serialise `None` as JSON `null`, which is what a
consumer needs in order to distinguish "the provider says this is not a VPN"
from "the provider could not tell". Typing these as plain `bool` would erase
that distinction at the API boundary.
"""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, field_validator


class IpEnrichRequest(BaseModel):
    ip_address: str = Field(..., description="IPv4 or IPv6 address to enrich",
                            examples=["103.21.244.10"])
    account_id: str | None = Field(
        None,
        description="Optional. When supplied, behavioural features (rotation, "
                    "sharing, impossible travel) are computed for this account.",
        examples=["A-004002"],
    )
    window_minutes: int = Field(
        60, ge=1, le=10080,
        description="Look-back window for behavioural features.",
    )
    force_refresh: bool = Field(
        False, description="Bypass the TTL cache and re-query the provider."
    )

    @field_validator("ip_address")
    @classmethod
    def _valid_ip(cls, v: str) -> str:
        import ipaddress

        v = v.strip()
        try:
            ipaddress.ip_address(v)
        except ValueError as exc:
            raise ValueError(f"{v!r} is not a valid IP address") from exc
        return v


class IpIntelSchema(BaseModel):
    ip_address: str
    asn: str | None = None
    isp: str | None = None
    organization: str | None = None
    country: str | None = None
    region: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    is_proxy: bool | None = None
    is_vpn: bool | None = None
    is_tor: bool | None = None
    is_datacenter: bool | None = None
    is_residential: bool | None = None
    reputation_score: float | None = None
    asn_category: str | None = None
    source: str = "unknown"
    lookup_ms: int | None = None
    error: str | None = None


class TravelLegSchema(BaseModel):
    from_ip: str
    to_ip: str
    from_place: str | None = None
    to_place: str | None = None
    distance_km: float
    seconds: int
    implied_kmh: float


class IpFeaturesSchema(BaseModel):
    account_id: str
    window_minutes: int
    as_of: str | None = None
    session_count: int = 0
    transaction_count_in_window: int = 0
    distinct_ip_count_in_window: int = 0
    distinct_asn_count_in_window: int = 0
    ip_rotation_rate: float = 0.0
    is_impossible_travel: bool = False
    max_implied_speed_kmh: float | None = None
    travel_legs: list[TravelLegSchema] = Field(default_factory=list)
    shared_ip_account_count: int = 0
    shared_ip_details: list[dict[str, Any]] = Field(default_factory=list)
    has_telemetry: bool = True


class RiskSignalSchema(BaseModel):
    code: str
    weight: float
    severity: str
    text: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class IpRiskSchema(BaseModel):
    risk_score: int = Field(..., ge=0, le=100)
    band: str
    signals: list[RiskSignalSchema] = Field(default_factory=list)
    signal_count: int = 0
    unknowns: list[str] = Field(default_factory=list)
    evaluated: dict[str, bool] = Field(default_factory=dict)
    disclaimer: str


class IpEnrichResponse(BaseModel):
    ip_address: str
    account_id: str | None = None
    intelligence: IpIntelSchema
    features: IpFeaturesSchema | None = None
    risk: IpRiskSchema
    cache: dict[str, Any] = Field(default_factory=dict)
    provider: str


class IpCacheStatsSchema(BaseModel):
    rows: int
    live: int
    expired: int
    by_provider: dict[str, int] = Field(default_factory=dict)
    session: dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int
    negative_ttl_seconds: int
