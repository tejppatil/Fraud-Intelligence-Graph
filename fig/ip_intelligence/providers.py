"""IP intelligence providers.

Three backends, all of which really execute:

``IPQualityScoreProvider``  live HTTP call to the IPQualityScore API. Needs
    ``IPQUALITYSCORE_API_KEY``. Returns proxy/VPN/Tor probabilities, a fraud
    score and ASN.

``MaxMindProvider``  offline lookup against self-hosted GeoLite2 ``.mmdb``
    databases via the ``geoip2`` reader. No network call, no per-query cost,
    no data leaving the machine, which is the right default when the input is
    a customer's address.

``StaticAsnProvider``  no external dependency at all. Resolves an address to an
    ASN by matching bundled CIDR prefixes, then classifies that ASN against
    ``asn_reference.json``. Always available, so enrichment degrades rather
    than failing.

A resolution note that matters for correctness: when a provider cannot
determine something, the field is ``None``, never ``False``. "Not a VPN" and
"we could not tell" are different facts, and collapsing them into ``False``
silently converts missing data into a negative finding.
"""
from __future__ import annotations

import ipaddress
import json
import os
import time
from dataclasses import dataclass, field, asdict
from functools import lru_cache
from pathlib import Path
from typing import Any

REFERENCE_PATH = Path(__file__).with_name("asn_reference.json")

# Categories carried through to scoring. Kept as constants so a typo is an
# ImportError rather than a silently missing signal.
CAT_TRUSTED = "trusted_in_isp"
CAT_DATACENTER = "datacenter_hosting"
CAT_VPN = "vpn_provider"
CAT_PROXY_POOL = "observed_proxy_pool"


@dataclass
class IpIntel:
    """Normalised enrichment result.

    Every provider returns this shape, so the scorer never needs to know which
    backend answered. ``source`` records which one did, because a signal from a
    live fraud API and a signal from a static prefix match do not deserve equal
    weight and the evidence trail should say which it was.
    """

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
    reputation_score: float | None = None   # 0-100, higher = worse
    asn_category: str | None = None
    source: str = "unknown"
    lookup_ms: int | None = None
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------- reference
@lru_cache(maxsize=1)
def load_reference() -> dict[str, Any]:
    return json.loads(REFERENCE_PATH.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _prefix_index() -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, str, str]]:
    """Flatten every bundled prefix into (network, asn, name, category).

    Sorted longest-prefix-first so a specific range wins over a broad one, the
    way real routing resolution behaves.
    """
    ref = load_reference()
    out: list[tuple[Any, str, str, str]] = []
    for category in (CAT_TRUSTED, CAT_DATACENTER, CAT_VPN, CAT_PROXY_POOL):
        for entry in ref.get(category, {}).get("entries", []):
            for cidr in entry.get("prefixes", []) or []:
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    continue
                out.append((net, entry["asn"], entry["name"], category))
    out.sort(key=lambda t: t[0].prefixlen, reverse=True)
    return out


@lru_cache(maxsize=2048)
def classify_asn(asn: str | None) -> tuple[str | None, str | None]:
    """Map an ASN to (category, provider name) using the static reference."""
    if not asn:
        return None, None
    key = asn.upper().strip()
    if not key.startswith("AS"):
        key = "AS" + key.lstrip("as")
    ref = load_reference()
    for category in (CAT_PROXY_POOL, CAT_VPN, CAT_DATACENTER, CAT_TRUSTED):
        for entry in ref.get(category, {}).get("entries", []):
            if entry["asn"].upper() == key:
                return category, entry["name"]
    return None, None


@lru_cache(maxsize=2048)
def asn_is_cgnat(asn: str | None) -> bool:
    """Whether this ASN is a carrier known to operate carrier-grade NAT.

    The reference records `cgnat_likely` on the Indian mobile carriers, and it
    is the single most important false-positive control in the digital layer: a
    CGNAT address is shared by thousands of unrelated subscribers, so a
    shared-address signal on one would implicate an entire city.

    `IpIntel` deliberately has no field for this -- it describes what a provider
    can observe about an address, and CGNAT is a property of the carrier -- so
    it is looked up separately at the point where an address is recorded.
    """
    if not asn:
        return False
    key = asn.upper().strip()
    if not key.startswith("AS"):
        key = "AS" + key.lstrip("as")
    for entry in load_reference().get(CAT_TRUSTED, {}).get("entries", []):
        if entry["asn"].upper() == key:
            return bool(entry.get("cgnat_likely"))
    return False


def home_country() -> str:
    return load_reference().get("home_country", "IN")


# --------------------------------------------------------------- providers
class Provider:
    name = "base"

    def available(self) -> bool:  # pragma: no cover - trivial
        return False

    def lookup(self, ip: str) -> IpIntel:  # pragma: no cover - interface
        raise NotImplementedError


class StaticAsnProvider(Provider):
    """Offline classification from bundled CIDR prefixes.

    This is the floor: it needs no key, no database file and no network. It
    cannot see Tor or reputation, and it says so by leaving those fields None
    rather than reporting a negative.
    """

    name = "static_asn"

    def available(self) -> bool:
        return True

    def lookup(self, ip: str) -> IpIntel:
        t0 = time.perf_counter()
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError as exc:
            return IpIntel(ip_address=ip, source=self.name, error=str(exc))

        for net, asn, provider_name, category in _prefix_index():
            if addr.version != net.version:
                continue
            if addr in net:
                return IpIntel(
                    ip_address=ip,
                    asn=asn,
                    isp=provider_name,
                    organization=provider_name,
                    country=self._country_for(category),
                    asn_category=category,
                    is_datacenter=category == CAT_DATACENTER,
                    is_vpn=category == CAT_VPN,
                    is_proxy=category in (CAT_VPN, CAT_PROXY_POOL),
                    is_residential=category == CAT_TRUSTED,
                    # Tor cannot be enumerated statically; unknown stays unknown.
                    is_tor=None,
                    source=self.name,
                    lookup_ms=int((time.perf_counter() - t0) * 1000),
                )

        return IpIntel(
            ip_address=ip,
            source=self.name,
            lookup_ms=int((time.perf_counter() - t0) * 1000),
            error="no bundled prefix matched; ASN unknown",
        )

    @staticmethod
    def _country_for(category: str) -> str | None:
        ref = load_reference()
        if category == CAT_TRUSTED:
            return ref.get("home_country")
        if category == CAT_PROXY_POOL:
            return None      # entries carry their own country; unknown per-IP
        return None


class MaxMindProvider(Provider):
    """Offline GeoLite2 lookup: City for geography, ASN for network.

    Point ``MAXMIND_DB_DIR`` at a directory holding ``GeoLite2-City.mmdb`` and
    ``GeoLite2-ASN.mmdb``. Anonymiser detection is a paid MaxMind database, so
    the free tier gives geography and ASN; the ASN is then classified against
    the static reference, which is where the proxy/VPN judgement comes from.
    """

    name = "maxmind"

    def __init__(self, db_dir: str | Path | None = None) -> None:
        self.db_dir = Path(db_dir or os.getenv("MAXMIND_DB_DIR", "data/geoip"))
        self._city = None
        self._asn = None
        self._anon = None

    def _open(self):
        if self._city is not None or self._asn is not None:
            return
        try:
            import geoip2.database
        except ImportError:
            return
        city = self.db_dir / "GeoLite2-City.mmdb"
        asn = self.db_dir / "GeoLite2-ASN.mmdb"
        anon = self.db_dir / "GeoIP2-Anonymous-IP.mmdb"
        if city.exists():
            self._city = geoip2.database.Reader(str(city))
        if asn.exists():
            self._asn = geoip2.database.Reader(str(asn))
        if anon.exists():                     # paid database, used when present
            self._anon = geoip2.database.Reader(str(anon))

    def available(self) -> bool:
        self._open()
        return self._city is not None or self._asn is not None

    def lookup(self, ip: str) -> IpIntel:
        t0 = time.perf_counter()
        self._open()
        if self._city is None and self._asn is None:
            return IpIntel(
                ip_address=ip, source=self.name,
                error=f"no GeoLite2 database found in {self.db_dir}",
            )

        import geoip2.errors

        out = IpIntel(ip_address=ip, source=self.name)
        try:
            if self._asn is not None:
                r = self._asn.asn(ip)
                out.asn = f"AS{r.autonomous_system_number}"
                out.isp = r.autonomous_system_organization
                out.organization = r.autonomous_system_organization
        except (geoip2.errors.AddressNotFoundError, ValueError):
            pass

        try:
            if self._city is not None:
                r = self._city.city(ip)
                out.country = r.country.iso_code
                out.region = (r.subdivisions.most_specific.name
                              if r.subdivisions else None)
                out.city = r.city.name
                out.latitude = r.location.latitude
                out.longitude = r.location.longitude
        except (geoip2.errors.AddressNotFoundError, ValueError):
            pass

        try:
            if self._anon is not None:
                a = self._anon.anonymous_ip(ip)
                out.is_vpn = bool(a.is_anonymous_vpn)
                out.is_tor = bool(a.is_tor_exit_node)
                out.is_datacenter = bool(a.is_hosting_provider)
                out.is_proxy = bool(a.is_public_proxy or a.is_anonymous_vpn)
        except (geoip2.errors.AddressNotFoundError, ValueError):
            pass

        # Fill the classification gap from the static reference: the free
        # GeoLite2 tier has no anonymiser data, but knowing the ASN is enough
        # to say whether the network is a datacenter or a VPN operator.
        category, provider_name = classify_asn(out.asn)
        if category:
            out.asn_category = category
            if out.is_datacenter is None:
                out.is_datacenter = category == CAT_DATACENTER
            if out.is_vpn is None:
                out.is_vpn = category == CAT_VPN
            if out.is_proxy is None:
                out.is_proxy = category in (CAT_VPN, CAT_PROXY_POOL)
            if out.is_residential is None:
                out.is_residential = category == CAT_TRUSTED
            out.organization = out.organization or provider_name

        out.lookup_ms = int((time.perf_counter() - t0) * 1000)
        return out

    def close(self) -> None:
        for reader in (self._city, self._asn, self._anon):
            if reader is not None:
                reader.close()
        self._city = self._asn = self._anon = None


class IPQualityScoreProvider(Provider):
    """Live IPQualityScore lookup.

    The only backend that sees Tor exit nodes and a live reputation score.
    Costs a request against the quota, which is exactly why the cache in
    ``cache.py`` sits in front of it.
    """

    name = "ipqualityscore"
    ENDPOINT = "https://ipqualityscore.com/api/json/ip"

    def __init__(self, api_key: str | None = None, timeout: float = 6.0) -> None:
        self.api_key = api_key or os.getenv("IPQUALITYSCORE_API_KEY", "")
        self.timeout = timeout

    def available(self) -> bool:
        return bool(self.api_key)

    def lookup(self, ip: str) -> IpIntel:
        t0 = time.perf_counter()
        if not self.api_key:
            return IpIntel(ip_address=ip, source=self.name,
                           error="IPQUALITYSCORE_API_KEY is not set")
        try:
            import requests
        except ImportError:
            return IpIntel(ip_address=ip, source=self.name,
                           error="requests is not installed")

        try:
            resp = requests.get(
                f"{self.ENDPOINT}/{self.api_key}/{ip}",
                params={"strictness": 1, "allow_public_access_points": "true"},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            d = resp.json()
        except Exception as exc:                      # network, quota, parse
            return IpIntel(ip_address=ip, source=self.name, error=str(exc),
                           lookup_ms=int((time.perf_counter() - t0) * 1000))

        if not d.get("success", False):
            return IpIntel(ip_address=ip, source=self.name,
                           error=d.get("message", "provider reported failure"),
                           lookup_ms=int((time.perf_counter() - t0) * 1000))

        asn_raw = d.get("ASN")
        asn = f"AS{asn_raw}" if asn_raw else None
        category, _ = classify_asn(asn)
        return IpIntel(
            ip_address=ip,
            asn=asn,
            isp=d.get("ISP"),
            organization=d.get("organization"),
            country=d.get("country_code"),
            region=d.get("region"),
            city=d.get("city"),
            latitude=d.get("latitude"),
            longitude=d.get("longitude"),
            is_proxy=d.get("proxy"),
            is_vpn=d.get("vpn"),
            is_tor=d.get("tor"),
            # IPQS exposes hosting under two keys depending on plan
            is_datacenter=d.get("is_datacenter", d.get("hosting")),
            is_residential=(d.get("connection_type") == "Residential"
                            if d.get("connection_type") else None),
            reputation_score=float(d["fraud_score"]) if d.get("fraud_score") is not None else None,
            asn_category=category,
            source=self.name,
            lookup_ms=int((time.perf_counter() - t0) * 1000),
        )


# ------------------------------------------------------------- selection
PROVIDERS: dict[str, type[Provider]] = {
    StaticAsnProvider.name: StaticAsnProvider,
    MaxMindProvider.name: MaxMindProvider,
    IPQualityScoreProvider.name: IPQualityScoreProvider,
}


def build_provider(name: str | None = None) -> Provider:
    """Instantiate the configured provider, falling back to the offline one.

    ``IP_INTEL_PROVIDER`` selects the backend. ``auto`` prefers the richest
    backend that is actually usable, so a machine with no key and no database
    still enriches rather than erroring.
    """
    choice = (name or os.getenv("IP_INTEL_PROVIDER", "auto")).lower().strip()

    if choice == "auto":
        for candidate in (IPQualityScoreProvider(), MaxMindProvider()):
            if candidate.available():
                return candidate
        return StaticAsnProvider()

    cls = PROVIDERS.get(choice)
    if cls is None:
        raise ValueError(
            f"unknown IP_INTEL_PROVIDER {choice!r}; "
            f"expected one of {sorted(PROVIDERS)} or 'auto'"
        )
    provider = cls()
    if not provider.available():
        # Say what happened rather than silently substituting a weaker answer.
        fallback = StaticAsnProvider()
        fallback._downgraded_from = choice          # type: ignore[attr-defined]
        return fallback
    return provider


def enrich_ip(ip_address: str, provider: Provider | None = None) -> dict[str, Any]:
    """Enrich one address, normalised to the common shape.

    This is the function the rest of the platform calls. Caching lives in
    ``cache.py`` so that this stays a pure lookup.
    """
    p = provider or build_provider()
    result = p.lookup(ip_address)
    if result.asn and not result.asn_category:
        category, provider_name = classify_asn(result.asn)
        result.asn_category = category
        result.organization = result.organization or provider_name
    return result.as_dict()
