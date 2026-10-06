"""Access policy: the payments the service refuses before weighing anything.

Everything else in `fig.risk` is evidence. A VPN address, a foreign address, a
datacenter address -- the IP-origin scorer weighs each as a signal with an
ordinary legitimate explanation, and that remains correct *as evidence*.

This module is a different kind of thing. It is the service's operating rule
about where payments may be made from, of the sort a bank publishes in its
terms: payments are accepted from within the service country, over a
connection that is not deliberately anonymised. A payment outside that rule is
refused however clean the rest of it looks, and the refusal is a statement
about the connection, not about the person.

Three properties are enforced here rather than hoped for:

**Nothing moves.** A block is a DECLINED (or, for an unknown country, a HELD)
decision recorded through the ordinary decision path, so the ledger status,
the balance and the workbench all follow from one place.

**Unknown is not clean.** When the country cannot be established the payment
is held for review, not waved through. In `cloudflare` mode every genuine
payment arrives with an edge-supplied country, so its absence is itself
unusual.

**The platform does not claim a check it could not make.** VPN detection is
only as good as the provider behind it. Without an IPQualityScore key the
answer comes from a bundled list of prefixes, and a payment that passes under
that is recorded as "VPN check limited", never as "not a VPN". Not indicated is
not the same as confirmed absent -- the three-state rule the rest of the
platform already follows.
"""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from typing import Any

PASS = "PASS"
HELD = "HELD"
DECLINED = "DECLINED"

GEO_BLOCKED = "GEO_BLOCKED"
ANONYMISER_BLOCKED = "ANONYMISER_BLOCKED"
GEO_UNKNOWN = "GEO_UNKNOWN"

#: Providers whose answer can actually see VPNs and proxies. The bundled prefix
#: list and MaxMind's free databases cannot, and are reported as LIMITED.
FULL_VPN_PROVIDERS = frozenset({"ipqualityscore"})

#: `ip_addresses.network_type` values that are anonymising by construction.
_ANONYMISING_TYPES = {"vpn_provider": "is_vpn", "observed_proxy_pool": "is_proxy",
                      "tor": "is_tor", "datacenter_hosting": "is_datacenter",
                      "datacenter": "is_datacenter"}

_COUNTRY_NAMES = {"IN": "India"}

MESSAGES = {
    GEO_BLOCKED: ("Payments can only be made from within {allowed}. This "
                  "connection appears to be from {country}. No money has left "
                  "your account."),
    ANONYMISER_BLOCKED: ("Payments can't be made over a VPN, proxy or Tor "
                         "connection. Turn it off and try again. No money has "
                         "left your account."),
    GEO_UNKNOWN: ("We couldn't confirm where this payment was made from, so "
                  "it's paused for a quick security check. The money is "
                  "reserved and hasn't left your account."),
}


def _flag(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw not in ("0", "false", "no", "off")


@dataclass(frozen=True)
class PolicyConfig:
    block_anonymisers: bool = True
    allowed_countries: frozenset[str] = frozenset({"IN"})
    hold_unknown_country: bool = True
    trusted_proxy: str = "none"

    @classmethod
    def from_env(cls) -> PolicyConfig:
        """Read at call time, so a change to `.env` needs no code change."""
        countries = os.getenv("FIG_ALLOWED_COUNTRIES", "IN")
        proxy = os.getenv("FIG_TRUSTED_PROXY", "none").strip().lower()
        return cls(
            block_anonymisers=_flag("FIG_BLOCK_ANONYMISERS", True),
            allowed_countries=frozenset(
                c.strip().upper() for c in countries.split(",") if c.strip()
            ),
            hold_unknown_country=_flag("FIG_HOLD_UNKNOWN_COUNTRY", True),
            trusted_proxy=proxy if proxy in ("none", "cloudflare") else "none",
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "block_anonymisers": self.block_anonymisers,
            "allowed_countries": sorted(self.allowed_countries),
            "hold_unknown_country": self.hold_unknown_country,
            "trusted_proxy": self.trusted_proxy,
        }


@dataclass(frozen=True)
class PolicyInput:
    """What is known about where one payment came from."""

    address: str
    country: str | None
    country_source: str | None
    is_vpn: bool
    is_proxy: bool
    is_tor: bool
    is_datacenter: bool
    provider: str
    private: bool


@dataclass
class PolicyResult:
    outcome: str                      # PASS | HELD | DECLINED
    code: str | None
    message: str | None               # what the customer is told
    text: str                         # what the investigator reads
    detection_source: str
    vpn_detection: str                # FULL | LIMITED
    values: dict[str, Any] = field(default_factory=dict)

    @property
    def blocked(self) -> bool:
        return self.outcome != PASS

    def as_reason(self) -> dict[str, Any]:
        """The leading reason on a blocked decision, in the Signal shape."""
        return {
            "source": f"policy:{self.code}",
            "component": "access_policy",
            "contribution": 0.0,
            "text": self.text,
            "values": self.values,
            "suppressed_by": None,
        }

    def check_values(self) -> dict[str, Any]:
        return {**self.values, "outcome": self.outcome, "code": self.code,
                "detection_source": self.detection_source,
                "vpn_detection": self.vpn_detection}


def is_private(address: str) -> bool:
    """True for addresses that cannot have arrived from the internet.

    An unparseable host (a test client's placeholder name, say) counts too: it
    is not a public address, so there is nothing to geolocate.
    """
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return True
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved


def _country_label(code: str) -> str:
    return _COUNTRY_NAMES.get(code, code)


def evaluate(inp: PolicyInput, cfg: PolicyConfig) -> PolicyResult:
    """Rule on one payment's connection. Anonymisers first, then geography."""
    limited = inp.provider not in FULL_VPN_PROVIDERS
    vpn_detection = "LIMITED" if limited else "FULL"
    source = "+".join(s for s in (inp.country_source, inp.provider) if s)
    values = {"address": inp.address, "country": inp.country,
              "country_source": inp.country_source, "provider": inp.provider}

    def result(outcome: str, code: str | None, text: str,
               message: str | None = None) -> PolicyResult:
        return PolicyResult(outcome, code, message, text, source, vpn_detection,
                            values)

    # A private address on a LAN demo or in a test has no geography to judge.
    # Through the tunnel it cannot legitimately occur, so it falls through to
    # the unknown-country rule below instead.
    if inp.private and cfg.trusted_proxy != "cloudflare":
        return result(PASS, None,
                      f"Access policy not applied: {inp.address} is a private "
                      f"network address, so there is no location to check.")

    if cfg.block_anonymisers:
        kinds = [label for flag, label in (
            (inp.is_vpn, "a VPN"), (inp.is_proxy, "a proxy"),
            (inp.is_tor, "the Tor network"), (inp.is_datacenter, "a datacenter"),
        ) if flag]
        if kinds:
            return result(
                DECLINED, ANONYMISER_BLOCKED,
                f"Declined by access policy: the payment was made from "
                f"{inp.address}, which belongs to {' and '.join(kinds)}. "
                f"Payments over anonymising networks are not accepted.",
                MESSAGES[ANONYMISER_BLOCKED],
            )

    allowed = ", ".join(_country_label(c) for c in sorted(cfg.allowed_countries))
    if cfg.allowed_countries and inp.country and \
            inp.country not in cfg.allowed_countries:
        return result(
            DECLINED, GEO_BLOCKED,
            f"Declined by access policy: the payment was made from "
            f"{_country_label(inp.country)} ({inp.address}, per "
            f"{inp.country_source or inp.provider}); payments are accepted "
            f"only from {allowed}.",
            MESSAGES[GEO_BLOCKED].format(allowed=allowed,
                                         country=_country_label(inp.country)),
        )

    if cfg.allowed_countries and not inp.country and cfg.hold_unknown_country:
        return result(
            HELD, GEO_UNKNOWN,
            f"Held by access policy: the country of {inp.address} could not be "
            f"established, so the payment waits for a reviewer rather than "
            f"being assumed to be domestic.",
            MESSAGES[GEO_UNKNOWN],
        )

    where = (f"{_country_label(inp.country)} (per {inp.country_source or inp.provider})"
             if inp.country else "an unestablished country")
    vpn_note = ("VPN check limited: no IPQualityScore key configured, so VPNs "
                "are recognised only from a bundled list of known ranges."
                if limited else
                f"No VPN, proxy or Tor indicated by {inp.provider}.")
    return result(PASS, None,
                  f"Access policy passed: payment made from {where}. {vpn_note}")


def input_for(store, ip_id: str, seen, provider: str) -> PolicyInput:
    """Build the policy input from the recorded address row.

    `seen` is the `fig.api.origin.Observed` for this request. Its country, when
    present, came from the edge and was already written to the row; reading the
    row keeps one source of truth for what the platform believed.
    """
    row = store.one(
        "SELECT ip_address, geo_country, network_type, proxy_p, vpn_p, "
        "hosting_p FROM ip_addresses WHERE ip_id=?", (ip_id,),
    )
    address = row["ip_address"] if row else seen.address
    ntype = (row["network_type"] if row else "") or ""
    flags = {"is_vpn": False, "is_proxy": False, "is_tor": False,
             "is_datacenter": False}
    if ntype in _ANONYMISING_TYPES:
        flags[_ANONYMISING_TYPES[ntype]] = True
    if row is not None:
        flags["is_vpn"] |= float(row["vpn_p"] or 0) > 0.5
        flags["is_proxy"] |= float(row["proxy_p"] or 0) > 0.5
        flags["is_datacenter"] |= float(row["hosting_p"] or 0) > 0.5
    flags["is_tor"] |= bool(getattr(seen, "tor", False))
    country = (row["geo_country"] if row else None) or getattr(seen, "country", None)
    country_source = getattr(seen, "country_source", None)
    if country and not country_source:
        country_source = provider
    return PolicyInput(
        address=address,
        country=country,
        country_source=country_source,
        provider=provider,
        private=is_private(address),
        **flags,
    )
