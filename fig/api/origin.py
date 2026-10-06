"""Where a request came from, and which sources are allowed to say so.

Once FigPay is reachable from the internet, the client address stops being
telemetry and becomes the thing the access policy blocks on. That changes what
may be believed about it.

**No header is believed by default.** `X-Forwarded-For` in particular is never
read: any caller can set it, and a phone on a VPN that sends
`X-Forwarded-For: <an Indian address>` would otherwise be judged as if it were
at home. The earlier version of `client_ip` trusted it unconditionally, which
was harmless on a LAN and is a bypass on the internet.

**A proxy is trusted only where it actually is.** With
`FIG_TRUSTED_PROXY=cloudflare`, `cloudflared` runs on this machine and connects
to the API over loopback, so `CF-Connecting-IP` and `CF-IPCountry` are believed
*only* on a loopback connection. A request that reaches the port directly, from
anywhere else, gets its socket address and nothing it claims about itself.

**A simulated origin is labelled.** The demonstration headers are honoured only
under `FIG_DEMO_MODE=1`, and everything built from them is stamped `SIMULATED`,
as it always has been.
"""
from __future__ import annotations

import ipaddress
import os
from dataclasses import asdict, dataclass

from fastapi import Request

from . import security

#: Values Cloudflare sends in `CF-IPCountry` that are not a country. `T1` is
#: its marker for the Tor network; `XX` means it could not tell.
_CF_TOR = "T1"
_CF_UNKNOWN = {"XX", ""}


@dataclass(frozen=True)
class Observed:
    """The origin of one request, with where each part of it came from."""

    address: str
    origin: str                      # OBSERVED | SIMULATED
    country: str | None = None
    country_source: str | None = None   # cloudflare | simulated | None
    tor: bool = False

    def as_dict(self) -> dict:
        return asdict(self)


def trusted_proxy() -> str:
    """`none` or `cloudflare`. Anything unrecognised is treated as `none`."""
    value = os.getenv("FIG_TRUSTED_PROXY", "none").strip().lower()
    return value if value in ("none", "cloudflare") else "none"


def _is_loopback(host: str | None) -> bool:
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def _country(raw: str | None) -> tuple[str | None, bool]:
    """(ISO country or None, is_tor) from a Cloudflare-style country code."""
    code = (raw or "").strip().upper()
    if code == _CF_TOR:
        return None, True
    if code in _CF_UNKNOWN or len(code) != 2 or not code.isalpha():
        return None, False
    return code, False


def resolve(request: Request, demo_ip: str | None = None,
            demo_country: str | None = None) -> Observed:
    """Resolve the originating address and, where known, its country."""
    if security.demo_mode() and (demo_ip or demo_country):
        peer = request.client.host if request.client else "0.0.0.0"
        country, tor = _country(demo_country)
        return Observed(
            address=(demo_ip or peer).strip(),
            origin="SIMULATED",
            country=country,
            country_source="simulated" if country else None,
            tor=tor,
        )

    peer = request.client.host if request.client else "0.0.0.0"
    if trusted_proxy() == "cloudflare" and _is_loopback(peer):
        forwarded = (request.headers.get("cf-connecting-ip") or "").strip()
        if forwarded:
            country, tor = _country(request.headers.get("cf-ipcountry"))
            return Observed(
                address=forwarded,
                origin="OBSERVED",
                country=country,
                country_source="cloudflare" if country else None,
                tor=tor,
            )
    return Observed(address=peer, origin="OBSERVED")
