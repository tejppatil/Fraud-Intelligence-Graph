"""TTL cache for IP enrichment.

External lookups cost quota and latency, and the answer for a given address is
stable over hours. This sits in front of the providers so the same address is
not re-fetched during a burst of activity or while an analyst works a case.

Two behaviours are deliberate:

* **A failed lookup is cached too, briefly.** Without that, an address the
  provider cannot resolve is retried on every single call, which burns quota
  fastest exactly when the provider is already unhappy. The negative TTL is
  short so a transient outage does not poison the cache for hours.
* **The cached row records which provider answered.** A result from a live
  fraud API and one from a static prefix match are not equivalent evidence, and
  the difference has to survive into the audit trail.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from ..db.store import Store, utc_now
from .providers import Provider, build_provider, enrich_ip

DEFAULT_TTL_SECONDS = 24 * 3600          # successful lookup
NEGATIVE_TTL_SECONDS = 15 * 60           # lookup that errored


@dataclass
class CacheStats:
    hits: int = 0
    misses: int = 0
    stores: int = 0
    errors: int = 0

    def as_dict(self) -> dict[str, int]:
        total = self.hits + self.misses
        return {
            "hits": self.hits,
            "misses": self.misses,
            "stores": self.stores,
            "errors": self.errors,
            "hit_rate": round(self.hits / total, 3) if total else 0.0,
        }


def _b(v: Any) -> int | None:
    """Preserve the three-state truth: True / False / unknown."""
    return None if v is None else int(bool(v))


class IpIntelligenceCache:
    def __init__(
        self,
        store: Store,
        provider: Provider | None = None,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        negative_ttl_seconds: int = NEGATIVE_TTL_SECONDS,
    ) -> None:
        self.store = store
        self.provider = provider or build_provider()
        self.ttl = ttl_seconds
        self.negative_ttl = negative_ttl_seconds
        self.stats = CacheStats()

    # ------------------------------------------------------------- read
    def get_cached(self, ip: str, now: int | None = None) -> dict[str, Any] | None:
        now = now or int(time.time())
        row = self.store.one(
            "SELECT payload, expires_epoch, provider, fetched_at FROM "
            "ip_intelligence_cache WHERE ip_address = ?",
            (ip,),
        )
        if row is None or row["expires_epoch"] <= now:
            return None
        self.store.execute(
            "UPDATE ip_intelligence_cache SET hit_count = hit_count + 1 "
            "WHERE ip_address = ?",
            (ip,),
        )
        payload = json.loads(row["payload"])
        payload["_cache"] = {
            "hit": True,
            "provider": row["provider"],
            "fetched_at": row["fetched_at"],
            "expires_in_seconds": row["expires_epoch"] - now,
        }
        return payload

    # ------------------------------------------------------------ write
    def put(self, ip: str, payload: dict[str, Any], now: int | None = None) -> None:
        now = now or int(time.time())
        ttl = self.negative_ttl if payload.get("error") else self.ttl
        self.store.execute(
            """INSERT INTO ip_intelligence_cache
                 (ip_address, provider, payload, asn, country, is_proxy, is_vpn,
                  is_tor, is_datacenter, reputation_score, fetched_at,
                  fetched_epoch, expires_epoch, hit_count, last_error)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0,?)
               ON CONFLICT(ip_address) DO UPDATE SET
                 provider=excluded.provider, payload=excluded.payload,
                 asn=excluded.asn, country=excluded.country,
                 is_proxy=excluded.is_proxy, is_vpn=excluded.is_vpn,
                 is_tor=excluded.is_tor, is_datacenter=excluded.is_datacenter,
                 reputation_score=excluded.reputation_score,
                 fetched_at=excluded.fetched_at,
                 fetched_epoch=excluded.fetched_epoch,
                 expires_epoch=excluded.expires_epoch,
                 last_error=excluded.last_error""",
            (
                ip,
                payload.get("source", "unknown"),
                json.dumps(payload, default=str),
                payload.get("asn"),
                payload.get("country"),
                _b(payload.get("is_proxy")),
                _b(payload.get("is_vpn")),
                _b(payload.get("is_tor")),
                _b(payload.get("is_datacenter")),
                payload.get("reputation_score"),
                utc_now(),
                now,
                now + ttl,
                payload.get("error"),
            ),
        )
        self.store.conn.commit()
        self.stats.stores += 1

    # ------------------------------------------------------------ lookup
    def enrich(self, ip: str, force_refresh: bool = False) -> dict[str, Any]:
        """Cached enrichment. This is the entry point callers should use."""
        now = int(time.time())
        if not force_refresh:
            cached = self.get_cached(ip, now)
            if cached is not None:
                self.stats.hits += 1
                return cached

        self.stats.misses += 1
        payload = enrich_ip(ip, self.provider)
        if payload.get("error"):
            self.stats.errors += 1
        self.put(ip, payload, now)
        payload["_cache"] = {"hit": False, "provider": payload.get("source")}
        return payload

    def enrich_many(self, ips: list[str]) -> dict[str, dict[str, Any]]:
        return {ip: self.enrich(ip) for ip in dict.fromkeys(ips)}

    # ---------------------------------------------------------- maintenance
    def purge_expired(self, now: int | None = None) -> int:
        now = now or int(time.time())
        cur = self.store.execute(
            "DELETE FROM ip_intelligence_cache WHERE expires_epoch <= ?", (now,)
        )
        self.store.conn.commit()
        return cur.rowcount

    def summary(self) -> dict[str, Any]:
        now = int(time.time())
        total = self.store.scalar("SELECT COUNT(*) FROM ip_intelligence_cache") or 0
        live = self.store.scalar(
            "SELECT COUNT(*) FROM ip_intelligence_cache WHERE expires_epoch > ?",
            (now,),
        ) or 0
        by_provider = {
            r["provider"]: r["n"]
            for r in self.store.query(
                "SELECT provider, COUNT(*) AS n FROM ip_intelligence_cache "
                "GROUP BY provider"
            )
        }
        return {
            "rows": total,
            "live": live,
            "expired": total - live,
            "by_provider": by_provider,
            "session": self.stats.as_dict(),
            "ttl_seconds": self.ttl,
            "negative_ttl_seconds": self.negative_ttl,
        }
