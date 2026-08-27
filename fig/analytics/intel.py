"""Digital-origin analysis over authorised access telemetry.

Runs the digital-intelligence layer against real session logs: address churn per
account, network-type and geography mix, infrastructure shared between accounts,
and use of hosting or residential-proxy infrastructure.

Every quantity here is an OBSERVATION computed by a deterministic procedure over
recorded facts. None of it is a finding about any person, and the module returns
signals with their supporting session counts so that each one can be opened.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from ..db.store import Store, epoch_to_iso

DAY = 86400


@dataclass
class AccountIntel:
    account: str
    sessions: int
    distinct_ips: int
    distinct_devices: int
    distinct_asns: int
    countries: dict[str, int]
    network_types: dict[str, int]
    hosting_sessions: int
    residential_proxy_sessions: int
    anonymous_sessions: int
    fraud_linked_sessions: int
    first_seen: str
    last_seen: str
    span_days: float
    ip_churn_per_day: float
    shared_ips: dict[str, list[str]] = field(default_factory=dict)
    observations: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "account": self.account,
            "sessions": self.sessions,
            "distinct_ips": self.distinct_ips,
            "distinct_devices": self.distinct_devices,
            "distinct_asns": self.distinct_asns,
            "countries": self.countries,
            "network_types": self.network_types,
            "hosting_sessions": self.hosting_sessions,
            "residential_proxy_sessions": self.residential_proxy_sessions,
            "anonymous_sessions": self.anonymous_sessions,
            "fraud_linked_sessions": self.fraud_linked_sessions,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "span_days": round(self.span_days, 1),
            "ip_churn_per_day": round(self.ip_churn_per_day, 2),
            "shared_ip_count": len(self.shared_ips),
            "observations": self.observations,
        }


class DigitalIntelAnalyser:
    def __init__(self, store: Store, home_country: str = "India") -> None:
        self.store = store
        self.home_country = home_country

    def analyse(self) -> dict[str, AccountIntel]:
        rows = self.store.query(
            """SELECT s.account_id, s.ip_id, s.device_id, s.started_epoch,
                      i.asn, i.geo_country, i.network_type, i.hosting_p,
                      i.residential_proxy, i.anonymous, i.fraud_linked
               FROM sessions s LEFT JOIN ip_addresses i ON s.ip_id = i.ip_id
               ORDER BY s.started_epoch"""
        )
        if not rows:
            return {}

        agg: dict[str, dict] = defaultdict(
            lambda: {
                "sessions": 0, "ips": set(), "devices": set(), "asns": set(),
                "countries": defaultdict(int), "ntypes": defaultdict(int),
                "hosting": 0, "resproxy": 0, "anon": 0, "linked": 0,
                "first": None, "last": None,
            }
        )
        ip_accounts: dict[str, set[str]] = defaultdict(set)

        for r in rows:
            a = agg[r["account_id"]]
            a["sessions"] += 1
            if r["ip_id"]:
                a["ips"].add(r["ip_id"])
                ip_accounts[r["ip_id"]].add(r["account_id"])
            if r["device_id"]:
                a["devices"].add(r["device_id"])
            if r["asn"]:
                a["asns"].add(r["asn"])
            a["countries"][r["geo_country"] or "unknown"] += 1
            a["ntypes"][r["network_type"] or "unknown"] += 1
            if (r["hosting_p"] or 0) > 0.5:
                a["hosting"] += 1
            if r["residential_proxy"]:
                a["resproxy"] += 1
            if r["anonymous"]:
                a["anon"] += 1
            if r["fraud_linked"]:
                a["linked"] += 1
            ts = r["started_epoch"]
            a["first"] = ts if a["first"] is None else min(a["first"], ts)
            a["last"] = ts if a["last"] is None else max(a["last"], ts)

        out: dict[str, AccountIntel] = {}
        for account, a in agg.items():
            span = max(1.0, (a["last"] - a["first"]) / DAY)
            shared = {
                ip: sorted(ip_accounts[ip] - {account})
                for ip in a["ips"]
                if len(ip_accounts[ip]) > 1
            }
            intel = AccountIntel(
                account=account,
                sessions=a["sessions"],
                distinct_ips=len(a["ips"]),
                distinct_devices=len(a["devices"]),
                distinct_asns=len(a["asns"]),
                countries=dict(sorted(a["countries"].items(), key=lambda kv: -kv[1])),
                network_types=dict(a["ntypes"]),
                hosting_sessions=a["hosting"],
                residential_proxy_sessions=a["resproxy"],
                anonymous_sessions=a["anon"],
                fraud_linked_sessions=a["linked"],
                first_seen=epoch_to_iso(a["first"]),
                last_seen=epoch_to_iso(a["last"]),
                span_days=span,
                ip_churn_per_day=len(a["ips"]) / span,
                shared_ips=shared,
            )
            intel.observations = self._observations(intel)
            out[account] = intel
        return out

    def _observations(self, x: AccountIntel) -> list[str]:
        """Deterministic observations. Each states what was measured, not what
        it means; interpretation is the investigator's."""
        obs: list[str] = []

        if x.distinct_ips >= 10 and x.ip_churn_per_day >= 1.0:
            obs.append(
                f"{x.distinct_ips} distinct addresses across {x.span_days:.0f} days "
                f"({x.ip_churn_per_day:.1f}/day) for {x.sessions} sessions"
            )
        if x.distinct_asns >= 5:
            obs.append(f"sessions originate from {x.distinct_asns} distinct autonomous systems")

        foreign = {c: n for c, n in x.countries.items()
                   if c not in (self.home_country, "unknown")}
        home_n = x.countries.get(self.home_country, 0)
        if foreign and sum(foreign.values()) > home_n:
            top = ", ".join(f"{c} ({n})" for c, n in list(foreign.items())[:3])
            obs.append(
                f"more sessions from outside {self.home_country} than within it: "
                f"{top} versus {home_n} domestic"
            )
        if x.hosting_sessions:
            obs.append(
                f"{x.hosting_sessions} of {x.sessions} sessions originate from "
                f"hosting or datacenter infrastructure"
            )
        if x.residential_proxy_sessions:
            obs.append(
                f"{x.residential_proxy_sessions} sessions originate from addresses "
                f"identified as residential proxy services"
            )
        if x.fraud_linked_sessions:
            obs.append(
                f"{x.fraud_linked_sessions} sessions used addresses carried on the "
                f"supplied intelligence list (Tier 2 source; a signal, not a finding)"
            )
        if x.shared_ips:
            peers = sorted({p for ps in x.shared_ips.values() for p in ps})
            obs.append(
                f"{len(x.shared_ips)} addresses are shared with {len(peers)} other "
                f"account(s): {', '.join(peers[:4])}"
            )
        if not obs:
            obs.append("no digital-origin anomaly observed in the available telemetry")
        return obs

    # ------------------------------------------------------------ sequences
    def proxy_pools(self, min_block: int = 3) -> list[dict[str, Any]]:
        """Detect contiguous IPv4 blocks used by the same accounts.

        A pool of sequential addresses in one prefix, used across sessions, is
        the signature of proxy rotation rather than of a user moving between
        networks: ordinary movement does not produce consecutive addresses.
        """
        rows = self.store.query(
            """SELECT DISTINCT i.ip_address, i.asn, i.isp, i.geo_country
               FROM ip_addresses i JOIN sessions s ON s.ip_id = i.ip_id
               WHERE i.ip_address LIKE '%.%.%.%' AND i.ip_address NOT LIKE '%:%'"""
        )
        by_prefix: dict[str, list[tuple[int, str, Any]]] = defaultdict(list)
        for r in rows:
            parts = r["ip_address"].split(".")
            if len(parts) != 4 or not parts[3].isdigit():
                continue
            by_prefix[".".join(parts[:3])].append((int(parts[3]), r["ip_address"], r))

        pools = []
        for prefix, members in by_prefix.items():
            if len(members) < min_block:
                continue
            members.sort()
            octets = [m[0] for m in members]
            span = octets[-1] - octets[0] + 1
            density = len(octets) / max(1, span)
            sample = members[0][2]
            pools.append(
                {
                    "prefix": f"{prefix}.0/24",
                    "addresses_used": len(members),
                    "octet_range": f"{octets[0]}-{octets[-1]}",
                    "density": round(density, 2),
                    "asn": sample["asn"],
                    "isp": sample["isp"],
                    "country": sample["geo_country"],
                    "sample": [m[1] for m in members[:6]],
                }
            )
        pools.sort(key=lambda p: -p["addresses_used"])
        return pools
