"""Loader for authorised institutional access logs and IP intelligence.

This is the real-world counterpart to the simulated digital layer: application
access logs carrying the originating client address, the acting user and the
client user-agent, joined to a commercial IP-intelligence enrichment for those
addresses.

It is exactly the join the system design flags as unavailable to an independent
platform and available to an operating institution: a transaction reference does
not carry the client address, but the authentication and session layer does.

Two handling rules apply and are enforced here.

**Provenance, not verdict.** The enrichment list is carried as Tier-2
intelligence with a named source and a reliability weight. Being on it is a
signal, never a finding: a hosting address may belong to a legitimate corporate
VPN, and a residential proxy may be an ordinary consumer product.

**Merged-cell reconstruction.** The exported spreadsheets state the
organisation and user once per block and leave following rows blank, so those
two columns cannot be read row-wise. The per-row `r_cre_id` field carries
`ORG.USER` on every row and is used as the account identifier instead.
"""
from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..db.store import Store, epoch_to_iso, utc_now

INTEL_SOURCE = "rbl-ip-intelligence"
INTEL_TIER = 2               # established institutional source
INTEL_RELIABILITY = 0.80

LOG_SOURCE = "rbl-access-log"
LOG_TIER = 1                 # authorised first-party application telemetry
LOG_RELIABILITY = 0.95


def _truthy(v: Any) -> bool:
    return str(v).strip().lower() in {"true", "1", "yes", "y"}


def _clean(v: Any) -> str | None:
    if v is None:
        return None
    s = str(v).strip()
    if not s or s.lower() in {"nan", "nat", "none"}:
        return None
    return s


def ip_key(ip: str) -> str:
    """Stable identifier for an address, safe for both IPv4 and IPv6."""
    return "IP-" + hashlib.sha256(ip.encode()).hexdigest()[:16]


def device_key(user_agent: str) -> str:
    return "D-UA-" + hashlib.sha256(user_agent.encode()).hexdigest()[:16]


def parse_ua(ua: str) -> tuple[str, str]:
    """Extract a coarse (os, client) pair from a user-agent string.

    A user agent is a weak fingerprint: many people share one. It is treated as
    a low-entropy device signal, and the rarity guard in the digital graph
    prevents it from producing high-confidence links on its own.
    """
    os_name = "unknown"
    for pat, name in (
        (r"Windows NT 10", "Windows 10/11"),
        (r"Windows NT", "Windows"),
        (r"Mac OS X", "macOS"),
        (r"X11; Linux", "Linux"),
        (r"Android", "Android"),
        (r"iPhone|iPad", "iOS"),
    ):
        if re.search(pat, ua):
            os_name = name
            break
    client = "unknown"
    for pat, name in (
        (r"Edg/", "Edge"),
        (r"OPR/", "Opera"),
        (r"Chrome/", "Chrome"),
        (r"Firefox/", "Firefox"),
        (r"Version/.*Safari", "Safari"),
    ):
        if re.search(pat, ua):
            client = name
            break
    return os_name, client


def parse_ts(value: Any) -> int | None:
    """Parse the log timestamp, which is exported as M/D/YYYY h:mm:ss AM/PM."""
    s = _clean(value)
    if s is None:
        return None
    for fmt in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S",
                "%Y-%m-%d %H:%M:%S", "%d/%m/%Y %I:%M:%S %p"):
        try:
            return int(datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp())
        except ValueError:
            continue
    try:                                  # pandas Timestamp and friends
        return int(value.timestamp())     # type: ignore[union-attr]
    except Exception:
        return None


@dataclass
class RblLoadResult:
    ips_loaded: int = 0
    devices_loaded: int = 0
    accounts_loaded: int = 0
    sessions_loaded: int = 0
    rows_seen: int = 0
    rows_rejected: int = 0
    evidence_ids: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ips": self.ips_loaded,
            "devices": self.devices_loaded,
            "accounts": self.accounts_loaded,
            "sessions": self.sessions_loaded,
            "rows_seen": self.rows_seen,
            "rows_rejected": self.rows_rejected,
            "notes": self.notes,
        }


class RblLoader:
    """Ingests the access logs and IP intelligence into the standard schema."""

    def __init__(self, store: Store, actor: str = "rbl-loader") -> None:
        self.store = store
        self.actor = actor

    # ------------------------------------------------------------- batches
    def _batch(self, source: str) -> str:
        bid = str(uuid.uuid4())
        self.store.execute(
            """INSERT INTO ingest_batches (batch_id, source, started_at, status)
               VALUES (?,?,?, 'RUNNING')""",
            (bid, source, utc_now()),
        )
        return bid

    # ------------------------------------------------- IP intelligence
    def load_ip_intelligence(self, csv_path: Path, result: RblLoadResult) -> None:
        import pandas as pd

        df = pd.read_csv(csv_path)
        batch = self._batch(str(csv_path))
        rows = []
        for _, r in df.iterrows():
            ip = _clean(r.get("IP Address"))
            if not ip:
                result.rows_rejected += 1
                continue
            result.rows_seen += 1

            as_type = (_clean(r.get("AS Type")) or "unknown").lower()
            hosting = _truthy(r.get("Hosting")) or as_type == "hosting"
            mobile = _truthy(r.get("Mobile"))
            res_proxy = _truthy(r.get("Residential Proxy"))
            anon = _truthy(r.get("Anonymous"))
            proxy = _truthy(r.get("Proxy")) or res_proxy
            vpn = _truthy(r.get("VPN"))

            if hosting:
                network_type = "datacenter"
            elif mobile:
                network_type = "mobile"
            elif as_type == "isp":
                network_type = "residential"
            else:
                network_type = as_type or "unknown"

            rows.append(
                (
                    ip_key(ip), ip,
                    _clean(r.get("ASN")), _clean(r.get("AS Name")),
                    network_type,
                    0.9 if proxy else 0.05,
                    0.9 if vpn else 0.05,
                    0.95 if hosting else 0.02,
                    0,                                    # cgnat unknown here
                    _clean(r.get("Region")), _clean(r.get("Country")),
                    _clean(r.get("Hostname")),
                    0,
                    INTEL_SOURCE, INTEL_TIER,
                    1,                                    # carried on the list
                    1 if res_proxy else 0,
                    1 if anon else 0,
                    _clean(r.get("Last Seen")), _clean(r.get("Last Seen")),
                )
            )

        self.store.executemany(
            """INSERT OR REPLACE INTO ip_addresses
               (ip_id, ip_address, asn, isp, network_type, proxy_p, vpn_p,
                hosting_p, cgnat_suspected, geo_region, geo_country, hostname,
                account_count, intel_source, intel_tier, fraud_linked,
                residential_proxy, anonymous, first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            rows,
        )
        result.ips_loaded += len(rows)

        ev = f"EV-IPINTEL-{hashlib.sha256(str(csv_path).encode()).hexdigest()[:10]}"
        self.store.record_evidence(
            ev, "EXTERNAL", INTEL_SOURCE, INTEL_TIER, INTEL_RELIABILITY,
            observed_at=utc_now(), collector=self.actor,
            content={"file": csv_path.name, "addresses": len(rows)},
            derivation={"note": "commercial IP intelligence enrichment; "
                                "presence on the list is a signal, not a finding"},
        )
        result.evidence_ids.append(ev)
        self.store.execute(
            "UPDATE ingest_batches SET status='COMPLETE', finished_at=?, "
            "rows_seen=?, rows_loaded=? WHERE batch_id=?",
            (utc_now(), len(rows), len(rows), batch),
        )
        self.store.conn.commit()

    # ----------------------------------------------------- access logs
    def load_access_logs(self, paths: list[Path], result: RblLoadResult) -> None:
        import pandas as pd

        frames = []
        for p in paths:
            df = pd.read_excel(p) if p.suffix.lower() in {".xlsx", ".xls"} \
                else pd.read_csv(p)
            df["__source"] = p.name
            frames.append(df)
        if not frames:
            return
        log = pd.concat(frames, ignore_index=True)
        batch = self._batch(", ".join(p.name for p in paths))

        # org_id/user_id are merged cells and are blank on most rows; r_cre_id
        # carries ORG.USER on every row and is the reliable per-row identity.
        if "r_cre_id" not in log.columns:
            result.notes.append("no r_cre_id column; cannot attribute rows to accounts")
            return

        accounts: dict[str, dict] = {}
        devices: dict[str, tuple] = {}
        sessions: list[tuple] = []
        ip_seen: dict[str, int] = {}
        unenriched: set[str] = set()

        known_ips = {
            r["ip_address"]: r["ip_id"]
            for r in self.store.query("SELECT ip_id, ip_address FROM ip_addresses")
        }

        for i, r in log.iterrows():
            result.rows_seen += 1
            acct = _clean(r.get("r_cre_id")) or _clean(r.get("actual_user_id"))
            ts = parse_ts(r.get("r_cre_time"))
            ip = _clean(r.get("IP_address"))
            ua = _clean(r.get("CLNT_Browser_type"))
            if not acct or ts is None:
                result.rows_rejected += 1
                continue

            org = acct.split(".")[0] if "." in acct else "UNKNOWN"
            accounts.setdefault(
                acct,
                {
                    "account_id": acct,
                    "institution_id": org,
                    "account_type": "CURRENT",
                    "opened_epoch": ts,
                },
            )
            accounts[acct]["opened_epoch"] = min(accounts[acct]["opened_epoch"], ts)

            dev_id = None
            if ua:
                dev_id = device_key(ua)
                if dev_id not in devices:
                    os_name, client = parse_ua(ua)
                    devices[dev_id] = (dev_id, dev_id.replace("D-UA-", "ua:"),
                                       os_name, client, None, 0.0)

            ip_id = None
            if ip:
                ip_id = known_ips.get(ip)
                if ip_id is None:
                    # observed in the logs but absent from the enrichment file
                    ip_id = ip_key(ip)
                    unenriched.add(ip)
                    known_ips[ip] = ip_id
                ip_seen[ip_id] = ip_seen.get(ip_id, 0) + 1

            sessions.append(
                (
                    f"S-RBL-{hashlib.sha256(f'{acct}{ts}{ip}{ua}'.encode()).hexdigest()[:14]}",
                    acct, dev_id, ip_id, epoch_to_iso(ts), ts, ts,
                    "APP", "SUCCESS", 1, batch,
                )
            )

        now = utc_now()
        self.store.executemany(
            """INSERT OR IGNORE INTO accounts
               (account_id, institution_id, account_type, segment, opened_at,
                opened_epoch, status, kyc_tier, merchant_registered, entity_id,
                vpa, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            [
                (a["account_id"], a["institution_id"], a["account_type"], "CORPORATE",
                 epoch_to_iso(a["opened_epoch"]), a["opened_epoch"], "ACTIVE",
                 3, 0, None, None, now)
                for a in accounts.values()
            ],
        )
        result.accounts_loaded = len(accounts)

        # rows for addresses seen in the logs but missing from the enrichment
        self.store.executemany(
            """INSERT OR IGNORE INTO ip_addresses
               (ip_id, ip_address, network_type, account_count, intel_source,
                intel_tier, fraud_linked)
               VALUES (?,?,?,?,?,?,?)""",
            [(ip_key(ip), ip, "unknown", 0, LOG_SOURCE, LOG_TIER, 0)
             for ip in unenriched],
        )
        if unenriched:
            result.notes.append(
                f"{len(unenriched)} addresses seen in logs have no enrichment record"
            )

        self.store.executemany(
            """INSERT OR IGNORE INTO devices
               (device_id, fingerprint_hash, os, model_class, app_version,
                population_share)
               VALUES (?,?,?,?,?,?)""",
            list(devices.values()),
        )
        result.devices_loaded = len(devices)

        before = self.store.conn.total_changes
        self.store.executemany(
            """INSERT OR IGNORE INTO sessions
               (session_id, account_id, device_id, ip_id, started_at,
                started_epoch, ended_epoch, auth_method, auth_result,
                txn_count, batch_id)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            sessions,
        )
        result.sessions_loaded = self.store.conn.total_changes - before

        # a user agent is a weak fingerprint; record how weak
        total_dev = max(1, len(devices))
        self.store.executemany(
            "UPDATE devices SET population_share=? WHERE device_id=?",
            [(1.0 / total_dev, d) for d in devices],
        )
        self.store.executemany(
            "UPDATE ip_addresses SET account_count=? WHERE ip_id=?",
            [
                (self.store.scalar(
                    "SELECT COUNT(DISTINCT account_id) FROM sessions WHERE ip_id=?",
                    (ip_id,)) or 0, ip_id)
                for ip_id in ip_seen
            ],
        )

        ev = f"EV-ACCESSLOG-{hashlib.sha256(str(sorted(p.name for p in paths)).encode()).hexdigest()[:10]}"
        self.store.record_evidence(
            ev, "SESSION", LOG_SOURCE, LOG_TIER, LOG_RELIABILITY,
            observed_at=utc_now(), collector=self.actor,
            content={"files": [p.name for p in paths],
                     "sessions": result.sessions_loaded,
                     "accounts": result.accounts_loaded},
            derivation={"identity_column": "r_cre_id",
                        "note": "org_id/user_id are merged cells in the export "
                                "and are not row-wise reliable"},
        )
        result.evidence_ids.append(ev)

        self.store.execute(
            "UPDATE ingest_batches SET status='COMPLETE', finished_at=?, "
            "rows_seen=?, rows_loaded=?, rows_rejected=? WHERE batch_id=?",
            (utc_now(), result.rows_seen, result.sessions_loaded,
             result.rows_rejected, batch),
        )
        self.store.conn.commit()

    # ---------------------------------------------------------------- all
    def load_directory(self, directory: Path) -> RblLoadResult:
        result = RblLoadResult()
        csvs = sorted(directory.glob("*.csv"))
        logs = sorted(list(directory.glob("*.xlsx")) + list(directory.glob("*.xls")))

        for c in csvs:
            self.load_ip_intelligence(c, result)
        if logs:
            self.load_access_logs(logs, result)

        self.store.audit(
            self.actor, "ADMIN", "INGEST_EXTERNAL", "directory", str(directory),
            reason_code="rbl-import", detail=result.as_dict(),
        )
        self.store.conn.commit()
        return result
