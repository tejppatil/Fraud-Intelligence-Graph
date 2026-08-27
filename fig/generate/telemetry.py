"""Digital telemetry simulation: devices, addresses, sessions.

Telemetry is generated with the messiness that makes the digital layer hard,
because a detector evaluated on clean telemetry will fail on arrival:

  * carrier-grade NAT puts hundreds of unrelated accounts behind one address
  * coarse device fingerprints collide across common handset models
  * a realistic share of sessions simply has no device or address recorded
  * ordinary households legitimately share devices
"""
from __future__ import annotations

import random
from dataclasses import dataclass

DAY = 86400
HOUR = 3600

_ASNS = [
    ("AS55836", "Reliance Jio", "mobile", True),
    ("AS45609", "Bharti Airtel", "mobile", True),
    ("AS55410", "Vodafone Idea", "mobile", True),
    ("AS9829", "BSNL", "residential", False),
    ("AS17488", "Hathway", "residential", False),
    ("AS18209", "Atria Convergence", "residential", False),
    ("AS394814", "Cloud Host A", "datacenter", False),
    ("AS14061", "Cloud Host B", "datacenter", False),
    ("AS132335", "Proxy Provider", "datacenter", False),
]

_OS = ["Android 13", "Android 14", "Android 12", "iOS 17", "iOS 16"]
_MODELS = ["budget-android", "midrange-android", "flagship-android", "iphone", "tablet"]
_REGIONS = ["MH", "KA", "DL", "TN", "UP", "GJ", "WB", "TG", "RJ", "KL"]


@dataclass(frozen=True)
class TelemetryConfig:
    device_missing_rate: float = 0.25
    ip_missing_rate: float = 0.15
    cgnat_share: float = 0.38
    fingerprint_collision_rate: float = 0.02
    benign_device_sharing_rate: float = 0.04
    sessions_per_active_day: float = 2.2


class TelemetryGenerator:
    def __init__(self, rng: random.Random, cfg: TelemetryConfig) -> None:
        self.rng = rng
        self.cfg = cfg
        self.devices: dict[str, dict] = {}
        self.ips: dict[str, dict] = {}
        self.sessions: list[dict] = []
        self._fp_pool: list[str] = []
        self._cgnat_pool: list[str] = []
        self._seq = 0

    # ------------------------------------------------------------- factories
    def _new_device(self, shared_fp: str | None = None) -> str:
        self._seq += 1
        did = f"D-{self._seq:07d}"
        if shared_fp is not None:
            fp = shared_fp
        elif self._fp_pool and self.rng.random() < self.cfg.fingerprint_collision_rate:
            # coarse fingerprints collide across common handset models; a system
            # treating collision as identity would implicate unrelated users
            fp = self.rng.choice(self._fp_pool)
        else:
            fp = f"fp{self.rng.getrandbits(48):012x}"
            self._fp_pool.append(fp)
        self.devices[did] = {
            "device_id": did,
            "fingerprint_hash": fp,
            "os": self.rng.choice(_OS),
            "model_class": self.rng.choice(_MODELS),
            "app_version": f"{self.rng.randint(4, 7)}.{self.rng.randint(0, 9)}.{self.rng.randint(0, 5)}",
            "accounts": set(),
        }
        return did

    def _new_ip(self, force_type: str | None = None) -> str:
        self._seq += 1
        ip_id = f"IP-{self._seq:07d}"
        asn, isp, ntype, mobile = self.rng.choice(_ASNS)
        if force_type == "datacenter":
            asn, isp, ntype, mobile = _ASNS[-1]
        cgnat = mobile and self.rng.random() < 0.8
        self.ips[ip_id] = {
            "ip_id": ip_id,
            "ip_address": f"{self.rng.randint(14, 223)}.{self.rng.randint(0,255)}."
                          f"{self.rng.randint(0,255)}.{self.rng.randint(1,254)}",
            "asn": asn,
            "isp": isp,
            "network_type": "cgnat" if cgnat else ntype,
            "proxy_p": round(self.rng.uniform(0.6, 0.95), 3) if ntype == "datacenter"
                       else round(self.rng.uniform(0.0, 0.12), 3),
            "vpn_p": round(self.rng.uniform(0.4, 0.9), 3) if ntype == "datacenter"
                     else round(self.rng.uniform(0.0, 0.2), 3),
            "hosting_p": 0.95 if ntype == "datacenter" else 0.02,
            "cgnat_suspected": 1 if cgnat else 0,
            "geo_region": self.rng.choice(_REGIONS),
            "accounts": set(),
        }
        if cgnat:
            self._cgnat_pool.append(ip_id)
        return ip_id

    def _pick_ip(self, home: str) -> str:
        """Most sessions come from the home address; some from a shared CGNAT pool."""
        if self._cgnat_pool and self.rng.random() < self.cfg.cgnat_share:
            return self.rng.choice(self._cgnat_pool)
        if self.rng.random() < 0.12:
            return self._new_ip()
        return home

    # ------------------------------------------------------------ assignment
    def assign_benign(self, accounts: list[str]) -> dict[str, tuple[str, str]]:
        """Give every benign account a home device and address.

        A realistic minority of households legitimately share a device, which is
        the innocent explanation the device-sharing detector must survive.
        """
        home: dict[str, tuple[str, str]] = {}
        shared_devices: list[str] = []
        for acct in accounts:
            if shared_devices and self.rng.random() < self.cfg.benign_device_sharing_rate:
                did = self.rng.choice(shared_devices)
            else:
                did = self._new_device()
                if self.rng.random() < 0.3:
                    shared_devices.append(did)
            ip_id = self._new_ip()
            self.devices[did]["accounts"].add(acct)
            self.ips[ip_id]["accounts"].add(acct)
            home[acct] = (did, ip_id)
        return home

    def assign_network(
        self, members: list[str], accounts_per_device: int, own_ip_prob: float
    ) -> dict[str, tuple[str, str]]:
        """Assign operating infrastructure to a fraud network.

        At low sophistication the crew reuses one device and one address; at high
        sophistication every account has its own, and the digital layer goes
        silent. The financial layer must still work in that case.
        """
        home: dict[str, tuple[str, str]] = {}
        pool_device = self._new_device()
        pool_ip = self._new_ip(force_type="datacenter" if own_ip_prob < 0.2 else None)
        on_device = 0
        current = pool_device
        for acct in members:
            if accounts_per_device <= 1:
                current = self._new_device()
            else:
                if on_device >= accounts_per_device:
                    current = self._new_device()
                    on_device = 0
                on_device += 1
            ip_id = self._new_ip() if self.rng.random() < own_ip_prob else pool_ip
            self.devices[current]["accounts"].add(acct)
            self.ips[ip_id]["accounts"].add(acct)
            home[acct] = (current, ip_id)
        return home

    # -------------------------------------------------------------- sessions
    def emit_sessions(
        self,
        account: str,
        home: tuple[str, str],
        activity_epochs: list[int],
    ) -> None:
        """One session per burst of account activity, with realistic gaps."""
        if not activity_epochs:
            return
        device, home_ip = home
        activity_epochs = sorted(activity_epochs)
        bursts: list[list[int]] = [[activity_epochs[0]]]
        for ts in activity_epochs[1:]:
            if ts - bursts[-1][-1] <= 45 * 60:
                bursts[-1].append(ts)
            else:
                bursts.append([ts])

        for burst in bursts:
            self._seq += 1
            start = burst[0] - self.rng.randint(30, 400)
            end = burst[-1] + self.rng.randint(20, 300)
            dev = None if self.rng.random() < self.cfg.device_missing_rate else device
            ip_id = None if self.rng.random() < self.cfg.ip_missing_rate else self._pick_ip(home_ip)
            if dev is not None:
                self.devices[dev]["accounts"].add(account)
            if ip_id is not None:
                self.ips[ip_id]["accounts"].add(account)
            self.sessions.append(
                {
                    "session_id": f"S-{self._seq:08d}",
                    "account_id": account,
                    "device_id": dev,
                    "ip_id": ip_id,
                    "started_epoch": start,
                    "ended_epoch": end,
                    "auth_method": self.rng.choice(["PIN", "BIOMETRIC", "PIN", "OTP"]),
                    "auth_result": "SUCCESS",
                    "txn_count": len(burst),
                }
            )

    # ---------------------------------------------------------------- output
    def finalise(self) -> None:
        """Compute fingerprint population share, the rarity guard for linkage."""
        total = max(1, len(self.devices))
        by_fp: dict[str, int] = {}
        for d in self.devices.values():
            by_fp[d["fingerprint_hash"]] = by_fp.get(d["fingerprint_hash"], 0) + 1
        for d in self.devices.values():
            d["population_share"] = round(by_fp[d["fingerprint_hash"]] / total, 8)
        for ip in self.ips.values():
            ip["account_count"] = len(ip["accounts"])
