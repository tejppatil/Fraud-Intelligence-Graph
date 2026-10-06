"""Live acquisition API: the endpoints the companion payment app calls.

This is the layer the design's Chapter 8 describes and then declines to build,
because it says an independent platform cannot obtain it: the authentication
and session layer where the device and the client address are actually
observed, joined to the payment by session rather than derived from a
transaction reference. Here the platform owns the app, so it owns that join.

Four things are worth reading carefully before changing anything in this file.

**The address is never taken from the request body.** It is read from the
socket, or from the proxy header when one is configured. An origin signal that
a client can set is not an origin signal.

**Registration and payment reuse the batch validators.** A payment submitted
over HTTP is validated by exactly the same `validate_transaction` that a CSV
row is, so the live channel cannot accept anything the file channel would have
quarantined.

**Authentication failure is recorded, not just refused.** The burst of failed
attempts before a success is one of the strongest account-takeover signals
available, and it only exists if the failures are written down.

**This layer stops payments.** `/pay` runs the authorisation decision *before*
writing anything, and the decision is binding: an authorised payment settles, a
held one reserves the funds and waits for a person, a declined one moves no
money at all. That is a consequential act against a real customer, so three
things are non-negotiable and are enforced rather than intended: a stop must
carry the ranked reasons that produced it, the operating policy in force is
stamped on every decision, and every held payment has a route to a human who
can release it (`/held/{id}/release`).

See `fig.risk.decision` for the policy, the latency budget, and what happens
when the engine cannot answer in time.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field

from ..db.store import Store, epoch_to_iso, utc_now
from ..ingest.loader import RowError, Ingestor
from ..ip_intelligence import IpIntelligenceCache, asn_is_cgnat
from ..config import SETTINGS
from ..pipeline import run_analysis
from ..payments import channels as rails
from ..risk import policy as access_policy
from ..risk.decision import Authoriser, latency_report
from ..risk.rules import RuleEngine
from ..risk.transaction import TransactionAssessor
from . import origin as origin_mod
from . import security
from .investigators import require_investigator

router = APIRouter(prefix="/api/live", tags=["live"])

#: Opening balance handed to a newly registered account, in paise. This is a
#: demonstration figure; nothing in the analytics layer reads it.
OPENING_BALANCE_PAISE = 2_500_000          # Rs. 25,000

#: Re-analysis is debounced: the account-level pipeline is a whole-population
#: pass, so running it per payment would be wasteful and running it never would
#: leave the queue and the payee-side signals stale. Whichever of these two
#: comes first triggers a pass.
RESCORE_AFTER_TXNS = 25
RESCORE_AFTER_SECONDS = 20

#: Quiet period after the last payment before a trailing pass runs. This is the
#: condition that fires in practice: a burst of activity ends, and a few seconds
#: later the whole population is rescored once rather than repeatedly mid-burst.
RESCORE_QUIET_SECONDS = 5

_PIN_ITERATIONS = 120_000


def demo_mode() -> bool:
    """Whether the simulated-origin header is honoured.

    Defined once in `fig.api.security` and re-exported here, because the same
    flag now gates the demonstration sign-in roster as well and two copies of
    the answer would eventually disagree. See :func:`client_ip` for why this
    exists at all.
    """
    return security.demo_mode()


# --------------------------------------------------------------- app state
_state: dict[str, Any] = {
    "db_path": None,
    "ruleset_version": None,
    "ip_cache": None,
    "pending": 0,
    "last_rescore": 0.0,
    "rescoring": False,
    "last_result": None,
    # Monotonic count of completed passes. A caller that wants to know its own
    # payments have been analysed has to distinguish "a pass has finished" from
    # "a pass has finished since I asked", and a timestamp is not enough when
    # passes take less than a second.
    "runs": 0,
    "last_payment": 0.0,
}
_lock = threading.RLock()
_worker: threading.Thread | None = None

#: Serialises the balance-check-and-write in :func:`api_pay`. See the comment
#: there for why it exists and what a multi-process deployment must do instead.
_pay_lock = threading.Lock()


def configure(db_path: str) -> None:
    _state["db_path"] = db_path
    _state["ruleset_version"] = None
    _state["ip_cache"] = None


def get_store() -> Store:
    return Store(_state["db_path"])


def ruleset_version() -> str:
    if _state["ruleset_version"] is None:
        _state["ruleset_version"] = RuleEngine.load().version
    return _state["ruleset_version"]


def get_ip_cache(store: Store) -> IpIntelligenceCache:
    if _state["ip_cache"] is None:
        _state["ip_cache"] = IpIntelligenceCache(store)
    else:
        _state["ip_cache"].store = store
    return _state["ip_cache"]


# ------------------------------------------------------------------ helpers
def _hash_pin(pin: str, salt: str | None = None) -> tuple[str, str]:
    """PBKDF2-HMAC-SHA256. The PIN itself is never stored.

    This is a demonstration wallet and the PIN protects nothing of value, but
    storing a credential in clear because it "does not matter here" is the
    habit that produces the breaches this project exists to study.
    """
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt.encode(), _PIN_ITERATIONS)
    return digest.hex(), salt


def _check_pin(pin: str, pin_hash: str, salt: str) -> bool:
    candidate, _ = _hash_pin(pin, salt)
    return secrets.compare_digest(candidate, pin_hash)


def client_ip(request: Request, demo_override: str | None = None) -> tuple[str, str]:
    """Resolve the originating address. Returns (address, origin).

    `origin` is OBSERVED when the address came from the connection, and
    SIMULATED when it came from the demonstration header. The distinction is
    carried all the way through to the stored assessment and rendered in the
    workbench, because every device on one Wi-Fi network presents the same
    NAT'd address and a demo that quietly pretended otherwise would be
    claiming an observation it never made.
    """
    seen = origin_mod.resolve(request, demo_ip=demo_override)
    return seen.address, seen.origin


def _observe(request: Request) -> origin_mod.Observed:
    """The request's origin, including any country the trusted proxy supplied.

    Read here rather than threaded through as a `Header` parameter on every
    endpoint, so that the rule for which headers are believed lives in exactly
    one place (`fig.api.origin`) and a new endpoint cannot get it wrong.
    """
    return origin_mod.resolve(
        request,
        demo_ip=request.headers.get("x-demo-origin-ip"),
        demo_country=request.headers.get("x-demo-origin-country"),
    )


def _device_id(fingerprint: str) -> str:
    return "D-LIVE-" + hashlib.sha256(fingerprint.encode()).hexdigest()[:10]


def _ip_id(address: str) -> str:
    return "IP-LIVE-" + hashlib.sha256(address.encode()).hexdigest()[:10]


def _balance_paise(store: Store, account_id: str) -> int:
    """opening + top-ups + inflow - outflow.

    Derived rather than stored, so the number on the phone and the number the
    platform can reconstruct from its own records are the same number.
    """
    opening = int(store.scalar(
        "SELECT opening_balance_paise FROM app_account_state WHERE account_id=?",
        (account_id,),
    ) or 0)
    topups = int(store.scalar(
        "SELECT COALESCE(SUM(amount_paise),0) FROM app_topups WHERE account_id=?",
        (account_id,),
    ) or 0)
    # Only settled money counts as received.
    inflow = int(store.scalar(
        "SELECT COALESCE(SUM(amount_paise),0) FROM transactions "
        "WHERE dst_account_id=? AND status='SUCCESS'", (account_id,),
    ) or 0)
    # Both settled and held money counts as spent. A held payment has not
    # reached the payee, but the funds are reserved against it -- otherwise a
    # sender could queue ten held payments against one balance and have them
    # all released later, which is the overdraw bug wearing a different hat.
    outflow = int(store.scalar(
        "SELECT COALESCE(SUM(amount_paise),0) FROM transactions "
        "WHERE src_account_id=? AND status IN ('SUCCESS','PENDING')",
        (account_id,),
    ) or 0)
    return opening + topups + inflow - outflow


def _reserved_paise(store: Store, account_id: str) -> int:
    """Money held pending review: deducted from the balance, not yet delivered."""
    return int(store.scalar(
        "SELECT COALESCE(SUM(amount_paise),0) FROM transactions "
        "WHERE src_account_id=? AND status='PENDING'", (account_id,),
    ) or 0)


# ----------------------------------------------------------------- models
class DevicePayload(BaseModel):
    """What the client can tell us about itself.

    Everything here is attacker-controllable, which is exactly why the
    fingerprint's *rarity* is computed server-side against the observed
    population rather than trusted from the client, and why the address is not
    in this model at all.
    """

    fingerprint: str = Field(min_length=8, max_length=200)
    os: str | None = Field(default=None, max_length=64)
    model_class: str | None = Field(default=None, max_length=64)
    app_version: str | None = Field(default=None, max_length=32)
    # Everything the handset reported, kept as observed. Free-form because the
    # set of things a browser will admit to differs by browser and by version,
    # and a strict schema here would silently drop whatever is new.
    attributes: dict[str, Any] = Field(default_factory=dict)


class RegisterRequest(BaseModel):
    phone: str = Field(min_length=6, max_length=20)
    display_name: str = Field(min_length=1, max_length=80)
    pin: str = Field(min_length=4, max_length=12)
    device: DevicePayload
    # What the account opens with. The person demonstrating this decides how
    # much is in the wallet; a fixed figure made every scenario about the same
    # amount of money, which is not what a payment app is like.
    opening_balance_paise: int = Field(
        default=OPENING_BALANCE_PAISE, ge=0, le=10_000_000_00
    )


class TopUpRequest(BaseModel):
    amount_paise: int = Field(gt=0, le=10_000_000_00)
    source: str = Field(default="BANK", pattern="^(BANK|CARD|UPI|DEMO)$")


class LoginRequest(BaseModel):
    phone: str = Field(min_length=6, max_length=20)
    pin: str = Field(min_length=4, max_length=12)
    device: DevicePayload
    auth_method: str = Field(default="PIN", pattern="^(PIN|BIOMETRIC|OTP|PASSWORD)$")


class LinkRequest(BaseModel):
    """Add an account that already exists to this device.

    In a real deployment this is a hard identity-proofing step. Here it accepts
    a phone number and a one-time code, which is precisely the surface the
    account-takeover scenario exercises: someone who has intercepted the code
    can move an account onto a device that has never held it.
    """

    phone: str = Field(min_length=6, max_length=20)
    otp: str = Field(min_length=4, max_length=8)
    device: DevicePayload


class PayRequest(BaseModel):
    payee: str = Field(min_length=1, max_length=128)   # VPA or account id
    amount_paise: int = Field(gt=0, le=100_000_000)
    channel: str = Field(default="UPI", pattern="^(UPI|IMPS|NEFT|RTGS|CARD|WALLET)$")
    note: str | None = Field(default=None, max_length=140)
    # Client-generated idempotency key. Optional so the endpoint stays easy to
    # drive by hand, but the app always sends one: without it a double-tap or a
    # retry after a timeout moves money twice, and the client has no way to
    # tell a lost response from a failed payment.
    client_ref: str | None = Field(default=None, max_length=64)
    # Required by the bank rails (IMPS/NEFT/RTGS), which address a payee by
    # account number and IFSC rather than by VPA.
    beneficiary_account: str | None = Field(default=None, max_length=20)
    ifsc: str | None = Field(default=None, max_length=11)


class BeneficiaryRequest(BaseModel):
    label: str = Field(min_length=1, max_length=60)
    payee: str = Field(min_length=1, max_length=128)
    bank_account_number: str | None = Field(default=None, max_length=20)
    ifsc: str | None = Field(default=None, max_length=11)


# ------------------------------------------------------------- registration
def _next_account_id(store: Store) -> str:
    n = int(store.scalar(
        "SELECT COUNT(*) FROM accounts WHERE account_id LIKE 'A-LIVE-%'"
    ) or 0)
    while True:
        candidate = f"A-LIVE-{n + 1:05d}"
        if store.one("SELECT 1 FROM accounts WHERE account_id=?", (candidate,)) is None:
            return candidate
        n += 1


def _record_device(store: Store, ing: Ingestor, dev: DevicePayload) -> str:
    """Register the device and compute its fingerprint rarity server-side.

    Population share is the guard that stops a common fingerprint being treated
    as an identity. It is a property of the observed population, so it is
    measured here rather than accepted from the client.
    """
    device_id = _device_id(dev.fingerprint)
    fp_hash = "fp" + hashlib.sha256(dev.fingerprint.encode()).hexdigest()[:12]
    total = int(store.scalar("SELECT COUNT(*) FROM devices") or 0) + 1
    same = int(store.scalar(
        "SELECT COUNT(*) FROM devices WHERE fingerprint_hash=?", (fp_hash,)
    ) or 0) + 1
    ing.ingest_live_device({
        "device_id": device_id,
        "fingerprint_hash": fp_hash,
        "os": dev.os or "",
        "model_class": dev.model_class or "",
        "app_version": dev.app_version or "",
        "population_share": str(same / total),
    })
    _record_device_attributes(store, device_id, dev)
    return device_id


def _record_device_attributes(store: Store, device_id: str,
                              dev: DevicePayload) -> None:
    """Keep what the handset said, alongside the hash that links it.

    The hash is what makes two accounts comparable; these attributes are what
    makes a case file readable. An investigator looking at a held payment needs
    to see an x86_64 emulator on a UTC clock, not sixteen hex characters.
    """
    a = dev.attributes or {}
    now = utc_now()
    hints = a.get("emulator_hints") or []

    def num(key: str):
        v = a.get(key)
        return v if isinstance(v, (int, float)) else None

    store.execute(
        """INSERT INTO app_device_attributes
           (device_id, user_agent, platform, screen, viewport, pixel_ratio,
            timezone, tz_offset_min, language, languages, cpu_cores,
            device_memory_gb, touch_points, gpu_vendor, gpu_renderer,
            canvas_hash, webgl_hash, emulator_hint, raw, first_seen, last_seen)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(device_id) DO UPDATE SET
             user_agent = excluded.user_agent,
             viewport   = excluded.viewport,
             timezone   = excluded.timezone,
             tz_offset_min = excluded.tz_offset_min,
             emulator_hint = excluded.emulator_hint,
             raw        = excluded.raw,
             last_seen  = excluded.last_seen""",
        (
            device_id,
            str(a.get("user_agent") or "")[:512],
            str(a.get("platform") or "")[:64],
            str(a.get("screen") or "")[:32],
            str(a.get("viewport") or "")[:32],
            num("pixel_ratio"),
            str(a.get("timezone") or "")[:64],
            num("tz_offset_min"),
            str(a.get("language") or "")[:32],
            str(a.get("languages") or "")[:128],
            num("cpu_cores"),
            num("device_memory_gb"),
            num("touch_points"),
            str(a.get("gpu_vendor") or "")[:128],
            str(a.get("gpu_renderer") or "")[:256],
            str(a.get("canvas_hash") or "")[:64],
            str(a.get("webgl_hash") or "")[:64],
            len(hints),
            json.dumps(a, default=str)[:8000],
            now, now,
        ),
    )


def _record_ip(store: Store, ing: Ingestor, address: str,
               seen: origin_mod.Observed | None = None) -> str:
    """Register the address and enrich it through the existing cache.

    `seen` carries what the trusted proxy said about the request. Cloudflare's
    country comes from the edge that actually terminated the connection, so it
    takes precedence over a provider's lookup of the address; its Tor marker is
    recorded as the network type, because no provider in the free tier can see
    Tor and Cloudflare can.
    """
    ip_id = _ip_id(address)
    intel: dict[str, Any] = {}
    try:
        intel = get_ip_cache(store).enrich(address) or {}
    except Exception:
        # Enrichment is best-effort by design: the platform degrades to the
        # offline ASN provider and, failing that, records the address with no
        # attribution rather than refusing the payment.
        intel = {}
    category = (intel.get("asn_category") or "").lower()
    if seen is not None and seen.tor:
        category = "tor"
    if seen is not None and seen.country:
        intel["country"] = seen.country
    ing.ingest_live_ip({
        "ip_id": ip_id,
        "ip_address": address,
        "asn": intel.get("asn") or "",
        "isp": intel.get("organization") or "",
        "network_type": category or "unknown",
        "proxy_p": "0.9" if intel.get("is_proxy") else "0.0",
        "vpn_p": "0.9" if intel.get("is_vpn") else "0.0",
        "hosting_p": "0.9" if intel.get("is_datacenter") else "0.0",
        # The provider describes the address; whether the carrier behind it
        # runs carrier-grade NAT is a property of the ASN, looked up separately.
        # Without this a mobile address is recorded as non-CGNAT and the
        # shared-address guard never engages.
        "cgnat_suspected": "1" if asn_is_cgnat(intel.get("asn")) else "0",
        "geo_region": intel.get("region") or "",
        "account_count": "0",
    })
    if intel.get("country"):
        store.execute(
            "UPDATE ip_addresses SET geo_country=?, geo_city=?, latitude=?, "
            "longitude=? WHERE ip_id=?",
            (intel.get("country"), intel.get("city"), intel.get("latitude"),
             intel.get("longitude"), ip_id),
        )
    return ip_id


def _open_session(
    store: Store,
    ing: Ingestor,
    account_id: str,
    device_id: str,
    ip_id: str,
    auth_method: str,
    auth_result: str = "SUCCESS",
) -> str:
    now = int(time.time())
    session_id = f"S-LIVE-{uuid.uuid4().hex[:12]}"
    ing.ingest_live_session({
        "session_id": session_id,
        "account_id": account_id,
        "device_id": device_id,
        "ip_id": ip_id,
        "started_epoch": str(now),
        "ended_epoch": str(now),
        "auth_method": auth_method,
        "auth_result": auth_result,
        "txn_count": "0",
    })
    return session_id


def _record_attempt(
    store: Store,
    account_id: str | None,
    phone: str | None,
    device_id: str | None,
    ip_id: str | None,
    method: str,
    result: str,
) -> None:
    store.execute(
        """INSERT INTO auth_attempts
           (account_id, phone, device_id, ip_id, auth_method, auth_result,
            ts_epoch, created_at)
           VALUES (?,?,?,?,?,?,?,?)""",
        (account_id, phone, device_id, ip_id, method, result,
         int(time.time()), utc_now()),
    )


def _credential_gate(store: Store, request: Request, phone: str | None,
                     method: str = "PIN") -> None:
    """Throttle the endpoints where guessing pays, and record when it engages.

    `auth_attempts` already makes a credential-stuffing run *visible*: the
    assessor reads the burst of failures before a success and treats it as
    takeover evidence. Visibility is not a defence. Answering every request in
    the run at line speed while writing each one down produces an excellent
    account of how the attacker succeeded.

    The throttle row is written with a NULL `account_id` on purpose. The
    takeover query in `fig.risk.transaction` selects attempts *for one account*
    and counts only `FAILED`, so a rate-limit event cannot inflate any
    customer's signal -- it belongs to an address, not to a person, and the
    platform should not attribute it to whoever's number was being guessed.
    """
    verdict = security.limiter("credential").hit(security.client_key(request))
    if verdict.allowed:
        return
    if verdict.first_block:
        # Once per throttled burst. A row per rejected request would turn a
        # denial-of-service attempt into a disk-filling one.
        _record_attempt(store, None, phone, None, None, method, "LOCKED")
        store.conn.commit()
    security.enforce(verdict, "sign-in attempts")
    store.conn.commit()


# ----------------------------------------------------------------- rescore
def _rescore(db_path: str) -> None:
    """Re-run the account-level pipeline over the live database.

    Guarded by a flag rather than a queue: if a pass is already running, the
    payment that triggered this one will be picked up by that pass or the next,
    and a backlog of redundant whole-population passes helps nobody.
    """
    with _lock:
        if _state["rescoring"]:
            return
        _state["rescoring"] = True
        _state["pending"] = 0
        _state["last_rescore"] = time.time()
    try:
        with Store(db_path) as store:
            result = run_analysis(store)
        _state["last_result"] = result.as_dict()
        # the read API caches the graph and profiles in process; both are now stale
        from . import server as _server
        _server.invalidate()
    except Exception as exc:                      # pragma: no cover - operational
        _state["last_result"] = {"error": str(exc)}
    finally:
        with _lock:
            _state["rescoring"] = False
            _state["runs"] += 1


def _rescore_worker() -> None:
    """Trailing-edge debounce for the account-level pass.

    An earlier version triggered only from inside the payment handler, which
    has a defect worth naming: after the *last* payment in a burst nothing ever
    fires again, so the queue stays stale until somebody happens to pay. A
    debounce needs a trailing edge, and a trailing edge needs a clock that runs
    when no request is arriving.

    Three conditions release a pass, in the order they usually matter:
      * the burst has gone quiet, which is the common case;
      * enough payments have accumulated that waiting for quiet is wasteful;
      * the last pass is old enough that the queue is stale regardless.
    """
    while True:
        time.sleep(2)
        try:
            now = time.time()
            with _lock:
                if _state["rescoring"] or _state["pending"] <= 0:
                    continue
                quiet = now - _state["last_payment"] >= RESCORE_QUIET_SECONDS
                full = _state["pending"] >= RESCORE_AFTER_TXNS
                stale = now - _state["last_rescore"] >= RESCORE_AFTER_SECONDS
                db_path = _state["db_path"]
            if db_path and (quiet or full or stale):
                _rescore(db_path)
        except Exception:                         # pragma: no cover - operational
            # The worker must outlive any single failed pass; the error is
            # already recorded in _state["last_result"] by _rescore.
            continue


def _ensure_worker() -> None:
    global _worker
    with _lock:
        if _worker is not None and _worker.is_alive():
            return
        _worker = threading.Thread(target=_rescore_worker, daemon=True,
                                   name="fig-rescore")
        _worker.start()


def _note_payment() -> bool:
    """Record that a payment arrived. The worker decides when to act on it."""
    _ensure_worker()
    with _lock:
        _state["pending"] += 1
        _state["last_payment"] = time.time()
        return not _state["rescoring"]


# --------------------------------------------------------------- endpoints
@router.post("/register")
def api_register(req: RegisterRequest, request: Request,
                 x_demo_origin_ip: str | None = Header(default=None)) -> dict[str, Any]:
    """Create an app user, a bank account, and bind them to this device."""
    store = get_store()
    _credential_gate(store, request, req.phone, "PIN")
    if store.one("SELECT 1 FROM app_users WHERE phone=?", (req.phone,)):
        raise HTTPException(409, "that number is already registered")

    ing = Ingestor(store, actor="payapp")
    seen = _observe(request)
    address, origin = seen.address, seen.origin
    now = int(time.time())
    account_id = _next_account_id(store)
    vpa = f"{req.phone[-10:]}@fig"
    pin_hash, salt = _hash_pin(req.pin)
    user_id = f"U-{uuid.uuid4().hex[:10]}"

    store.execute(
        """INSERT INTO accounts
           (account_id, institution_id, account_type, segment, opened_at,
            opened_epoch, status, kyc_tier, merchant_registered, entity_id,
            vpa, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (account_id, "FIGPAY", "SAVINGS", None, epoch_to_iso(now), now,
         "ACTIVE", 2, 0, None, vpa, utc_now()),
    )
    store.execute(
        "INSERT INTO app_account_state (account_id, opening_balance_paise, created_at)"
        " VALUES (?,?,?)",
        (account_id, req.opening_balance_paise, utc_now()),
    )
    store.execute(
        """INSERT INTO app_users
           (user_id, phone, display_name, pin_hash, pin_salt, account_id,
            created_at, created_epoch, status)
           VALUES (?,?,?,?,?,?,?,?, 'ACTIVE')""",
        (user_id, req.phone, req.display_name, pin_hash, salt, account_id,
         utc_now(), now),
    )

    device_id = _record_device(store, ing, req.device)
    ip_id = _record_ip(store, ing, address, seen)
    store.execute(
        """INSERT OR IGNORE INTO app_device_bindings
           (device_id, account_id, user_id, bound_at, bound_epoch, method)
           VALUES (?,?,?,?,?, 'REGISTERED')""",
        (device_id, account_id, user_id, utc_now(), now),
    )
    session_id = _open_session(store, ing, account_id, device_id, ip_id, "PIN")
    _record_attempt(store, account_id, req.phone, device_id, ip_id, "PIN", "SUCCESS")
    store.audit("payapp", "APP_USER", "REGISTER", "account", account_id,
                detail={"device_id": device_id, "ip_id": ip_id, "origin": origin})
    store.conn.commit()

    return {
        "user_id": user_id, "account_id": account_id, "vpa": vpa,
        "display_name": req.display_name, "session_id": session_id,
        "device_id": device_id, "balance_paise": _balance_paise(store, account_id),
        "origin": origin,
    }


@router.post("/login")
def api_login(req: LoginRequest, request: Request,
              x_demo_origin_ip: str | None = Header(default=None)) -> dict[str, Any]:
    """Authenticate and open a session.

    A failed attempt is written to `auth_attempts` before the 401 is raised.
    That record is what makes "three failures then an OTP success" visible to
    the assessor later; without it the takeover looks like an ordinary login.
    """
    store = get_store()
    _credential_gate(store, request, req.phone, req.auth_method)
    ing = Ingestor(store, actor="payapp")
    seen = _observe(request)
    address, origin = seen.address, seen.origin
    device_id = _record_device(store, ing, req.device)
    ip_id = _record_ip(store, ing, address, seen)

    user = store.one(
        "SELECT u.user_id, u.account_id, u.display_name, u.pin_hash, "
        "       u.pin_salt, a.vpa "
        "FROM app_users u JOIN accounts a ON a.account_id = u.account_id "
        "WHERE u.phone=?", (req.phone,),
    )
    if user is None or not _check_pin(req.pin, user["pin_hash"], user["pin_salt"]):
        _record_attempt(store, user["account_id"] if user else None, req.phone,
                        device_id, ip_id, req.auth_method, "FAILED")
        store.conn.commit()
        raise HTTPException(401, "that number and PIN do not match")

    account_id = user["account_id"]
    bound = store.one(
        "SELECT 1 FROM app_device_bindings WHERE device_id=? AND account_id=?",
        (device_id, account_id),
    )
    if bound is None:
        # The account is not on this device. This is not refused -- refusing it
        # would make the takeover scenario unobservable -- but it is recorded,
        # and the assessor will see it on the next payment.
        store.execute(
            """INSERT OR IGNORE INTO app_device_bindings
               (device_id, account_id, user_id, bound_at, bound_epoch, method)
               VALUES (?,?,?,?,?, 'ADDED')""",
            (device_id, account_id, user["user_id"], utc_now(), int(time.time())),
        )

    session_id = _open_session(store, ing, account_id, device_id, ip_id,
                               req.auth_method)
    _record_attempt(store, account_id, req.phone, device_id, ip_id,
                    req.auth_method, "SUCCESS")
    store.audit("payapp", "APP_USER", "LOGIN", "account", account_id,
                detail={"device_id": device_id, "ip_id": ip_id, "origin": origin,
                        "auth_method": req.auth_method})
    store.conn.commit()
    return {
        "user_id": user["user_id"], "account_id": account_id,
        "vpa": user["vpa"],
        "display_name": user["display_name"], "session_id": session_id,
        "device_id": device_id, "balance_paise": _balance_paise(store, account_id),
        "new_device": bound is None, "origin": origin,
    }


@router.post("/link")
def api_link(req: LinkRequest, request: Request,
             x_demo_origin_ip: str | None = Header(default=None)) -> dict[str, Any]:
    """Add an existing account to this device.

    The one-time code is not verified against anything. That is deliberate and
    it is the point of the scenario: the platform's position is that possession
    of an OTP is a weak claim to an identity, and the assessment layer is built
    to notice when a payment rests on one.
    """
    store = get_store()
    _credential_gate(store, request, req.phone, "OTP")
    ing = Ingestor(store, actor="payapp")
    seen = _observe(request)
    address, origin = seen.address, seen.origin
    device_id = _record_device(store, ing, req.device)
    ip_id = _record_ip(store, ing, address, seen)

    user = store.one(
        "SELECT u.user_id, u.account_id, u.display_name, a.vpa "
        "FROM app_users u JOIN accounts a ON a.account_id = u.account_id "
        "WHERE u.phone=?", (req.phone,),
    )
    if user is None:
        _record_attempt(store, None, req.phone, device_id, ip_id, "OTP", "FAILED")
        store.conn.commit()
        raise HTTPException(404, "no account is registered to that number")

    account_id = user["account_id"]
    existing = store.one(
        "SELECT method FROM app_device_bindings WHERE device_id=? AND account_id=?",
        (device_id, account_id),
    )
    if existing is None:
        store.execute(
            """INSERT INTO app_device_bindings
               (device_id, account_id, user_id, bound_at, bound_epoch, method)
               VALUES (?,?,?,?,?, 'ADDED')""",
            (device_id, account_id, user["user_id"], utc_now(), int(time.time())),
        )
    session_id = _open_session(store, ing, account_id, device_id, ip_id, "OTP")
    _record_attempt(store, account_id, req.phone, device_id, ip_id, "OTP", "SUCCESS")
    store.audit("payapp", "APP_USER", "LINK_ACCOUNT", "account", account_id,
                detail={"device_id": device_id, "ip_id": ip_id, "origin": origin})
    store.conn.commit()
    return {
        "user_id": user["user_id"], "account_id": account_id,
        "vpa": user["vpa"],
        "display_name": user["display_name"], "session_id": session_id,
        "device_id": device_id, "balance_paise": _balance_paise(store, account_id),
        "method": existing["method"] if existing else "ADDED", "origin": origin,
    }


def _session_or_401(store: Store, session_id: str | None) -> dict[str, Any]:
    """Resolve the wallet session behind a request, or refuse it.

    The session identifier arrives in the ``X-FIG-Session`` header and never in
    the query string. A token in a URL is written into the server's access log,
    the browser's history and the ``Referer`` sent to wherever the user clicks
    next -- three copies of a live credential, in three places nobody thinks of
    as credential storage. That this platform's own thesis is that session
    telemetry is evidence worth protecting made the previous arrangement, where
    ``?session_id=`` appeared in every request the app made, particularly hard
    to defend.
    """
    if not session_id:
        raise HTTPException(
            401,
            "this endpoint needs a wallet session; send it in the "
            "X-FIG-Session header",
        )
    row = store.one("SELECT * FROM sessions WHERE session_id=?", (session_id,))
    if row is None:
        raise HTTPException(401, "unknown or expired session")
    return dict(row)


@router.get("/me")
def api_me(limit: int = Query(15, ge=1, le=100),
           x_fig_session: str | None = Header(default=None)) -> dict[str, Any]:
    """Home screen: the account on this device, its balance, recent movement."""
    store = get_store()
    session = _session_or_401(store, x_fig_session)
    account_id = session["account_id"]
    user = store.one(
        "SELECT user_id, display_name, phone FROM app_users WHERE account_id=?",
        (account_id,),
    )
    acct = store.one("SELECT vpa FROM accounts WHERE account_id=?", (account_id,))

    # Accounts reachable from this device, resolved through the bindings.
    # An account that was never registered on or added to this device does not
    # appear here, which is the isolation property the app is meant to have.
    reachable = [
        {"account_id": r["account_id"], "method": r["method"],
         "bound_at": r["bound_at"],
         "balance_paise": _balance_paise(store, r["account_id"])}
        for r in store.query(
            "SELECT account_id, method, bound_at FROM app_device_bindings "
            "WHERE device_id=? ORDER BY bound_epoch",
            (session["device_id"],),
        )
    ]

    recent = []
    for r in store.query(
        """SELECT t.transaction_id, t.ts_epoch, t.src_account_id, t.dst_account_id,
                  t.amount_paise, t.channel, t.status, t.narration,
                  a.action, a.band
           FROM transactions t
           LEFT JOIN txn_assessments a ON a.transaction_id = t.transaction_id
           WHERE t.src_account_id=? OR t.dst_account_id=?
           ORDER BY t.ts_epoch DESC LIMIT ?""",
        (account_id, account_id, limit),
    ):
        outgoing = r["src_account_id"] == account_id
        recent.append({
            "transaction_id": r["transaction_id"],
            "direction": "OUT" if outgoing else "IN",
            "kind": "PAYMENT",
            "counterparty": r["dst_account_id"] if outgoing else r["src_account_id"],
            "amount_paise": r["amount_paise"],
            "channel": r["channel"],
            "status": r["status"],
            "note": r["narration"],
            "at": epoch_to_iso(r["ts_epoch"]),
            "action": r["action"],
        })

    # Top-ups live in their own table, so they are merged in here rather than
    # coming out of the ledger query above. They carry no assessment: crediting
    # your own wallet is not a payment to anybody.
    for r in store.query(
        "SELECT topup_id, amount_paise, source, ts_epoch FROM app_topups "
        "WHERE account_id=? ORDER BY ts_epoch DESC LIMIT ?",
        (account_id, limit),
    ):
        recent.append({
            "transaction_id": r["topup_id"],
            "direction": "IN",
            "kind": "TOPUP",
            "counterparty": f"Added from {r['source'].title()}",
            "amount_paise": r["amount_paise"],
            "channel": r["source"],
            "status": "SUCCESS",
            "note": None,
            "at": epoch_to_iso(r["ts_epoch"]),
            "action": None,
        })
    recent.sort(key=lambda x: x["at"], reverse=True)
    recent = recent[:limit]

    return {
        "account_id": account_id,
        "vpa": acct["vpa"] if acct else None,
        "display_name": user["display_name"] if user else None,
        "phone": user["phone"] if user else None,
        "device_id": session["device_id"],
        "balance_paise": _balance_paise(store, account_id),
        "accounts": reachable,
        "recent": recent,
    }


@router.post("/topup")
def api_topup(req: TopUpRequest, request: Request,
              x_fig_session: str | None = Header(default=None)) -> dict[str, Any]:
    """Add money to the wallet.

    Not a transaction. The money arrives from a bank the platform cannot see,
    so there is no counterparty inside the modelled population to be the other
    end of an edge. Inventing a funding account would put a node in the payment
    graph that every wallet draws from, and it would immediately dominate every
    centrality measure -- see the note on `app_topups` in the schema.

    It is therefore not assessed either. An assessment is a statement about a
    payment to somebody; crediting your own wallet is not one.
    """
    security.check(request, "write")
    store = get_store()
    session = _session_or_401(store, x_fig_session)
    account_id = session["account_id"]
    now = int(time.time())
    topup_id = f"TU-{uuid.uuid4().hex[:12].upper()}"

    store.execute(
        """INSERT INTO app_topups
           (topup_id, account_id, amount_paise, source, session_id, ts_epoch,
            created_at)
           VALUES (?,?,?,?,?,?,?)""",
        (topup_id, account_id, req.amount_paise, req.source, session["session_id"],
         now, utc_now()),
    )
    store.audit("payapp", "APP_USER", "TOPUP", "account", account_id,
                detail={"amount_paise": req.amount_paise, "source": req.source})
    store.conn.commit()
    return {
        "topup_id": topup_id,
        "account_id": account_id,
        "amount_paise": req.amount_paise,
        "source": req.source,
        "balance_paise": _balance_paise(store, account_id),
        "at": epoch_to_iso(now),
    }


@router.get("/payees")
def api_payees(q: str | None = None,
               limit: int = Query(12, ge=1, le=50),
               x_fig_session: str | None = Header(default=None)) -> dict[str, Any]:
    """Payees this account can pay: everyone it has paid, plus a directory.

    A demonstration convenience. Real apps resolve a VPA against a directory
    service; the shape of the answer is the same.
    """
    store = get_store()
    session = _session_or_401(store, x_fig_session)
    account_id = session["account_id"]

    recent = [
        {"account_id": r["dst_account_id"], "vpa": r["vpa"], "known": True,
         "payments": r["n"]}
        for r in store.query(
            """SELECT t.dst_account_id, a.vpa, COUNT(*) AS n
               FROM transactions t JOIN accounts a ON a.account_id=t.dst_account_id
               WHERE t.src_account_id=? GROUP BY t.dst_account_id
               ORDER BY n DESC LIMIT ?""",
            (account_id, limit),
        )
    ]
    sql = ("SELECT account_id, vpa FROM accounts WHERE account_id<>? "
           "AND vpa IS NOT NULL")
    params: list[Any] = [account_id]
    if q:
        sql += " AND (account_id LIKE ? OR vpa LIKE ?)"
        params += [f"%{q}%", f"%{q}%"]
    sql += " ORDER BY account_id LIMIT ?"
    params.append(limit)
    directory = [
        {"account_id": r["account_id"], "vpa": r["vpa"], "known": False,
         "payments": 0}
        for r in store.query(sql, params)
    ]
    seen = {p["account_id"] for p in recent}
    return {"recent": recent,
            "directory": [d for d in directory if d["account_id"] not in seen]}


@router.post("/pay")
def api_pay(req: PayRequest, request: Request,
            x_fig_session: str | None = Header(default=None),
            x_demo_origin_ip: str | None = Header(default=None)) -> dict[str, Any]:
    """Submit a payment and assess it.

    The transaction is written first and assessed second. That order is
    deliberate: the assessment is a statement *about* a recorded event, and an
    assessment of something that was never recorded would have nothing to cite.
    """
    security.check(request, "write")
    store = get_store()
    session = _session_or_401(store, x_fig_session)
    src = session["account_id"]

    payee = store.one(
        "SELECT account_id FROM accounts WHERE account_id=? OR vpa=?",
        (req.payee, req.payee),
    )
    if payee is None:
        raise HTTPException(404, f"no account matches {req.payee!r}")
    dst = payee["account_id"]
    if dst == src:
        raise HTTPException(400, "cannot pay yourself")

    # The rail's own rules come first. There is nothing to assess about a
    # payment the rail will not carry, and refusing it here keeps a limit
    # breach out of the fraud record where it would read as a risk signal.
    rail = rails.get(req.channel)
    if rail is None:
        raise HTTPException(400, f"unknown channel {req.channel!r}")
    refusal = rail.validate(req.amount_paise)
    if refusal:
        raise HTTPException(400, refusal)
    if rail.requires == rails.NEEDS_BANK_ACCOUNT:
        if not rails.valid_account_number(req.beneficiary_account or ""):
            raise HTTPException(
                400, f"{rail.label} needs the payee's bank account number "
                     f"(9 to 18 digits)",
            )
        if not rails.valid_ifsc(req.ifsc or ""):
            raise HTTPException(
                400, f"{rail.label} needs a valid IFSC, for example HDFC0001234",
            )

    ing = Ingestor(store, actor="payapp")
    now = int(time.time())
    txn_id = f"TXL-{uuid.uuid4().hex[:12].upper()}"

    # Where the payment is made from, observed now rather than inherited from
    # the sign-in. A session opened at home and used from abroad an hour later
    # must be judged by where the money is being sent from. Done before the
    # lock: enrichment can make a network call, and the lock serialises every
    # payment on the platform.
    seen = _observe(request)
    pay_ip_id = _record_ip(store, ing, seen.address, seen)
    # Committed at once. Left open, this write transaction would be held while
    # the request waits for the payment lock, and the request *inside* the lock
    # would then fail with "database is locked" -- measured, under the
    # concurrent-payment test, the first time this was written without it.
    store.conn.commit()
    access = access_policy.evaluate(
        access_policy.input_for(store, pay_ip_id, seen,
                                get_ip_cache(store).provider.name),
        access_policy.PolicyConfig.from_env(),
    )
    pay_session = {**session, "ip_id": pay_ip_id}

    # Everything from here to the commit is one critical section.
    #
    # Reading the balance and then writing the payment is a check-then-act, and
    # without a lock it is wrong in the way that matters most: ten concurrent
    # payments of Rs.200 against a Rs.1,000 balance all read Rs.1,000, all pass
    # the check, and the account ends up Rs.600 overdrawn. That was measurable
    # here before this lock existed.
    #
    # The lock is process-local, which is sufficient because the API runs in a
    # single uvicorn worker. A multi-process or multi-host deployment must move
    # this to the database -- `BEGIN IMMEDIATE` on SQLite, `SELECT ... FOR
    # UPDATE` on the PostgreSQL the reference architecture specifies. The
    # narrowness of that guarantee is the reason it is written down here.
    with _pay_lock:
        # Replay protection. A double-tap, or a retry after a timeout the
        # client could not distinguish from a failure, must not move money
        # twice; the caller supplies a reference and gets the original payment
        # back rather than a second one.
        if req.client_ref:
            prior = store.one(
                "SELECT transaction_id FROM transactions WHERE external_ref=? "
                "AND src_account_id=?", (req.client_ref, src),
            )
            if prior is not None:
                return _payment_response(store, prior["transaction_id"],
                                         replayed=True)

        if _balance_paise(store, src) < req.amount_paise:
            raise HTTPException(400, "insufficient balance")

        # ------------------------------------------------------- authorise
        # The decision runs here, before anything is written. That ordering is
        # the whole design: an assessment produced after settlement is a
        # report about money that has already gone, and refusing a payment
        # that does not exist yet costs nothing to reverse.
        origin = seen.origin
        candidate = {
            "transaction_id": txn_id,
            "ts_epoch": now,
            "src_account_id": src,
            "dst_account_id": dst,
            "amount_paise": req.amount_paise,
            "channel": req.channel,
        }
        authoriser = Authoriser(
            TransactionAssessor(store, ruleset_version=ruleset_version()),
            policy=SETTINGS.decision,
        )
        decision = authoriser.decide(candidate, session=pay_session,
                                     origin=origin, access=access)

        # The status the ledger records follows the decision. A held payment is
        # PENDING and reserves the funds; a declined one is FAILED and moves
        # nothing. Neither counts as money that moved, which is what keeps
        # every downstream detector and money-trace query honest.
        try:
            rec = ing.ingest_live_transaction({
                "transaction_id": txn_id,
                "external_ref": req.client_ref or "",
                "ts_epoch": str(now),
                "src_account_id": src,
                "dst_account_id": dst,
                "amount_paise": str(req.amount_paise),
                "currency": "INR",
                "channel": req.channel,
                "txn_type": "P2P",
                "status": decision.status,
                "narration": req.note or "",
            })
        except RowError as exc:
            raise HTTPException(400, str(exc)) from exc

        store.execute(
            "UPDATE sessions SET txn_count = txn_count + 1, ended_epoch = ? "
            "WHERE session_id = ?", (now, session["session_id"]),
        )
        store.conn.commit()

    assessment = decision.assessment
    if assessment is not None:
        assessor = TransactionAssessor(store, ruleset_version=ruleset_version())
        assessor.store = store
        assessor.persist(assessment)
        if assessment.chain:
            _persist_chain(store, txn_id, assessment.chain)
    _persist_decision(store, decision, assessment, now)

    store.audit("payapp", "APP_USER", "PAYMENT", "transaction", txn_id,
                reason_code=decision.outcome,
                result="ALLOWED" if decision.completed else "BLOCKED",
                detail={"amount_paise": req.amount_paise, "src": src, "dst": dst,
                        "priority": decision.priority,
                        "policy": decision.policy_version,
                        "latency_ms": decision.latency_ms,
                        "degraded": decision.degraded})
    store.conn.commit()

    rescoring = _note_payment()
    return {
        "transaction": {
            "transaction_id": txn_id,
            "src_account_id": src,
            "dst_account_id": dst,
            "payee_vpa": req.payee,
            "amount_paise": req.amount_paise,
            "channel": req.channel,
            "status": decision.status,
            "at": epoch_to_iso(now),
        },
        # The decision is the answer to the request. The assessment is the
        # working behind it, and is carried alongside rather than in place of
        # it: the caller needs to know what happened to the money first.
        "decision": decision.as_dict(),
        "assessment": assessment.as_dict() if assessment else None,
        "balance_paise": _balance_paise(store, src),
        "rescore_queued": rescoring,
    }


def _persist_chain(store: Store, txn_id: str, chain: dict[str, Any]) -> None:
    """Record the mule chain this payment completed, as the walk found it.

    The last hop is the payment itself, which had no id when it was assessed;
    it is given one here so the stored chain reads end to end.
    """
    hops = [dict(h) for h in chain["hops"]]
    if hops and hops[-1].get("transaction_id") is None:
        hops[-1]["transaction_id"] = txn_id
    store.execute(
        """INSERT INTO mule_chains
           (chain_id, transaction_id, length, total_paise, first_epoch,
            last_epoch, hops_json, created_at)
           VALUES (?,?,?,?,?,?,?,?)""",
        (f"MC-{uuid.uuid4().hex[:10]}", txn_id, chain["length"],
         chain["total_paise"], chain["first_epoch"], chain["last_epoch"],
         json.dumps({**chain, "hops": hops}), utc_now()),
    )


def _persist_decision(store: Store, decision, assessment, now: int) -> None:
    """Record the ruling, including the reasons it has to be able to give.

    A payment stopped for reasons nobody wrote down cannot be explained to the
    person it was stopped for, and cannot be appealed. So a stop with no
    reasons is refused here rather than written and discovered later.
    """
    reasons = decision.reasons or []
    if decision.stopped and not reasons:      # pragma: no cover - guard
        raise HTTPException(
            500, "refusing to stop a payment with no stated reason",
        )
    store.execute(
        """INSERT INTO txn_decisions
           (decision_id, transaction_id, assessment_id, outcome, priority,
            band, confidence, reasons, policy_version, latency_ms, degraded,
            degraded_reason, decided_at, decided_epoch)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            f"DC-{uuid.uuid4().hex[:12]}",
            decision.transaction_id,
            assessment.assessment_id if assessment else None,
            decision.outcome,
            decision.priority,
            decision.band,
            decision.confidence,
            json.dumps(reasons),
            decision.policy_version,
            decision.latency_ms,
            1 if decision.degraded else 0,
            decision.degraded_reason,
            utc_now(),
            now,
        ),
    )


def _payment_response(store: Store, transaction_id: str,
                      replayed: bool = False) -> dict[str, Any]:
    """Rebuild a payment response from what was stored.

    Used to answer a replayed request with the *original* payment rather than a
    second one. The assessment returned is the one written at the time, not a
    fresh evaluation: an assessment is a record of what was known at a moment,
    and re-deriving it later would answer a question nobody asked.
    """
    t = store.one("SELECT * FROM transactions WHERE transaction_id=?",
                  (transaction_id,))
    a = store.one(
        "SELECT * FROM txn_assessments WHERE transaction_id=? "
        "ORDER BY rowid DESC LIMIT 1", (transaction_id,),
    )
    if t is None:                                  # pragma: no cover - defensive
        raise HTTPException(404, f"unknown transaction {transaction_id}")
    assessment: dict[str, Any] = {}
    if a is not None:
        assessment = {
            "assessment_id": a["assessment_id"],
            "transaction_id": transaction_id,
            "session_id": a["session_id"],
            "action": a["action"],
            "confidence": round(a["confidence"], 3),
            "priority_score": a["priority_score"],
            "band": a["band"],
            "components": json.loads(a["components"]),
            "factors": json.loads(a["factors"] or "[]"),
            "suppressed_factors": [],
            "checks": json.loads(a["checks"] or "[]"),
            "evidence_ids": json.loads(a["evidence_ids"] or "[]"),
            "origin": a["origin"],
            "model_version": a["model_version"],
            "ruleset_version": a["ruleset_version"],
            "as_of": epoch_to_iso(a["as_of_epoch"]),
            "as_of_epoch": a["as_of_epoch"],
            "disclaimer": (
                "Investigation priority assessment. Not a determination of "
                "fraud or of any person's conduct."
            ),
        }
    return {
        "transaction": {
            "transaction_id": t["transaction_id"],
            "src_account_id": t["src_account_id"],
            "dst_account_id": t["dst_account_id"],
            "payee_vpa": None,
            "amount_paise": t["amount_paise"],
            "channel": t["channel"],
            "status": t["status"],
            "at": t["ts_utc"],
        },
        "assessment": assessment,
        "balance_paise": _balance_paise(store, t["src_account_id"]),
        "rescore_queued": False,
        "replayed": replayed,
    }


@router.get("/channels")
def api_channels() -> dict[str, Any]:
    """The rails the app can offer, with the rules each one carries.

    Also carries `demo_mode`, because the payment app needs to know whether to
    offer its simulation controls and this is the endpoint it already calls at
    start-up. A separate endpoint for one boolean would be endpoint sprawl, and
    the app must not have to guess: a simulation control that appeared in a real
    deployment would be a defect, and one that silently did nothing in a
    demonstration would waste the examiner's time.
    """
    return {"channels": rails.as_list(), "demo_mode": demo_mode()}


@router.get("/beneficiaries")
def api_list_beneficiaries(
        x_fig_session: str | None = Header(default=None)) -> dict[str, Any]:
    store = get_store()
    session = _session_or_401(store, x_fig_session)
    now = int(time.time())
    return {"beneficiaries": [
        {
            "beneficiary_id": r["beneficiary_id"],
            "label": r["label"],
            "payee_account": r["payee_account"],
            "bank_account_number": r["bank_account_number"],
            "ifsc": r["ifsc"],
            "vpa": r["vpa"],
            "added_at": r["added_at"],
            "age_days": round((now - int(r["added_epoch"])) / 86400.0, 2),
        }
        for r in store.query(
            "SELECT * FROM app_beneficiaries WHERE account_id=? "
            "ORDER BY added_epoch DESC",
            (session["account_id"],),
        )
    ]}


@router.post("/beneficiaries")
def api_add_beneficiary(req: BeneficiaryRequest, request: Request,
                        x_fig_session: str | None = Header(default=None)
                        ) -> dict[str, Any]:
    """Save a payee for the bank rails.

    When it was added is kept, because it is evidence: a beneficiary created
    four minutes before a large transfer is a different object from one that
    has been on the list for a year.
    """
    security.check(request, "write")
    store = get_store()
    session = _session_or_401(store, x_fig_session)
    owner = session["account_id"]

    payee = store.one(
        "SELECT account_id, vpa FROM accounts WHERE account_id=? OR vpa=?",
        (req.payee, req.payee),
    )
    if payee is None:
        raise HTTPException(404, f"no account matches {req.payee!r}")
    if payee["account_id"] == owner:
        raise HTTPException(400, "cannot add yourself as a payee")
    if req.ifsc and not rails.valid_ifsc(req.ifsc):
        raise HTTPException(400, "that IFSC is not valid, for example HDFC0001234")
    if req.bank_account_number and not rails.valid_account_number(
            req.bank_account_number):
        raise HTTPException(400, "account number should be 9 to 18 digits")

    now = int(time.time())
    bid = f"BEN-{uuid.uuid4().hex[:10]}"
    store.execute(
        """INSERT INTO app_beneficiaries
           (beneficiary_id, account_id, label, payee_account,
            bank_account_number, ifsc, vpa, added_at, added_epoch)
           VALUES (?,?,?,?,?,?,?,?,?)
           ON CONFLICT(account_id, payee_account) DO UPDATE SET
             label = excluded.label,
             bank_account_number = COALESCE(excluded.bank_account_number,
                                            app_beneficiaries.bank_account_number),
             ifsc = COALESCE(excluded.ifsc, app_beneficiaries.ifsc)""",
        (bid, owner, req.label.strip(), payee["account_id"],
         (req.bank_account_number or "").strip() or None,
         rails.normalise_ifsc(req.ifsc) if req.ifsc else None,
         payee["vpa"], utc_now(), now),
    )
    store.audit("payapp", "APP_USER", "ADD_BENEFICIARY", "account", owner,
                detail={"payee": payee["account_id"], "label": req.label})
    store.conn.commit()
    return {"beneficiary_id": bid, "label": req.label,
            "payee_account": payee["account_id"], "vpa": payee["vpa"]}


# ------------------------------------------------------------------ review
class ReviewRequest(BaseModel):
    """A human overturning or confirming a machine decision.

    The reason is required and the reviewer is *not in this model*. Who acted
    is resolved from the authenticated workbench session and written by the
    server; a client cannot state it, cannot omit it and cannot forge it.

    It used to be a field here, and that was the defect this endpoint most
    needed fixed. A release with no name attached is indistinguishable from a
    bug -- but a release with a name the caller typed is worse, because it
    looks like accountability while being a free-text field on an endpoint
    that moved somebody's reserved money for anyone who could reach the port.
    """

    reason: str = Field(min_length=3, max_length=500)


@router.get("/held")
def api_held(limit: int = Query(50, ge=1, le=300),
             who: dict[str, Any] = Depends(require_investigator)
             ) -> dict[str, Any]:
    """Payments the platform stopped and reserved, waiting on a person.

    This is a work queue, not a reading list. Every row here is somebody's
    money sitting still, and the age column exists because the cost of a wrong
    hold is measured in how long it lasted.
    """
    store = get_store()
    now = int(time.time())
    rows = []
    for r in store.query(
        """SELECT t.transaction_id, t.src_account_id, t.dst_account_id,
                  t.amount_paise, t.channel, t.narration, t.ts_epoch,
                  d.decision_id, d.outcome, d.priority, d.band, d.confidence,
                  d.reasons, d.policy_version, d.degraded
           FROM transactions t
           JOIN txn_decisions d ON d.transaction_id = t.transaction_id
           WHERE t.status = 'PENDING'
             AND NOT EXISTS (SELECT 1 FROM txn_reviews v
                             WHERE v.transaction_id = t.transaction_id)
           ORDER BY t.ts_epoch ASC
           LIMIT ?""",
        (limit,),
    ):
        reasons = json.loads(r["reasons"] or "[]")
        rows.append({
            "transaction_id": r["transaction_id"],
            "decision_id": r["decision_id"],
            "src_account_id": r["src_account_id"],
            "dst_account_id": r["dst_account_id"],
            "amount_paise": r["amount_paise"],
            "channel": r["channel"],
            "note": r["narration"],
            "priority": r["priority"],
            "band": r["band"],
            "confidence": round(r["confidence"], 3),
            "policy_version": r["policy_version"],
            "degraded": bool(r["degraded"]),
            "reasons": reasons,
            "top_reason": reasons[0]["text"] if reasons else None,
            "held_at": epoch_to_iso(r["ts_epoch"]),
            "held_for_seconds": max(0, now - int(r["ts_epoch"])),
        })
    total = int(store.scalar(
        "SELECT COUNT(*) FROM transactions WHERE status='PENDING'"
    ) or 0)
    reserved = int(store.scalar(
        "SELECT COALESCE(SUM(amount_paise),0) FROM transactions "
        "WHERE status='PENDING'"
    ) or 0)
    return {"rows": rows, "total": total, "reserved_paise": reserved}


def _review(transaction_id: str, req: ReviewRequest, action: str,
            who: dict[str, Any]) -> dict[str, Any]:
    store = get_store()
    with _pay_lock:
        t = store.one("SELECT * FROM transactions WHERE transaction_id=?",
                      (transaction_id,))
        if t is None:
            raise HTTPException(404, f"unknown transaction {transaction_id}")
        if t["status"] != "PENDING":
            raise HTTPException(
                409,
                f"{transaction_id} is {t['status']}, not held; only a held "
                f"payment can be reviewed",
            )

        decision_id = store.scalar(
            "SELECT decision_id FROM txn_decisions WHERE transaction_id=? "
            "ORDER BY rowid DESC LIMIT 1", (transaction_id,),
        )
        now = int(time.time())
        # RELEASE settles the reserved funds; REJECT returns them. Either way
        # the original decision row is untouched -- what the platform decided
        # at the time stays legible after a person overturns it.
        store.execute(
            "UPDATE transactions SET status=? WHERE transaction_id=?",
            ("SUCCESS" if action == "RELEASE" else "FAILED", transaction_id),
        )
        store.execute(
            """INSERT INTO txn_reviews
               (review_id, transaction_id, decision_id, action, reviewer_id,
                reason, reviewed_at, reviewed_epoch)
               VALUES (?,?,?,?,?,?,?,?)""",
            (f"RV-{uuid.uuid4().hex[:12]}", transaction_id, decision_id, action,
             who["investigator_id"], req.reason, utc_now(), now),
        )
        store.audit(who["investigator_id"], who["role"], f"REVIEW_{action}",
                    "transaction", transaction_id, reason_code=action,
                    result="ALLOWED" if action == "RELEASE" else "BLOCKED",
                    detail={"reason": req.reason,
                            "reviewer": who["username"],
                            "amount_paise": t["amount_paise"]})
        store.conn.commit()

    return {
        "transaction_id": transaction_id,
        "action": action,
        "status": "SUCCESS" if action == "RELEASE" else "FAILED",
        "reviewer_id": who["investigator_id"],
        "reviewer": who["display_name"],
        "reason": req.reason,
        "balance_paise": _balance_paise(store, t["src_account_id"]),
        "at": epoch_to_iso(now),
    }


@router.post("/held/{transaction_id}/release")
def api_release(transaction_id: str, req: ReviewRequest, request: Request,
                who: dict[str, Any] = Depends(require_investigator)
                ) -> dict[str, Any]:
    """Let a stopped payment through. The funds were reserved; now they move.

    This endpoint moves real money out of a reservation, so it is the one place
    in the platform where authentication is not a nicety. `who` comes from the
    bearer token; the request body carries the reason and nothing else.
    """
    security.check(request, "write")
    return _review(transaction_id, req, "RELEASE", who)


@router.post("/held/{transaction_id}/reject")
def api_reject(transaction_id: str, req: ReviewRequest, request: Request,
               who: dict[str, Any] = Depends(require_investigator)
               ) -> dict[str, Any]:
    """Confirm the stop. The reservation is released back to the sender."""
    security.check(request, "write")
    return _review(transaction_id, req, "REJECT", who)


# --------------------------------------------------------- workbench reads
@router.get("/feed")
def api_feed(limit: int = Query(50, ge=1, le=300),
             action: str | None = None,
             who: dict[str, Any] = Depends(require_investigator)
             ) -> dict[str, Any]:
    """The live transaction feed the workbench polls.

    Authenticated, because every row names a payer, a payee, a handset and an
    address. This is the workbench's view of other people's payments, not a
    public activity ticker.
    """
    store = get_store()
    sql = """SELECT a.assessment_id, a.transaction_id, a.action, a.confidence,
                    a.priority_score, a.band, a.factors, a.checks, a.components,
                    a.origin, a.as_of_epoch,
                    t.src_account_id, t.dst_account_id, t.amount_paise,
                    t.channel, t.narration, t.status AS ledger_status,
                    s.device_id, s.ip_id, s.auth_method,
                    d.outcome AS decision_outcome
             FROM txn_assessments a
             JOIN transactions t ON t.transaction_id = a.transaction_id
             LEFT JOIN sessions s ON s.session_id = a.session_id
             -- The binding decision, not only the advisory action. They use
             -- different vocabularies and they are not the same statement: an
             -- assessment at priority 97 recommends HOLD, while the policy
             -- DECLINES it outright. A feed that showed only the action left a
             -- reader looking for that payment in the held queue, where it
             -- correctly is not, because no money was reserved -- none moved
             -- at all.
             LEFT JOIN txn_decisions d
                    ON d.transaction_id = a.transaction_id"""
    params: list[Any] = []
    if action:
        sql += " WHERE a.action = ?"
        params.append(action.upper())
    sql += " ORDER BY a.as_of_epoch DESC, a.rowid DESC LIMIT ?"
    params.append(limit)

    rows = []
    for r in store.query(sql, params):
        factors = json.loads(r["factors"] or "[]")
        checks = json.loads(r["checks"] or "[]")
        components = json.loads(r["components"] or "{}")
        evaluated = sum(1 for c in components.values() if c.get("available"))
        rows.append({
            "assessment_id": r["assessment_id"],
            "transaction_id": r["transaction_id"],
            "action": r["action"],
            # What the platform recommended, and what it actually did. Both,
            # because the second is the one that happened to the money.
            "decision": r["decision_outcome"],
            "ledger_status": r["ledger_status"],
            "confidence": round(r["confidence"], 3),
            "priority": r["priority_score"],
            "band": r["band"],
            "origin": r["origin"],
            "src_account_id": r["src_account_id"],
            "dst_account_id": r["dst_account_id"],
            "amount_paise": r["amount_paise"],
            "channel": r["channel"],
            "note": r["narration"],
            "device_id": r["device_id"],
            "ip_id": r["ip_id"],
            "auth_method": r["auth_method"],
            "factor_count": len(factors),
            "top_factor": factors[0]["text"] if factors else None,
            # So a cleared payment can say what was done rather than showing a
            # blank cell. "We ran sixteen checks and none of them found
            # anything" is a result; an empty row looks like a failure.
            "checks_run": len(checks),
            "components_evaluated": evaluated,
            "components_total": len(components),
            "at": epoch_to_iso(r["as_of_epoch"]),
        })

    counts = {
        r["action"]: r["n"]
        for r in store.query(
            "SELECT action, COUNT(*) AS n FROM txn_assessments GROUP BY action"
        )
    }
    return {
        "rows": rows,
        "counts": counts,
        "total": int(store.count("txn_assessments")),
        "rescore": {
            "pending": _state["pending"],
            "running": _state["rescoring"],
            "runs": _state["runs"],
            "last": _state["last_result"],
        },
    }


@router.get("/transactions/{transaction_id}")
def api_transaction(transaction_id: str,
                    who: dict[str, Any] = Depends(require_investigator)
                    ) -> dict[str, Any]:
    """The full assessment case file for one payment."""
    store = get_store()
    a = store.one(
        "SELECT * FROM txn_assessments WHERE transaction_id=? "
        "ORDER BY rowid DESC LIMIT 1", (transaction_id,),
    )
    t = store.one("SELECT * FROM transactions WHERE transaction_id=?",
                  (transaction_id,))
    if t is None:
        raise HTTPException(404, f"unknown transaction {transaction_id}")

    session = None
    device = None
    ip = None
    if a is not None and a["session_id"]:
        srow = store.one("SELECT * FROM sessions WHERE session_id=?",
                         (a["session_id"],))
        if srow is not None:
            session = {
                "session_id": srow["session_id"],
                "started_at": srow["started_at"],
                "auth_method": srow["auth_method"],
                "auth_result": srow["auth_result"],
                "txn_count": srow["txn_count"],
            }
            if srow["device_id"]:
                d = store.one("SELECT * FROM devices WHERE device_id=?",
                              (srow["device_id"],))
                if d is not None:
                    device = {
                        "device_id": d["device_id"],
                        "fingerprint_hash": d["fingerprint_hash"],
                        "os": d["os"], "model_class": d["model_class"],
                        "app_version": d["app_version"],
                        "population_share": d["population_share"],
                        "first_seen": d["first_seen"], "last_seen": d["last_seen"],
                        "attributes": _device_attributes(store, d["device_id"]),
                    }
            if srow["ip_id"]:
                i = store.one("SELECT * FROM ip_addresses WHERE ip_id=?",
                              (srow["ip_id"],))
                if i is not None:
                    ip = {
                        "ip_id": i["ip_id"], "ip_address": i["ip_address"],
                        "asn": i["asn"], "isp": i["isp"],
                        "network_type": i["network_type"],
                        "cgnat_suspected": bool(i["cgnat_suspected"]),
                        "geo_country": i["geo_country"],
                        "geo_region": i["geo_region"], "geo_city": i["geo_city"],
                    }

    payee = store.one(
        "SELECT account_id, opened_at, account_type, merchant_registered, status "
        "FROM accounts WHERE account_id=?", (t["dst_account_id"],),
    )
    payee_score = store.one(
        "SELECT priority_score, band FROM risk_scores WHERE subject_type='account'"
        " AND subject_id=? ORDER BY score_id DESC LIMIT 1", (t["dst_account_id"],),
    )

    payload: dict[str, Any] = {
        "transaction": {
            "transaction_id": t["transaction_id"],
            "at": t["ts_utc"], "ts_epoch": t["ts_epoch"],
            "src_account_id": t["src_account_id"],
            "dst_account_id": t["dst_account_id"],
            "amount_paise": t["amount_paise"], "channel": t["channel"],
            "txn_type": t["txn_type"], "status": t["status"],
            "note": t["narration"], "evidence_id": t["evidence_id"],
        },
        "session": session, "device": device, "ip": ip,
        "payee": {
            "account_id": payee["account_id"],
            "opened_at": payee["opened_at"],
            "account_type": payee["account_type"],
            "merchant_registered": bool(payee["merchant_registered"]),
            "status": payee["status"],
            "priority": payee_score["priority_score"] if payee_score else None,
            "band": payee_score["band"] if payee_score else None,
        } if payee else None,
        "assessed": a is not None,
    }
    if a is not None:
        payload["assessment"] = {
            "assessment_id": a["assessment_id"],
            "action": a["action"],
            "confidence": round(a["confidence"], 3),
            "priority_score": a["priority_score"],
            "band": a["band"],
            "components": json.loads(a["components"]),
            "factors": json.loads(a["factors"] or "[]"),
            "checks": json.loads(a["checks"] or "[]"),
            "evidence_ids": json.loads(a["evidence_ids"] or "[]"),
            "origin": a["origin"],
            "model_version": a["model_version"],
            "ruleset_version": a["ruleset_version"],
            "as_of": epoch_to_iso(a["as_of_epoch"]),
        }
        payload["limitations"] = _limitations(a, device, ip)
    payload["disclaimer"] = (
        "Investigation priority assessment. Not a determination of fraud "
        "or of any person's conduct."
    )
    return payload


def _device_attributes(store: Store, device_id: str) -> dict[str, Any] | None:
    """What the handset reported, for the case file.

    Returned as observed and labelled as a claim: every field is
    client-supplied, and an interface that presents it as established fact
    would be overstating what a browser can prove about itself.
    """
    row = store.one(
        "SELECT * FROM app_device_attributes WHERE device_id=?", (device_id,)
    )
    if row is None:
        return None
    d = dict(row)
    raw = {}
    try:
        raw = json.loads(d.get("raw") or "{}")
    except Exception:
        raw = {}
    d["emulator_hints"] = raw.get("emulator_hints") or []
    d.pop("raw", None)
    return d


def _limitations(assessment, device, ip) -> list[str]:
    """State plainly what this assessment could not see.

    A limitations block is mandatory in the design's AI chapter for the same
    reason it is mandatory here: a reader who is not told what was missing will
    assume nothing was.
    """
    out: list[str] = []
    components = json.loads(assessment["components"])
    missing = [k for k, v in components.items() if not v["available"]]
    if missing:
        out.append(
            "No signal was available from: " + ", ".join(sorted(missing))
            + ". These components were excluded from the score rather than "
              "counted as zero."
        )
    if device is None:
        out.append("No device telemetry accompanied this payment.")
    if ip is None:
        out.append("No originating address was recorded for this payment.")
    elif ip.get("cgnat_suspected"):
        out.append(
            "The originating address is carrier-grade NAT, shared by many "
            "unrelated subscribers; address-sharing carries no weight here."
        )
    if assessment["origin"] == "SIMULATED":
        out.append(
            "The originating address was supplied by the demonstration header, "
            "not observed from the connection. Every origin signal in this "
            "assessment rests on a simulated value."
        )
    if assessment["model_version"] is None:
        out.append("No trained classifier contributed to this assessment.")
    out.append(
        "Device and address sharing have innocent explanations and are not, "
        "alone, evidence of coordination."
    )
    return out


@router.get("/latency")
def api_latency(who: dict[str, Any] = Depends(require_investigator)
                ) -> dict[str, Any]:
    """How long the platform takes to decide, measured rather than asserted.

    The authorisation claim is an ordering claim: the decision happens before
    the money moves. An ordering claim with no measured distribution behind it
    is a design intention. This endpoint reads the distribution back out of
    `txn_decisions`, where every decision has been recording its own cost all
    along.
    """
    return latency_report(get_store())


@router.get("/status")
def api_live_status(who: dict[str, Any] = Depends(require_investigator)
                    ) -> dict[str, Any]:
    store = get_store()
    latency = latency_report(store)
    return {
        "latency": {
            "budget_ms": latency["budget_ms"],
            **latency["overall"],
            "over_budget": latency["over_budget"],
        },
        "db": _state["db_path"],
        "demo_mode": demo_mode(),
        "rate_limits": security.limits_in_force(),
        "app_users": store.count("app_users"),
        "bindings": store.count("app_device_bindings"),
        "assessments": store.count("txn_assessments"),
        "auth_attempts": store.count("auth_attempts"),
        "ruleset_version": ruleset_version(),
        "rescore": {
            "pending": _state["pending"],
            "running": _state["rescoring"],
            "runs": _state["runs"],
            "last": _state["last_result"],
        },
    }
