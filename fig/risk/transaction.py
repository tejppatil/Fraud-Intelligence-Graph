"""Per-transaction assessment, produced at the moment a payment is submitted.

The account-level Investigation Priority Score answers "who deserves an
analyst's attention this week". It is computed over the whole population, from
behavioural profiles built over days. That is the right shape for a queue and
the wrong shape for a payment, because a payment needs an answer before it
settles and has no days of history behind it.

This module answers a different question with the evidence that exists at the
instant of the payment: the session it was authorised in, the device and
address that session came from, how the amount and pace compare with the
account's own history, and what is already known about the payee. It produces a
recommended **action** -- clear, monitor, review, or hold -- and the ranked
reasons for it.

Three properties are inherited deliberately rather than reimplemented:

  * the arithmetic is :meth:`fig.risk.fusion.FusionEngine.combine`, the same
    reliability-weighted fusion the account score uses, so a component means
    the same thing in both places and cannot drift;
  * a non-zero priority with no named reason raises, because the fusion layer
    refuses to produce one;
  * suppressions, not thresholds, are the false-positive control -- a signal
    that has an ordinary explanation is carried with the explanation attached
    and contributes nothing, exactly as the rule engine does it.

And one property is added. Every check that ran is recorded whether it fired or
not. A cleared payment that can say "the device is the registered one, the
address matches the usual carrier, and this payee has been paid eleven times
before" is evidence; a cleared payment that is merely silent is not.

Nothing here decides that a payment is fraudulent. `HOLD` is a recommendation
that a person look before money moves, and the table it is written to has no
column in which a verdict could be stored.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any

from ..analytics.chain import Hop, binding_method
from ..analytics.chain import walk as walk_chain
from ..config import SETTINGS, ChainConfig, FusionConfig
from ..db.store import Store, epoch_to_iso, utc_now
from ..graph.projection import rarity_threshold
from ..ip_intelligence import compute_ip_features, score_ip_risk
from .fusion import DISCLAIMER, FusionEngine, RiskScore, Signal

# ---------------------------------------------------------------- constants

#: Contribution weights, on the same scale the rule engine uses: a single
#: strong rule contributes 16-22 points, and the corroboration threshold in
#: `FusionConfig` is 35, so roughly two signals inside one component are needed
#: before that component counts as corroborating. Keeping this scale aligned is
#: what lets a transaction score be read against an account score.
WEIGHTS: dict[str, float] = {
    # --- digital infrastructure -----------------------------------------
    "device_unknown_to_account": 26.0,
    "device_new_to_platform": 20.0,
    "device_binding_fresh": 30.0,
    "device_fingerprint_shared": 20.0,
    # Deliberately light. Both rest on what the client said about itself, and a
    # claim is weaker evidence than an observation.
    "device_automation_hints": 16.0,
    "device_timezone_mismatch": 18.0,
    # --- authentication path ---------------------------------------------
    "auth_failure_burst": 24.0,
    "auth_step_down_to_otp": 28.0,
    # --- access policy history --------------------------------------------
    # Two refusals in a day on one account is somebody trying different
    # connections until one gets through. Weighed on the address component,
    # because that is what was being varied.
    "repeated_policy_blocks": 24.0,
    # --- financial behaviour ---------------------------------------------
    "amount_above_history": 26.0,
    "velocity_burst": 22.0,
    "first_time_payee": 12.0,
    "rapid_pass_through": 24.0,
    # --- graph structure --------------------------------------------------
    "payee_recently_opened": 22.0,
    "payee_fan_in": 28.0,
    "payee_already_prioritised": 30.0,
}

#: A device seen for the first time within this many seconds of the payment is
#: "new". Fifteen minutes is chosen to cover install-then-pay, which is the
#: takeover shape, without catching a user who installed the app yesterday.
NEW_DEVICE_SECONDS = 15 * 60

#: A binding created within this window is "fresh". An account added to a
#: device a day ago and paid from today is a different object from one added
#: four minutes ago.
FRESH_BINDING_SECONDS = 24 * 3600

#: Window for counting failed authentication before the session.
AUTH_BURST_SECONDS = 30 * 60

#: Earlier access-policy refusals on one account inside this window, at or
#: above this count, are themselves a signal on its next payment.
POLICY_BLOCK_WINDOW_SECONDS = 24 * 3600
REPEATED_POLICY_BLOCKS = 2

#: Window for the pass-through test: money in, then straight back out.
PASS_THROUGH_SECONDS = 30 * 60

#: An account opened more recently than this counts as young.
YOUNG_ACCOUNT_DAYS = 14

#: Distinct senders to the payee in 24h at which the fan-in signal saturates.
FAN_IN_TRIGGER = 5
FAN_IN_SATURATE = 15

#: A fingerprint at or above this population share collides by construction and
#: is not permitted to generate a high-confidence link. The effective cutoff is
#: scale-aware -- see `fig.graph.projection.rarity_threshold`, which this shares
#: with the digital graph so both layers guard collisions identically.
FINGERPRINT_RARITY_MAX = 0.001

#: The payee's own priority is carried into this payment's graph-structure
#: component at this fraction of its value. Below 1.0 because the score is a
#: judgement about the account, not about this payment: paying an account that
#: warrants investigation is a reason to look, not the same reason.
PAYEE_PRIORITY_TRANSFER = 0.80

#: Minimum payee priority worth carrying across at all. 41 is the floor of the
#: ELEVATED band, so anything the platform ranks merely LOW or MODERATE is left
#: out rather than added as noise.
PAYEE_PRIORITY_FLOOR = 41

#: Coarse timezone region expected for an address geolocating to a country.
#: Only the continent-level prefix, because city-level geolocation is
#: unreliable and the design says so; this catches "clock says America,
#: address says India", not "clock is an hour out".
_TZ_REGION_BY_COUNTRY: dict[str, str] = {
    "IN": "Asia", "PK": "Asia", "BD": "Asia", "LK": "Asia", "NP": "Asia",
    "SG": "Asia", "MY": "Asia", "ID": "Asia", "TH": "Asia", "PH": "Asia",
    "CN": "Asia", "JP": "Asia", "KR": "Asia", "AE": "Asia", "SA": "Asia",
    "US": "America", "CA": "America", "MX": "America", "BR": "America",
    "AR": "America", "CL": "America", "CO": "America",
    "GB": "Europe", "IE": "Europe", "FR": "Europe", "DE": "Europe",
    "NL": "Europe", "ES": "Europe", "IT": "Europe", "PL": "Europe",
    "RU": "Europe", "SE": "Europe", "CH": "Europe", "RO": "Europe",
    "AU": "Australia", "NZ": "Pacific",
    "ZA": "Africa", "NG": "Africa", "KE": "Africa", "EG": "Africa",
}

#: Band -> recommended action. The bands themselves are unchanged from
#: `fig.config.BANDS`; this is only the mapping from attention to next step.
ACTIONS: dict[str, str] = {
    "CRITICAL": "HOLD",
    "HIGH": "REVIEW",
    "ELEVATED": "MONITOR",
    "MODERATE": "CLEAR",
    "LOW": "CLEAR",
}

VALID_ACTIONS = ("CLEAR", "MONITOR", "REVIEW", "HOLD")


def duration_text(seconds: int) -> str:
    """'2 h 10 m', '4 m', '35 s' -- for explanations a person reads."""
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} s"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} m"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} m" if minutes else f"{hours} h"


def _ramp(value: float, trigger: float, saturate: float) -> float:
    """0.0 below the trigger, rising linearly to 1.0 at saturation."""
    if value <= trigger:
        return 0.0
    if value >= saturate:
        return 1.0
    return (value - trigger) / (saturate - trigger)


# ------------------------------------------------------------------ results
@dataclass
class Check:
    """One test that was evaluated, and what it found.

    `fired` False is not an absence of information -- it is the positive
    statement that the test ran and the answer was ordinary.
    """

    code: str
    fired: bool
    text: str
    values: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"code": self.code, "fired": self.fired,
                "text": self.text, "values": self.values}


@dataclass
class Assessment:
    transaction_id: str
    session_id: str | None
    action: str
    confidence: float
    score: RiskScore
    checks: list[Check]
    evidence_ids: list[str] = field(default_factory=list)
    origin: str = "OBSERVED"
    assessment_id: str = ""
    #: The mule chain this payment completes, when it completes one of three
    #: or more hops. Persisted to `mule_chains` by the caller.
    chain: dict[str, Any] | None = None

    @property
    def factors(self) -> list[dict[str, Any]]:
        return [s.as_dict() for s in self.score.signals if not s.suppressed_by]

    @property
    def suppressed(self) -> list[dict[str, Any]]:
        return [s.as_dict() for s in self.score.signals if s.suppressed_by]

    def as_dict(self) -> dict[str, Any]:
        return {
            "assessment_id": self.assessment_id,
            "transaction_id": self.transaction_id,
            "session_id": self.session_id,
            "action": self.action,
            "confidence": round(self.confidence, 3),
            "priority_score": self.score.priority,
            "band": self.score.band,
            "components": self.score.components,
            "corroboration_bonus": round(self.score.corroboration, 3),
            "factors": self.factors,
            "suppressed_factors": self.suppressed,
            "checks": [c.as_dict() for c in self.checks],
            "evidence_ids": self.evidence_ids,
            "origin": self.origin,
            "model_version": self.score.model_version,
            "ruleset_version": self.score.ruleset_version,
            "as_of": epoch_to_iso(self.score.as_of_epoch),
            "as_of_epoch": self.score.as_of_epoch,
            "disclaimer": DISCLAIMER,
        }


# ----------------------------------------------------------------- assessor
class TransactionAssessor:
    """Assess one payment against everything known at the moment it is made."""

    def __init__(
        self,
        store: Store,
        ruleset_version: str,
        cfg: FusionConfig | None = None,
        model_version: str | None = None,
        home_country: str | None = None,
    ) -> None:
        self.store = store
        self.ruleset_version = ruleset_version
        self.fusion = FusionEngine(cfg or SETTINGS.fusion)
        self.model_version = model_version
        self.home_country = home_country

    # ------------------------------------------------------------- entry pt
    def assess(
        self,
        txn: dict[str, Any],
        session: dict[str, Any] | None = None,
        origin: str = "OBSERVED",
        model_score: tuple[float, list[str]] | None = None,
    ) -> Assessment:
        """Score one payment.

        `txn` needs at least transaction_id, ts_epoch, src_account_id,
        dst_account_id and amount_paise. `session` is the authenticated session
        the payment was submitted in; when it is None the whole digital layer
        is reported as unavailable rather than as clean, because not looking
        and looking-and-finding-nothing are different claims.

        `model_score` is the optional classifier output as (probability,
        drivers). Absent, the `model_score` component is simply not available,
        which the fusion layer already handles as absence rather than zero.
        """
        signals: list[Signal] = []
        checks: list[Check] = []
        raw: dict[str, float] = {}
        # Components whose checks actually ran. A component in here but not in
        # `raw` was examined and came back ordinary, which the interface must
        # be able to say -- it is a different claim from having no telemetry.
        evaluated: set[str] = set()
        ts = int(txn["ts_epoch"])

        self._digital_signals(txn, session, ts, signals, checks, raw, evaluated)
        self._ip_signals(txn, session, ts, signals, checks, raw, evaluated)
        self._policy_history_signals(txn, ts, signals, checks, raw, evaluated)
        self._behaviour_signals(txn, ts, signals, checks, raw, evaluated)
        chain = self._chain_signals(txn, session, ts, signals, checks, raw,
                                    evaluated)
        self._payee_signals(txn, ts, signals, checks, raw, evaluated)
        self._model_signal(model_score, signals, checks, raw, evaluated)

        score = self.fusion.combine(
            subject=str(txn["transaction_id"]),
            signals=signals,
            raw=raw,
            as_of_epoch=ts,
            ruleset_version=self.ruleset_version,
            subject_type="transaction",
            model_version=self.model_version,
            evaluated=evaluated,
        )

        return Assessment(
            transaction_id=str(txn["transaction_id"]),
            session_id=(session or {}).get("session_id"),
            action=ACTIONS.get(score.band, "CLEAR"),
            confidence=self._confidence(score),
            score=score,
            checks=checks,
            origin=origin,
            chain=chain,
        )

    # ------------------------------------------------------------ confidence
    def _confidence(self, score: RiskScore) -> float:
        """How much weight the assessment itself can bear.

        This is confidence in the *assessment*, not a probability that anything
        is wrong. It rises with evidence coverage -- how much of the available
        weight was actually observable for this payment -- and with
        corroboration across independent modes. A HOLD resting on one component
        with no telemetry is a weaker object than a HOLD resting on four that
        agree, and the interface should be able to say so.
        """
        total = sum(c["weight"] for c in score.components.values()) or 1.0
        covered = sum(
            c["weight"] for c in score.components.values() if c["available"]
        )
        coverage = covered / total
        return round(min(1.0, 0.30 + 0.45 * coverage + 0.25 * score.corroboration), 3)

    # -------------------------------------------------------------- digital
    def _digital_signals(
        self,
        txn: dict[str, Any],
        session: dict[str, Any] | None,
        ts: int,
        signals: list[Signal],
        checks: list[Check],
        raw: dict[str, float],
        evaluated: set[str],
    ) -> None:
        src = txn["src_account_id"]
        device_id = (session or {}).get("device_id")

        if session is None or not device_id:
            checks.append(Check(
                "device_telemetry", False,
                "No device telemetry accompanied this payment; the digital "
                "component was not evaluated.",
            ))
            return

        # There is a device to examine, so the component was evaluated --
        # whether or not anything about it turns out to be unusual.
        evaluated.add("digital_infra")
        dev = self.store.one(
            "SELECT device_id, fingerprint_hash, os, model_class, "
            "population_share, first_seen FROM devices WHERE device_id=?",
            (device_id,),
        )

        def add(code: str, text: str, values: dict[str, Any],
                suppressed_by: str | None = None) -> None:
            w = WEIGHTS[code]
            signals.append(Signal(f"txn:{code}", "digital_infra",
                                  0.0 if suppressed_by else w, text, values,
                                  suppressed_by))
            if not suppressed_by:
                raw["digital_infra"] = raw.get("digital_infra", 0.0) + w
            checks.append(Check(
                code, suppressed_by is None,
                text if suppressed_by is None
                else f"{text} Not counted: {suppressed_by}.",
                values,
            ))

        # --- has this account ever been used from this device before? -----
        binding = self.store.one(
            "SELECT method, bound_epoch FROM app_device_bindings "
            "WHERE device_id=? AND account_id=?",
            (device_id, src),
        )
        prior_sessions = int(self.store.scalar(
            "SELECT COUNT(*) FROM sessions WHERE account_id=? AND device_id=? "
            "AND started_epoch <= ? AND session_id <> ?",
            (src, device_id, ts, session.get("session_id") or ""),
        ) or 0)

        if binding is None:
            add("device_unknown_to_account",
                f"Payment authorised from device {device_id}, which has never "
                f"been registered to or added by account {src}.",
                {"device_id": device_id, "prior_sessions": prior_sessions})
        elif (binding["method"] == "ADDED"
              and ts - int(binding["bound_epoch"]) <= FRESH_BINDING_SECONDS):
            mins = max(1, (ts - int(binding["bound_epoch"])) // 60)
            add("device_binding_fresh",
                f"Account {src} was added to device {device_id} {mins} minutes "
                f"before this payment, on a device it had not been used from "
                f"before.",
                {"device_id": device_id, "minutes_since_binding": mins,
                 "method": binding["method"]})
        else:
            checks.append(Check(
                "device_binding", False,
                f"Device {device_id} is a {binding['method'].lower()} device "
                f"for this account, bound "
                f"{epoch_to_iso(int(binding['bound_epoch']))}.",
                {"device_id": device_id, "method": binding["method"],
                 "prior_sessions": prior_sessions},
            ))

        # --- is the device itself new to the platform? --------------------
        first_seen_epoch = self._first_session_epoch(device_id)
        if first_seen_epoch is not None and ts - first_seen_epoch <= NEW_DEVICE_SECONDS:
            mins = max(1, (ts - first_seen_epoch) // 60)
            # Installing the app and paying from it is what enrolment looks
            # like. The signal is meant to catch a device that is new to an
            # account that is not, so on the account's own registration device
            # it is carried with the explanation and contributes nothing.
            own_device = binding is not None and binding["method"] == "REGISTERED"
            add("device_new_to_platform",
                f"Device {device_id} was first seen by the platform {mins} "
                f"minutes before this payment.",
                {"device_id": device_id, "minutes_known": mins},
                suppressed_by=("this is the device the account was registered "
                               "on") if own_device else None)
        else:
            checks.append(Check(
                "device_age", False,
                f"Device {device_id} has been known to the platform since "
                + (epoch_to_iso(first_seen_epoch) if first_seen_epoch
                   else "an earlier batch")
                + ".",
                {"device_id": device_id},
            ))

        # --- is this handset carrying other accounts? ----------------------
        # Two different questions, deliberately kept apart.
        #
        # Other accounts on *this device id* is a direct observation: it is
        # provably the same handset, so there is no collision to guard against
        # and the rarity test does not apply.
        #
        # Other accounts on a *different device id* that merely hashes to the
        # same fingerprint is an inference, and a coarse fingerprint collides
        # across thousands of identical handsets. That one is guarded, because
        # a system that treats collision as identity will confidently accuse
        # the innocent.
        same_device = int(self.store.scalar(
            "SELECT COUNT(DISTINCT account_id) FROM sessions "
            "WHERE device_id=? AND account_id <> ?",
            (device_id, src),
        ) or 0)
        fp_peers = int(self.store.scalar(
            "SELECT COUNT(DISTINCT s.account_id) FROM sessions s "
            "JOIN devices d ON d.device_id = s.device_id "
            "WHERE d.fingerprint_hash = "
            "  (SELECT fingerprint_hash FROM devices WHERE device_id=?) "
            "AND d.device_id <> ? AND s.account_id <> ?",
            (device_id, device_id, src),
        ) or 0)

        share = (float(dev["population_share"])
                 if dev and dev["population_share"] is not None else 1.0)
        n_devices = int(self.store.scalar("SELECT COUNT(*) FROM devices") or 0)
        cutoff = rarity_threshold(n_devices, FINGERPRINT_RARITY_MAX)

        if same_device >= 2:
            add("device_fingerprint_shared",
                f"{same_device} other accounts have been used from this same "
                f"handset ({device_id}).",
                {"peers": same_device, "basis": "same_device_id",
                 "population_share": share})
        elif fp_peers >= 2:
            add("device_fingerprint_shared",
                f"{fp_peers} accounts on other handsets share this device "
                f"fingerprint (population share {share:.5f}, rarity cutoff "
                f"{cutoff:.5f}).",
                {"peers": fp_peers, "basis": "fingerprint_hash",
                 "population_share": share, "rarity_cutoff": cutoff},
                suppressed_by=(None if share < cutoff
                               else "fingerprint is not rare in the "
                                    "population, so a match may be collision"))
        else:
            checks.append(Check(
                "device_sharing", False,
                "No other account has been seen from this handset"
                + (f", and {fp_peers} on a colliding fingerprint"
                   if fp_peers else "") + ".",
                {"peers": same_device, "fingerprint_peers": fp_peers},
            ))

        self._attribute_signals(device_id, session, add, checks)
        self._auth_signals(txn, session, ts, signals, checks, raw, evaluated)

    def _attribute_signals(self, device_id: str, session: dict[str, Any],
                           add, checks: list[Check]) -> None:
        """Signals from what the handset said about itself.

        Weak by construction and weighted accordingly. Every field behind these
        is client-supplied, so what they establish is what the client *claimed*
        -- which is still worth knowing, because an operator running a hundred
        accounts through one emulator has to make that claim a hundred times.
        """
        row = self.store.one(
            "SELECT timezone, tz_offset_min, emulator_hint, raw, platform, "
            "       gpu_renderer FROM app_device_attributes WHERE device_id=?",
            (device_id,),
        )
        if row is None:
            checks.append(Check(
                "device_attributes", False,
                "The handset reported no attributes beyond its fingerprint.",
            ))
            return

        hints: list[str] = []
        try:
            hints = (json.loads(row["raw"] or "{}").get("emulator_hints") or [])
        except Exception:
            hints = []

        if hints:
            # Reported as a count with the reasons named, never as "this is an
            # emulator". A laptop browser trips several of these legitimately,
            # which is exactly why the weight is low and the text is careful.
            add("device_automation_hints",
                f"Handset reported {len(hints)} weak automation indicator"
                f"{'s' if len(hints) != 1 else ''}: {'; '.join(hints[:3])}.",
                {"hints": hints, "count": len(hints)},
                suppressed_by=("a single weak indicator is ordinary on "
                               "consumer hardware") if len(hints) < 2 else None)
        else:
            checks.append(Check(
                "device_automation_hints", False,
                "Nothing in the reported device attributes suggests an "
                "emulator or automation.",
                {"count": 0},
            ))

        # A handset clock in one region and an address in another is the
        # cheapest tell there is for a rented proxy: operators change the
        # address and forget the timezone.
        tz = (row["timezone"] or "")
        ip_country = None
        if session.get("ip_id"):
            ip_country = self.store.scalar(
                "SELECT geo_country FROM ip_addresses WHERE ip_id=?",
                (session["ip_id"],),
            )
        if tz and ip_country:
            tz_region = tz.split("/")[0]
            expected = _TZ_REGION_BY_COUNTRY.get(str(ip_country).upper())
            if expected and tz_region != expected:
                add("device_timezone_mismatch",
                    f"Handset clock is set to {tz} but the address geolocates "
                    f"to {ip_country}.",
                    {"timezone": tz, "ip_country": ip_country})
            else:
                checks.append(Check(
                    "device_timezone_mismatch", False,
                    f"Handset clock ({tz}) is consistent with the address "
                    f"geolocation ({ip_country}).",
                    {"timezone": tz, "ip_country": ip_country},
                ))
        else:
            checks.append(Check(
                "device_timezone_mismatch", False,
                "Not enough geolocation to compare the handset clock against "
                "the address.",
                {"timezone": tz or None, "ip_country": ip_country},
            ))

    def _first_session_epoch(self, device_id: str) -> int | None:
        row = self.store.scalar(
            "SELECT MIN(started_epoch) FROM sessions WHERE device_id=?",
            (device_id,),
        )
        return int(row) if row is not None else None

    # ----------------------------------------------------------------- auth
    def _auth_signals(
        self,
        txn: dict[str, Any],
        session: dict[str, Any],
        ts: int,
        signals: list[Signal],
        checks: list[Check],
        raw: dict[str, float],
        evaluated: set[str],
    ) -> None:
        """Failed attempts before a success, and authentication that stepped
        down to a channel an attacker can intercept.

        The OTP case is the one worth being careful about. OTP on its own is
        ordinary -- plenty of legitimate logins use it. What is not ordinary is
        OTP succeeding immediately after the stronger factors failed, which is
        the signature of someone who has the phone number but not the device.
        """
        src = txn["src_account_id"]
        started = int(session.get("started_epoch") or ts)
        attempts = self.store.query(
            "SELECT auth_method, auth_result, ts_epoch FROM auth_attempts "
            "WHERE account_id=? AND ts_epoch BETWEEN ? AND ? ORDER BY ts_epoch",
            (src, started - AUTH_BURST_SECONDS, started),
        )
        failed = [a for a in attempts if a["auth_result"] == "FAILED"]

        def add(code: str, text: str, values: dict[str, Any]) -> None:
            w = WEIGHTS[code]
            signals.append(Signal(f"txn:{code}", "digital_infra", w, text, values))
            raw["digital_infra"] = raw.get("digital_infra", 0.0) + w
            checks.append(Check(code, True, text, values))

        if len(failed) >= 2:
            add("auth_failure_burst",
                f"{len(failed)} failed authentication attempts in the "
                f"{AUTH_BURST_SECONDS // 60} minutes before this session.",
                {"failed": len(failed),
                 "methods": sorted({a["auth_method"] for a in failed})})
        else:
            checks.append(Check(
                "auth_failures", False,
                f"{len(failed)} failed authentication attempt(s) before this "
                f"session -- not a burst.",
                {"failed": len(failed)},
            ))

        method = (session.get("auth_method") or "").upper()
        stepped_down = {a["auth_method"] for a in failed} & {"BIOMETRIC", "PIN"}
        if method == "OTP" and stepped_down:
            add("auth_step_down_to_otp",
                f"Session authenticated by OTP after "
                f"{', '.join(sorted(stepped_down)).lower()} authentication "
                f"failed on the same account.",
                {"auth_method": method, "failed_methods": sorted(stepped_down)})
        else:
            checks.append(Check(
                "auth_method", False,
                f"Session authenticated by {method or 'an unrecorded method'} "
                f"with no preceding stronger-factor failure.",
                {"auth_method": method or None},
            ))

    # ------------------------------------------------------------------- ip
    def _ip_signals(
        self,
        txn: dict[str, Any],
        session: dict[str, Any] | None,
        ts: int,
        signals: list[Signal],
        checks: list[Check],
        raw: dict[str, float],
        evaluated: set[str],
    ) -> None:
        """Delegate wholly to the IP intelligence module.

        Its signals arrive already scored, already explained and already
        guarded against the CGNAT false positive that would otherwise flag an
        entire mobile carrier, so they are carried through with their own text
        rather than re-derived here.
        """
        src = txn["src_account_id"]
        ip_id = (session or {}).get("ip_id")
        if session is None or not ip_id:
            checks.append(Check(
                "ip_origin", False,
                "No address was recorded for this payment; the origin "
                "component was not evaluated.",
            ))
            return

        row = self.store.one(
            "SELECT ip_address, asn, isp, network_type, proxy_p, vpn_p, "
            "hosting_p, cgnat_suspected, geo_country, geo_region "
            "FROM ip_addresses WHERE ip_id=?",
            (ip_id,),
        )
        intel = None
        if row is not None:
            # Three-state discipline: a probability below the threshold means
            # "not indicated", not "confirmed absent", so it is passed as None
            # rather than False and the scorer records it as an unknown.
            intel = {
                "ip_address": row["ip_address"],
                "asn": row["asn"],
                "organization": row["isp"],
                "country": row["geo_country"],
                "region": row["geo_region"],
                "asn_category": row["network_type"],
                "is_datacenter": True if row["network_type"] == "datacenter" else None,
                "is_proxy": True if float(row["proxy_p"] or 0) > 0.5 else None,
                "is_vpn": True if float(row["vpn_p"] or 0) > 0.5 else None,
                "is_tor": None,
                "cgnat_suspected": bool(row["cgnat_suspected"]),
            }

        evaluated.add("ip_origin")
        feats = compute_ip_features(self.store, src, as_of_epoch=ts)
        risk = score_ip_risk(feats, intel, home=self.home_country)

        for sig in risk.get("signals", []):
            signals.append(Signal(
                source=f"ip:{sig['code']}",
                component="ip_origin",
                contribution=float(sig["weight"]),
                text=sig["text"],
                values=sig.get("evidence", {}),
            ))
            checks.append(Check(f"ip:{sig['code']}", True, sig["text"],
                                sig.get("evidence", {})))
        if risk.get("risk_score"):
            raw["ip_origin"] = float(risk["risk_score"])
        else:
            checks.append(Check(
                "ip_origin", False,
                f"Address {row['ip_address'] if row else ip_id} produced no "
                f"elevated origin signal.",
                {"ip_id": ip_id,
                 "network_type": row["network_type"] if row else None},
            ))
        for unknown in risk.get("unknowns", []):
            checks.append(Check("ip_unknown", False, unknown, {}))

    def _policy_history_signals(
        self,
        txn: dict[str, Any],
        ts: int,
        signals: list[Signal],
        checks: list[Check],
        raw: dict[str, float],
        evaluated: set[str],
    ) -> None:
        """Earlier refusals by the access policy on this account.

        The policy itself rules on one connection at a time. What it cannot see
        is the pattern across attempts -- a VPN, then a foreign address, then a
        domestic one -- which is an account being walked through connections
        until one is accepted. That pattern belongs in the score of the attempt
        that finally passes.
        """
        src = txn["src_account_id"]
        blocks = int(self.store.scalar(
            "SELECT COUNT(*) FROM txn_decisions d "
            "JOIN transactions t ON t.transaction_id = d.transaction_id "
            "WHERE t.src_account_id=? AND d.decided_epoch BETWEEN ? AND ? "
            "AND d.reasons LIKE '%\"policy:%'",
            (src, ts - POLICY_BLOCK_WINDOW_SECONDS, ts),
        ) or 0)
        if blocks >= REPEATED_POLICY_BLOCKS:
            w = WEIGHTS["repeated_policy_blocks"]
            text = (f"{blocks} earlier payments from this account were refused "
                    f"by the access policy in the last "
                    f"{POLICY_BLOCK_WINDOW_SECONDS // 3600} hours.")
            evaluated.add("ip_origin")
            signals.append(Signal("txn:repeated_policy_blocks", "ip_origin", w,
                                  text, {"blocks_24h": blocks}))
            raw["ip_origin"] = raw.get("ip_origin", 0.0) + w
            checks.append(Check("repeated_policy_blocks", True, text,
                                {"blocks_24h": blocks}))
        else:
            checks.append(Check(
                "repeated_policy_blocks", False,
                f"{blocks} payment(s) from this account refused by the access "
                f"policy in the last {POLICY_BLOCK_WINDOW_SECONDS // 3600} hours.",
                {"blocks_24h": blocks},
            ))

    # ------------------------------------------------------------ behaviour
    def _behaviour_signals(
        self,
        txn: dict[str, Any],
        ts: int,
        signals: list[Signal],
        checks: list[Check],
        raw: dict[str, float],
        evaluated: set[str],
    ) -> None:
        src = txn["src_account_id"]
        dst = txn["dst_account_id"]
        amount = int(txn["amount_paise"])
        this = str(txn["transaction_id"])
        # The ledger is always present, so these checks always run.
        evaluated.add("financial_behaviour")

        def add(code: str, mult: float, text: str, values: dict[str, Any],
                suppressed_by: str | None = None) -> None:
            w = WEIGHTS[code] * mult
            signals.append(Signal(f"txn:{code}", "financial_behaviour",
                                  0.0 if suppressed_by else w, text, values,
                                  suppressed_by))
            if not suppressed_by:
                raw["financial_behaviour"] = raw.get("financial_behaviour", 0.0) + w
            checks.append(Check(
                code, suppressed_by is None,
                text if suppressed_by is None
                else f"{text} Not counted: {suppressed_by}.",
                values,
            ))

        # --- amount against this account's own history --------------------
        hist = self.store.query(
            "SELECT amount_paise FROM transactions WHERE src_account_id=? "
            "AND ts_epoch <= ? AND transaction_id <> ? "
            "ORDER BY ts_epoch DESC LIMIT 200",
            (src, ts, this),
        )
        amounts = sorted(int(r["amount_paise"]) for r in hist)
        if len(amounts) >= 5:
            p95 = amounts[min(len(amounts) - 1, int(0.95 * len(amounts)))]
            ratio = amount / p95 if p95 else 0.0
            mult = _ramp(ratio, 1.5, 5.0)
            if mult > 0:
                add("amount_above_history", mult,
                    f"Amount {amount / 100:,.0f} is {ratio:.1f}x the account's "
                    f"own 95th-percentile payment over its last "
                    f"{len(amounts)} transactions.",
                    {"amount_paise": amount, "p95_paise": p95,
                     "ratio": round(ratio, 2), "history": len(amounts)})
            else:
                checks.append(Check(
                    "amount_above_history", False,
                    f"Amount is within the account's usual range "
                    f"({ratio:.1f}x its 95th percentile).",
                    {"amount_paise": amount, "p95_paise": p95,
                     "ratio": round(ratio, 2)},
                ))
        else:
            checks.append(Check(
                "amount_above_history", False,
                f"Only {len(amounts)} prior payments from this account -- too "
                f"few to compare the amount against.",
                {"history": len(amounts)},
            ))

        # --- pace ----------------------------------------------------------
        last_hour = int(self.store.scalar(
            "SELECT COUNT(*) FROM transactions WHERE src_account_id=? "
            "AND ts_epoch BETWEEN ? AND ?",
            (src, ts - 3600, ts),
        ) or 0)
        mult = _ramp(last_hour, 5, 20)
        if mult > 0:
            add("velocity_burst", mult,
                f"{last_hour} payments from this account in the hour ending "
                f"at this one.",
                {"txns_1h": last_hour})
        else:
            checks.append(Check(
                "velocity_burst", False,
                f"{last_hour} payment(s) from this account in the past hour.",
                {"txns_1h": last_hour},
            ))

        # --- payee familiarity ---------------------------------------------
        seen = int(self.store.scalar(
            "SELECT COUNT(*) FROM transactions WHERE src_account_id=? "
            "AND dst_account_id=? AND ts_epoch <= ? AND transaction_id <> ?",
            (src, dst, ts, this),
        ) or 0)
        if seen == 0:
            # Deliberately the weakest signal in the set. Everybody pays
            # somebody new; on its own this must never move a payment out of
            # CLEAR, and its weight is set so that it cannot.
            distinct_payees = int(self.store.scalar(
                "SELECT COUNT(DISTINCT dst_account_id) FROM transactions "
                "WHERE src_account_id=? AND ts_epoch <= ? "
                "AND transaction_id <> ?",
                (src, ts, this),
            ) or 0)
            suppressed = (None if distinct_payees >= 3
                          else "account has too few payees for a new one to be "
                               "remarkable")
            add("first_time_payee", 1.0,
                f"First payment from {src} to {dst}.",
                {"prior_payments": 0, "distinct_payees": distinct_payees},
                suppressed_by=suppressed)
        else:
            checks.append(Check(
                "first_time_payee", False,
                f"This payee has been paid {seen} time{'s' if seen != 1 else ''} "
                f"before by this account.",
                {"prior_payments": seen},
            ))

        # --- money in, then straight back out ------------------------------
        inbound = self.store.one(
            "SELECT SUM(amount_paise) AS v, COUNT(*) AS n, MAX(ts_epoch) AS last "
            "FROM transactions WHERE dst_account_id=? "
            "AND ts_epoch BETWEEN ? AND ? AND transaction_id <> ?",
            (src, ts - PASS_THROUGH_SECONDS, ts, this),
        )
        in_value = int(inbound["v"] or 0) if inbound else 0
        if in_value > 0 and amount >= 0.7 * in_value:
            retention = ts - int(inbound["last"])
            add("rapid_pass_through", 1.0,
                f"{amount / 100:,.0f} paid out {max(1, retention // 60)} minutes "
                f"after {in_value / 100:,.0f} arrived -- "
                f"{amount / in_value:.0%} of the inbound value.",
                {"inbound_paise": in_value, "outbound_paise": amount,
                 "retention_seconds": retention,
                 "inbound_count": int(inbound["n"] or 0)})
        else:
            checks.append(Check(
                "rapid_pass_through", False,
                f"{in_value / 100:,.0f} received in the preceding "
                f"{PASS_THROUGH_SECONDS // 60} minutes; this payment is not a "
                f"pass-through of it.",
                {"inbound_paise": in_value},
            ))

    # ---------------------------------------------------------------- chain
    def _chain_signals(
        self,
        txn: dict[str, Any],
        session: dict[str, Any] | None,
        ts: int,
        signals: list[Signal],
        checks: list[Check],
        raw: dict[str, float],
        evaluated: set[str],
    ) -> dict[str, Any] | None:
        """Is this payment the latest hop of money moving through several accounts?

        See `fig.analytics.chain` for the walk. Two hops is what
        `rapid_pass_through` already covers, so this fires from three. The
        weight is capped below the decline threshold: however long the chain,
        on its own it puts a payment in front of a person and no further.
        """
        cfg = ChainConfig.from_env()
        src = txn["src_account_id"]
        device_id = (session or {}).get("device_id")
        candidate = Hop(None, src, txn["dst_account_id"],
                        int(txn["amount_paise"]), ts, device_id,
                        binding_method(self.store, device_id, src))
        found = walk_chain(self.store, candidate, cfg)
        evaluated.add("financial_behaviour")
        values = found.as_dict()
        values.pop("hops")

        if found.length < 3:
            checks.append(Check(
                "mule_chain", False,
                f"No chain of three or more settled hops ends in this payment "
                f"(longest found: {found.length}) within "
                f"{duration_text(cfg.window_seconds)}.",
                values,
            ))
            return None

        weight = cfg.weight_3 if found.length == 3 else cfg.weight_4
        notes = []
        if found.added_hops:
            weight += cfg.boost_added
            notes.append(f"{found.added_hops} of the hops were sent from a phone "
                         f"the account had been added to")
        if found.shared_phone:
            weight += cfg.boost_shared_phone
            notes.append("one phone sent hops from more than one account")
        weight = min(weight, cfg.cap)

        # The last hop's pass-through is one of the facts the chain is made of.
        # Counting it again would score the same money twice, and it would make
        # the outcome hinge on whether the mule waited 29 minutes or 31 --
        # which is exactly the timing a patient operator controls. So it is
        # carried, explained, and not counted.
        for sig in signals:
            if sig.source == "txn:rapid_pass_through" and not sig.suppressed_by:
                raw["financial_behaviour"] = max(
                    0.0, raw.get("financial_behaviour", 0.0) - sig.contribution)
                sig.suppressed_by = "counted within the mule chain"
                sig.contribution = 0.0
                for chk in checks:
                    if chk.code == "rapid_pass_through" and chk.fired:
                        chk.fired = False
                        chk.text = f"{chk.text} Not counted: {sig.suppressed_by}."

        span = found.hops[-1].ts_epoch - found.hops[0].ts_epoch
        ordinal = {3: "3rd"}.get(found.length, f"{found.length}th")
        text = (
            f"This payment is the {ordinal} hop of a chain "
            f"{' -> '.join(found.accounts)}, moving "
            f"Rs. {found.total_paise / 100:,.0f} within "
            f"{duration_text(span)}"
            + (f"; {'; '.join(notes)}" if notes else "") + "."
            + (" The walk hit its limits, so the chain is at least this long."
               if found.truncated else "")
        )
        signals.append(Signal("txn:mule_chain", "financial_behaviour", weight,
                              text, values))
        raw["financial_behaviour"] = raw.get("financial_behaviour", 0.0) + weight
        checks.append(Check("mule_chain", True, text, values))
        return found.as_dict()

    # ---------------------------------------------------------------- payee
    def _payee_signals(
        self,
        txn: dict[str, Any],
        ts: int,
        signals: list[Signal],
        checks: list[Check],
        raw: dict[str, float],
        evaluated: set[str],
    ) -> None:
        """What is already known about the account being paid.

        This is the component that catches the social-engineering case, where
        the sender's device, address and authentication are all genuinely
        theirs and nothing on the sending side is unusual at all. The only
        thing wrong with the payment is who is receiving it.
        """
        dst = txn["dst_account_id"]
        payee = self.store.one(
            "SELECT account_id, opened_epoch, merchant_registered, account_type "
            "FROM accounts WHERE account_id=?",
            (dst,),
        )
        if payee is None:
            checks.append(Check("payee", False,
                                f"Payee {dst} is not known to the platform.", {}))
            return
        evaluated.add("graph_structure")

        merchant = ("payee is a registered merchant"
                    if payee["merchant_registered"] else None)

        def add(code: str, mult: float, text: str, values: dict[str, Any],
                suppressed_by: str | None = None) -> None:
            w = WEIGHTS[code] * mult
            signals.append(Signal(f"txn:{code}", "graph_structure",
                                  0.0 if suppressed_by else w, text, values,
                                  suppressed_by))
            if not suppressed_by:
                raw["graph_structure"] = raw.get("graph_structure", 0.0) + w
            checks.append(Check(
                code, suppressed_by is None,
                text if suppressed_by is None
                else f"{text} Not counted: {suppressed_by}.",
                values,
            ))

        # --- payee age ------------------------------------------------------
        age_days = (ts - int(payee["opened_epoch"])) / 86400.0
        if age_days <= YOUNG_ACCOUNT_DAYS:
            mult = max(0.3, 1.0 - (age_days / YOUNG_ACCOUNT_DAYS))
            # Youth on its own is not the signal. Every account is new once,
            # and a new account that has been paid by one or two people is a
            # person who just opened an account. What distinguishes a
            # collection account is youth *plus* concentration, so the signal
            # is suppressed until the payee has begun drawing from several
            # unrelated senders.
            lifetime_senders = int(self.store.scalar(
                "SELECT COUNT(DISTINCT src_account_id) FROM transactions "
                "WHERE dst_account_id=? AND ts_epoch <= ?",
                (dst, ts),
            ) or 0)
            reason = merchant or (
                None if lifetime_senders >= 3
                else f"payee has only {lifetime_senders} sender(s) so far"
            )
            add("payee_recently_opened", mult,
                f"Payee account {dst} was opened {age_days:.0f} days ago and "
                f"has been paid by {lifetime_senders} distinct account"
                f"{'s' if lifetime_senders != 1 else ''}.",
                {"age_days": round(age_days, 1),
                 "lifetime_senders": lifetime_senders},
                suppressed_by=reason)
        else:
            checks.append(Check(
                "payee_recently_opened", False,
                f"Payee account {dst} has been open {age_days:.0f} days.",
                {"age_days": round(age_days, 1)},
            ))

        # --- how many unrelated people are paying this account today? -------
        senders = int(self.store.scalar(
            "SELECT COUNT(DISTINCT src_account_id) FROM transactions "
            "WHERE dst_account_id=? AND ts_epoch BETWEEN ? AND ?",
            (dst, ts - 86400, ts),
        ) or 0)
        mult = _ramp(senders, FAN_IN_TRIGGER, FAN_IN_SATURATE)
        if mult > 0:
            add("payee_fan_in", mult,
                f"{senders} distinct accounts have paid {dst} in the 24 hours "
                f"ending at this payment.",
                {"distinct_senders_24h": senders},
                suppressed_by=merchant)
        else:
            checks.append(Check(
                "payee_fan_in", False,
                f"{senders} distinct account(s) paid this payee in the past "
                f"24 hours.",
                {"distinct_senders_24h": senders},
            ))

        # --- is the payee already in the investigation queue? ---------------
        prior = self.store.one(
            "SELECT priority_score, band FROM risk_scores "
            "WHERE subject_type='account' AND subject_id=? "
            "ORDER BY score_id DESC LIMIT 1",
            (dst,),
        )
        if prior is not None and int(prior["priority_score"]) >= PAYEE_PRIORITY_FLOOR:
            # The payee's own Investigation Priority Score is already a
            # graph-structure judgement, produced by the same fusion over the
            # same components across the whole population. Carrying it across
            # as a flat contribution would throw that away: a payee ranked 79
            # is a stronger reason to look than one ranked 45, and the platform
            # has already done the work of telling them apart.
            #
            # It is discounted rather than carried whole, because the score is
            # a statement about the account, not about this payment.
            payee_priority = int(prior["priority_score"])
            contribution = payee_priority * PAYEE_PRIORITY_TRANSFER / WEIGHTS[
                "payee_already_prioritised"]
            add("payee_already_prioritised", contribution,
                f"Payee {dst} already carries an investigation priority of "
                f"{payee_priority} ({prior['band']}) from account-level "
                f"analysis across the whole population.",
                {"payee_priority": payee_priority,
                 "payee_band": prior["band"],
                 "transfer": PAYEE_PRIORITY_TRANSFER})
        else:
            detail = (f"an investigation priority of {prior['priority_score']} "
                      f"({prior['band']})" if prior
                      else "no current investigation priority")
            checks.append(Check(
                "payee_already_prioritised", False,
                f"Payee {dst} carries {detail}.",
                {"payee_priority": int(prior["priority_score"]) if prior else None},
            ))

    # ---------------------------------------------------------------- model
    def _model_signal(
        self,
        model_score: tuple[float, list[str]] | None,
        signals: list[Signal],
        checks: list[Check],
        raw: dict[str, float],
        evaluated: set[str],
    ) -> None:
        """The classifier's contribution, when a trained model is present.

        Absent a model the component is simply not available. It is not zero:
        the fusion layer excludes unavailable components from the weighted mean
        rather than counting them against the subject, so an untrained
        deployment produces a slightly less corroborated score and no wrong
        ones.
        """
        if model_score is None:
            checks.append(Check(
                "model_score", False,
                "No trained classifier is loaded; the model component was not "
                "evaluated.",
            ))
            return
        evaluated.add("model_score")
        prob, drivers = model_score
        contribution = round(100.0 * float(prob), 2)
        text = (f"Classifier {self.model_version or 'unversioned'} scores this "
                f"payment's originating account at {prob:.2f}")
        if drivers:
            text += "; leading drivers: " + ", ".join(drivers[:3])
        text += "."
        signals.append(Signal("model:classifier", "model_score", contribution,
                              text, {"probability": round(float(prob), 4),
                                     "drivers": list(drivers[:5])}))
        raw["model_score"] = contribution
        checks.append(Check("model_score", True, text,
                            {"probability": round(float(prob), 4)}))

    # -------------------------------------------------------------- persist
    def persist(self, assessment: Assessment) -> Assessment:
        """Write the assessment, its evidence and its risk score.

        The evidence record is written first so that the assessment can cite
        it: an assessment whose reasons point at nothing is exactly the object
        this platform is built not to produce.
        """
        store = self.store
        txn_id = assessment.transaction_id
        now = utc_now()

        evidence_id = f"EV-TXN-{txn_id}"
        store.record_evidence(
            evidence_id=evidence_id,
            evidence_type="DERIVED",
            source_system="payapp-live",
            source_tier=1,
            reliability=1.0,
            observed_at=epoch_to_iso(assessment.score.as_of_epoch),
            collector="transaction-assessor",
            content={
                "transaction_id": txn_id,
                "session_id": assessment.session_id,
                "factors": assessment.factors,
                "checks": [c.as_dict() for c in assessment.checks],
            },
            derivation={
                "ruleset_version": assessment.score.ruleset_version,
                "model_version": assessment.score.model_version,
                "weights": WEIGHTS,
                "origin": assessment.origin,
            },
        )
        assessment.evidence_ids = [evidence_id]

        self.fusion.persist(store, {txn_id: assessment.score})
        score_id = store.scalar(
            "SELECT score_id FROM risk_scores WHERE subject_type='transaction' "
            "AND subject_id=? ORDER BY score_id DESC LIMIT 1",
            (txn_id,),
        )

        assessment.assessment_id = f"AS-{uuid.uuid4().hex[:12]}"
        store.execute(
            """INSERT INTO txn_assessments
               (assessment_id, transaction_id, session_id, score_id, action,
                confidence, priority_score, band, components, factors, checks,
                evidence_ids, origin, model_version, ruleset_version,
                as_of_epoch, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                assessment.assessment_id, txn_id, assessment.session_id, score_id,
                assessment.action, assessment.confidence,
                assessment.score.priority, assessment.score.band,
                json.dumps(assessment.score.components),
                json.dumps(assessment.factors),
                json.dumps([c.as_dict() for c in assessment.checks]),
                json.dumps(assessment.evidence_ids),
                assessment.origin,
                assessment.score.model_version,
                assessment.score.ruleset_version,
                assessment.score.as_of_epoch, now,
            ),
        )
        store.execute(
            "UPDATE transactions SET evidence_id=? WHERE transaction_id=?",
            (evidence_id, txn_id),
        )
        store.conn.commit()
        return assessment
