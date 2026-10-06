"""Authorisation: deciding whether a payment completes or is stopped.

This is the layer that makes the platform a payment control rather than an
investigation tool. It runs **before** the money moves, and its answer is
binding.

    AUTHORISED   the payment settles now
    HELD         the payment is stopped and the funds reserved, pending a
                 human decision to release or reject it
    DECLINED     the payment is refused outright and no money moves

Three properties matter more than the policy table itself.

**It runs before the write.** An assessment produced after settlement is a
report; one produced before it is a decision. The whole point of this module is
that the transaction does not exist yet when it runs, so refusing it costs
nothing to reverse.

**It has a deadline.** A fraud engine that takes four seconds has declined the
payment whatever it eventually says, because the customer has already given up.
The budget is enforced here and a breach is a decision in its own right.

**It says what happens when it breaks.** A control that has no defined
behaviour under failure has one anyway, chosen accidentally. Failing closed
stops every salary payment during an outage; failing open hands an attacker the
whole window. The policy below fails open under a value ceiling and holds above
it, so an outage degrades the service rather than either stopping it or
surrendering it -- and the outcome records that it was decided that way.

A held or declined payment is a consequential act against a real person. Every
decision therefore carries the ranked reasons that produced it, the evidence
they rest on, and a route to a human who can overturn it.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from ..config import SETTINGS, DecisionPolicy
from .policy import PolicyResult
from .transaction import Assessment, Check

# ------------------------------------------------------------------ outcomes
AUTHORISED = "AUTHORISED"
HELD = "HELD"
DECLINED = "DECLINED"

OUTCOMES = (AUTHORISED, HELD, DECLINED)

#: Outcome -> the status written to `transactions.status`.
#:
#: Deliberately mapped onto the vocabulary the canonical schema already has, so
#: every detector, profile and money-trace query keeps working untouched. The
#: analytics layer counts money that actually moved; it has no opinion about
#: why a payment did not, and the reason lives in the decision record instead.
TXN_STATUS = {
    AUTHORISED: "SUCCESS",
    HELD: "PENDING",
    DECLINED: "FAILED",
}

#: What the customer is told. Never an accusation: a person whose payment was
#: stopped is owed a reason they can act on, and "we think you are a criminal"
#: is neither accurate nor actionable.
CUSTOMER_MESSAGE = {
    AUTHORISED: "Payment complete.",
    HELD: ("Payment paused for a security check. The money has been reserved "
           "and has not left your account. This usually clears within a few "
           "minutes."),
    DECLINED: ("Payment stopped by a security check and no money has left "
               "your account. Contact support if you believe this is wrong."),
}


DEFAULT_POLICY = DecisionPolicy()


@dataclass
class Decision:
    """What the platform decided, and everything needed to defend it."""

    outcome: str
    transaction_id: str
    priority: int
    band: str
    confidence: float
    reasons: list[dict[str, Any]] = field(default_factory=list)
    policy_version: str = DEFAULT_POLICY.version
    latency_ms: int = 0
    degraded: bool = False
    degraded_reason: str | None = None
    assessment: Assessment | None = None
    #: Overrides the outcome's stock customer message. Set by the access
    #: policy, whose refusals have a specific remedy ("turn the VPN off") that
    #: the generic "a security check stopped this" would hide.
    message: str | None = None

    @property
    def status(self) -> str:
        return TXN_STATUS[self.outcome]

    @property
    def completed(self) -> bool:
        return self.outcome == AUTHORISED

    @property
    def stopped(self) -> bool:
        return self.outcome in (HELD, DECLINED)

    def as_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "transaction_id": self.transaction_id,
            "status": self.status,
            "priority": self.priority,
            "band": self.band,
            "confidence": round(self.confidence, 3),
            "reasons": self.reasons,
            "message": self.message or CUSTOMER_MESSAGE[self.outcome],
            "policy_version": self.policy_version,
            "latency_ms": self.latency_ms,
            "degraded": self.degraded,
            "degraded_reason": self.degraded_reason,
            "reviewable": self.outcome == HELD,
        }


class Authoriser:
    """Runs the assessment against the clock and turns it into a decision."""

    def __init__(self, assessor, policy: DecisionPolicy | None = None) -> None:
        self.assessor = assessor
        self.policy = policy or DEFAULT_POLICY

    def decide(
        self,
        txn: dict[str, Any],
        session: dict[str, Any] | None = None,
        origin: str = "OBSERVED",
        model_score: tuple[float, list[str]] | None = None,
        access: PolicyResult | None = None,
    ) -> Decision:
        """Assess the payment and rule on it. The transaction does not exist yet.

        `access` is the access-policy ruling on the connection, made by the
        caller before this is called (`fig.risk.policy`). When it blocks, its
        outcome is final: the score cannot overturn an operating rule. The
        assessment still runs, because a refused payment is still a recorded
        event and the investigator reading it later is owed everything else
        that was true about it.
        """
        txn_id = str(txn["transaction_id"])
        amount = int(txn.get("amount_paise") or 0)
        started = time.perf_counter()

        try:
            assessment = self.assessor.assess(
                txn, session=session, origin=origin, model_score=model_score,
            )
        except Exception as exc:                   # pragma: no cover - defensive
            if access is not None and access.blocked:
                return self._blocked(txn_id, access, None, started)
            return self._degraded(
                txn_id, amount, started,
                f"assessment failed: {type(exc).__name__}",
            )

        if access is not None:
            assessment.checks.insert(0, Check(
                "access_policy", access.blocked, access.text,
                access.check_values(),
            ))
            if access.blocked:
                return self._blocked(txn_id, access, assessment, started)

        elapsed_ms = int((time.perf_counter() - started) * 1000)

        # An answer that arrived too late is not an answer. It is recorded as a
        # breach rather than quietly used, because a control whose latency is
        # invisible is a control nobody can hold to a budget.
        if elapsed_ms > self.policy.budget_ms:
            decision = self._degraded(
                txn_id, amount, started,
                f"assessment took {elapsed_ms}ms against a "
                f"{self.policy.budget_ms}ms budget",
            )
            decision.assessment = assessment
            decision.priority = assessment.score.priority
            decision.band = assessment.score.band
            decision.confidence = assessment.confidence
            decision.reasons = assessment.factors[:5]
            return decision

        outcome = self.policy.outcome_for(assessment.score.priority)
        return Decision(
            outcome=outcome,
            transaction_id=txn_id,
            priority=assessment.score.priority,
            band=assessment.score.band,
            confidence=assessment.confidence,
            reasons=assessment.factors[:5],
            policy_version=self.policy.version,
            latency_ms=elapsed_ms,
            assessment=assessment,
        )

    def _blocked(self, txn_id: str, access: PolicyResult,
                 assessment: Assessment | None, started: float) -> Decision:
        """A refusal by the access policy, with the policy as the first reason.

        Priority and band are the assessment's own, not inflated to match the
        outcome: they say how concerning the payment was on the evidence, and
        the leading reason says why it was refused regardless.
        """
        reasons = [access.as_reason()]
        if assessment is not None:
            reasons += assessment.factors[:4]
        return Decision(
            outcome=access.outcome,
            transaction_id=txn_id,
            priority=assessment.score.priority if assessment else 0,
            band=assessment.score.band if assessment else "LOW",
            confidence=assessment.confidence if assessment else 0.0,
            reasons=reasons,
            policy_version=self.policy.version,
            latency_ms=int((time.perf_counter() - started) * 1000),
            assessment=assessment,
            message=access.message,
        )

    def _degraded(self, txn_id: str, amount: int, started: float,
                  reason: str) -> Decision:
        """The engine could not answer. Decide anyway, and say so."""
        outcome = (AUTHORISED
                   if amount <= self.policy.fail_open_ceiling_paise
                   else HELD)
        return Decision(
            outcome=outcome,
            transaction_id=txn_id,
            priority=0,
            band="LOW",
            confidence=0.0,
            reasons=[{
                "source": "policy:degraded",
                "component": "availability",
                "contribution": 0.0,
                "text": (
                    f"The risk engine could not rule on this payment ({reason}). "
                    f"Policy {self.policy.version} " +
                    (f"lets payments of {amount / 100:,.0f} or less through "
                     f"while degraded."
                     if outcome == AUTHORISED else
                     f"holds payments above "
                     f"{self.policy.fail_open_ceiling_paise / 100:,.0f} while "
                     f"degraded.")
                ),
                "values": {"amount_paise": amount, "reason": reason},
                "suppressed_by": None,
            }],
            policy_version=self.policy.version,
            latency_ms=int((time.perf_counter() - started) * 1000),
            degraded=True,
            degraded_reason=reason,
        )


def policy_from_settings() -> DecisionPolicy:
    """The operating point in force.

    Read from `SETTINGS` so a deployment can tighten or loosen the control
    without a code change, and so the value in force is discoverable from one
    place rather than inferred from behaviour.
    """
    cfg = getattr(SETTINGS, "decision", None)
    return cfg if isinstance(cfg, DecisionPolicy) else DEFAULT_POLICY


# ------------------------------------------------------------------ latency
#
# The claim this module exists to make is that the decision happens *before*
# the money moves. That claim is worth no more than the time it takes: a
# control that answers in four seconds has declined the payment whatever it
# eventually says, because the customer has already given up and tried
# something else.
#
# `txn_decisions.latency_ms` has recorded the measured cost of every decision
# since the table existed. What was missing was any means of reading the
# distribution back, which left the platform's central claim resting on an
# assertion and a budget constant. It does not any more.
#
# Percentiles rather than a mean, because a mean over a long tail describes a
# payment nobody made. The number that matters to a person holding a phone is
# the one at the bad end.
def _percentile(ordered: list[int], q: float) -> int:
    """Nearest-rank percentile over an already-sorted list.

    Nearest-rank rather than interpolated: every value here is a measurement
    that actually occurred, and interpolating produces a latency no decision
    ever took. For a claim about worst-case behaviour, reporting a real
    observation is the honest choice.
    """
    if not ordered:
        return 0
    rank = max(1, min(len(ordered), int(-(-q * len(ordered) // 1))))
    return int(ordered[rank - 1])


def latency_report(store: Any, policy: DecisionPolicy | None = None) -> dict[str, Any]:
    """The measured cost of deciding, read back out of the decision record.

    Reported per outcome as well as overall, because the three are not the same
    piece of work: an authorisation that clears on cold-start signals does less
    than a decline that assembled seven components and ranked their reasons.
    A single blended figure would hide which of them is near the budget.
    """
    policy = policy or policy_from_settings()
    rows = store.query(
        "SELECT outcome, latency_ms, degraded FROM txn_decisions "
        "ORDER BY latency_ms"
    )
    everything = [int(r["latency_ms"]) for r in rows]
    everything.sort()

    def summarise(values: list[int]) -> dict[str, Any]:
        values = sorted(values)
        return {
            "count": len(values),
            "p50_ms": _percentile(values, 0.50),
            "p95_ms": _percentile(values, 0.95),
            "p99_ms": _percentile(values, 0.99),
            "max_ms": values[-1] if values else 0,
        }

    by_outcome: dict[str, dict[str, Any]] = {}
    for outcome in OUTCOMES:
        subset = [int(r["latency_ms"]) for r in rows if r["outcome"] == outcome]
        if subset:
            by_outcome[outcome] = summarise(subset)

    over_budget = sum(1 for v in everything if v > policy.budget_ms)
    degraded = sum(1 for r in rows if int(r["degraded"] or 0))
    return {
        "budget_ms": policy.budget_ms,
        "policy_version": policy.version,
        "overall": summarise(everything),
        "by_outcome": by_outcome,
        # A breach is not an average being slightly high; it is a specific
        # payment that missed the deadline, and the count of them is the
        # number that says whether the control held.
        "over_budget": over_budget,
        "over_budget_share": round(over_budget / len(everything), 4) if everything else 0.0,
        "decided_while_degraded": degraded,
        # Stated rather than implied: these are measurements from whatever
        # traffic this database has seen, not a benchmark under load. A reader
        # comparing them against a production figure should know that.
        "basis": (
            "measured in-process at decision time over every payment this "
            "database has assessed; not a load benchmark"
        ),
    }
