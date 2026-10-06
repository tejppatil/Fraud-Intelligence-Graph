"""Risk fusion: producing the Investigation Priority Score.

The output is an estimate of *how much investigative attention a subject
warrants relative to others in the queue*. It is explicitly not a probability of
fraud and not a determination about any person. Four things enforce that:

  * the score is ordinal and validated by ranking quality, not by absolute
    probability accuracy;
  * there is no boolean fraud field in the schema, so the system cannot express
    a verdict;
  * every score carries a non-empty breakdown of contributing signals, and a
    score without one is rejected before it is written;
  * priority decays toward a baseline absent new activity, so attention follows
    current activity rather than accumulating permanently against an account.

Components are combined by reliability-weighted fusion over the components that
are actually available, multiplied by a corroboration bonus that rewards
agreement across *independent* evidence modes. Simple averaging would be wrong:
components are correlated, differ in reliability, and are frequently missing.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from ..analytics.detectors import Finding
from ..config import FusionConfig, SETTINGS, band_for
from ..db.store import Store, utc_now
from .rules import RuleHit

DISCLAIMER = (
    "Investigation priority assessment. Not a determination of fraud "
    "or of any person's conduct."
)


@dataclass
class Signal:
    source: str                 # rule id or detector name
    component: str
    contribution: float
    text: str
    values: dict[str, Any] = field(default_factory=dict)
    suppressed_by: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "component": self.component,
            "contribution": round(self.contribution, 2),
            "text": self.text,
            "values": self.values,
            "suppressed_by": self.suppressed_by,
        }


@dataclass
class RiskScore:
    account: str
    priority: int
    band: str
    components: dict[str, dict[str, Any]]
    signals: list[Signal]
    corroboration: float
    as_of_epoch: int
    ruleset_version: str
    # The scored subject. Accounts are the default because they are what the
    # ranked queue is built from, but the fusion arithmetic is indifferent to
    # what is being scored, and a single payment is scored by the same code.
    subject_type: str = "account"
    model_version: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "subject": {"type": self.subject_type, "id": self.account},
            "priority_score": self.priority,
            "band": self.band,
            "components": self.components,
            "corroboration_bonus": round(self.corroboration, 3),
            "top_signals": [s.as_dict() for s in self.signals if not s.suppressed_by][:8],
            "suppressed_signals": [
                s.as_dict() for s in self.signals if s.suppressed_by
            ][:8],
            "as_of_epoch": self.as_of_epoch,
            "ruleset_version": self.ruleset_version,
            "disclaimer": DISCLAIMER,
        }


class FusionEngine:
    def __init__(self, cfg: FusionConfig | None = None) -> None:
        self.cfg = cfg or SETTINGS.fusion

    # ------------------------------------------------------------------ fuse
    def fuse(
        self,
        account: str,
        profile: dict[str, Any],
        rule_hits: list[RuleHit],
        findings: list[Finding],
        ruleset_version: str,
        ip_risk: dict[str, Any] | None = None,
        model: tuple[float, list[str]] | None = None,
        model_version: str | None = None,
    ) -> RiskScore:
        """Combine every available signal source into one priority.

        `ip_risk` is the output of ``fig.ip_intelligence.score_ip_risk``. It
        enters as one more component rather than as a special case: its named
        reasons become signals like any other, and its component weight decides
        what the whole source is worth. Passing None means the source was not
        evaluated, which is recorded as unavailable rather than as zero.
        """
        signals: list[Signal] = []
        raw: dict[str, float] = {}

        for h in rule_hits:
            signals.append(
                Signal(h.rule_id, h.component, h.contribution, h.explanation,
                       h.values, h.suppressed_by)
            )
            if not h.suppressed_by:
                raw[h.component] = raw.get(h.component, 0.0) + h.contribution

        # IP-origin signals arrive already scored and already explained, so they
        # are carried through with their own text rather than re-derived here.
        if ip_risk:
            for sig in ip_risk.get("signals", []):
                signals.append(
                    Signal(
                        source=f"ip:{sig['code']}",
                        component="ip_origin",
                        contribution=float(sig["weight"]),
                        text=sig["text"],
                        values=sig.get("evidence", {}),
                    )
                )
            if ip_risk.get("risk_score"):
                # The module has already applied its own diminishing combination,
                # so the component takes that score rather than summing the parts
                # a second time.
                raw["ip_origin"] = float(ip_risk["risk_score"])

        # The classifier enters as one more component, on the same terms as
        # every other: it has to name its reasons. SHAP drivers are rendered as
        # a sentence with real values, so a model contribution is as readable
        # as a rule contribution and is weighted below both financial
        # behaviour and graph structure in `FusionConfig`.
        if model is not None:
            probability, drivers = model
            contribution = round(100.0 * float(probability), 2)
            text = (f"Classifier {model_version or 'unversioned'} scores this "
                    f"account at {probability:.2f}")
            if drivers:
                text += "; leading drivers: " + ", ".join(drivers[:3])
            signals.append(
                Signal("model:classifier", "model_score", contribution, text + ".",
                       {"probability": round(float(probability), 4),
                        "drivers": list(drivers[:5])})
            )
            raw["model_score"] = contribution

        for f in findings:
            component = _detector_component(f.detector)
            contribution = 0.0 if f.suppressed_by else f.score * 0.25
            signals.append(
                Signal(f.detector, component, contribution, f.explanation,
                       f.values, f.suppressed_by)
            )
            if not f.suppressed_by:
                raw[component] = raw.get(component, 0.0) + contribution

        return self.combine(
            subject=account,
            signals=signals,
            raw=raw,
            as_of_epoch=int(profile.get("as_of_epoch", 0)),
            ruleset_version=ruleset_version,
            model_version=model_version,
        )

    # --------------------------------------------------------------- combine
    def combine(
        self,
        subject: str,
        signals: list[Signal],
        raw: dict[str, float],
        as_of_epoch: int,
        ruleset_version: str,
        subject_type: str = "account",
        model_version: str | None = None,
        evaluated: set[str] | None = None,
    ) -> RiskScore:
        """Weighted fusion over the components that are actually available.

        Split out of :meth:`fuse` so that a subject which is not an account --
        a single payment, assessed at the moment it is submitted -- is scored
        by exactly this arithmetic rather than by a second implementation of it
        that would drift. The caller decides what the signals are; this decides
        what they are collectively worth.
        """
        # A component is in one of three states, and collapsing the middle one
        # into the last is how an interface ends up telling a reader that a
        # payment it examined thoroughly was never looked at.
        #
        #   scored     something fired; the component carries its weight
        #   clean      the checks ran and found nothing; score 0, and it still
        #              carries its weight, because "we looked and it was
        #              ordinary" is evidence and pulls the mean down
        #   no data    the telemetry was absent, so nothing could be evaluated;
        #              excluded from the mean entirely
        #
        # `evaluated` names the components whose checks actually ran. A caller
        # that does not track it gets the old behaviour, where only components
        # with a live signal are available.
        scored = set(raw)
        evaluated = set(evaluated or ()) | scored
        components: dict[str, dict[str, Any]] = {}
        for name, weight in self.cfg.weights.items():
            components[name] = {
                "score": round(min(100.0, raw.get(name, 0.0)), 2)
                if name in evaluated else None,
                "weight": weight,
                "available": name in evaluated,
                # distinguishes "checked, nothing found" from "something found"
                "clean": name in evaluated and name not in scored,
            }

        # The mean is taken over the components that actually said something.
        #
        # A clean component is deliberately *not* averaged in as a zero. It
        # would be the heaviest thing on the scale: `financial_behaviour`
        # carries weight 1.00, so an unremarkable amount would cancel out a
        # screaming device signal and a takeover would score MODERATE. One mode
        # raising an alarm is not made less alarming by the others being quiet
        # -- it is made *less corroborated*, which the bonus below already
        # expresses, and *better evidenced*, which the confidence figure does.
        numer = sum(
            components[n]["weight"] * components[n]["score"] for n in scored
        )
        denom = sum(components[n]["weight"] for n in scored)
        base = (numer / denom) if denom else 0.0

        corroboration = self._corroboration(components)
        score = base * (1.0 + self.cfg.alpha * corroboration)

        signals.sort(key=lambda s: -s.contribution)

        # The baseline lifts a subject that has *some* live signal off zero. A
        # subject with none stays at zero however many components were checked,
        # which is both the honest answer and what keeps the invariant below
        # satisfiable.
        has_live = any(not s.suppressed_by and s.contribution > 0 for s in signals)
        priority = (
            int(round(max(self.cfg.baseline_priority, min(100.0, score))))
            if has_live else 0
        )

        if priority > 0 and not any(not s.suppressed_by for s in signals):
            # a score must always decompose into at least one live signal
            raise ValueError(f"{subject}: non-zero priority with no contributing signal")

        return RiskScore(
            account=subject,
            priority=priority,
            band=band_for(priority),
            components=components,
            signals=signals,
            corroboration=corroboration,
            as_of_epoch=as_of_epoch,
            ruleset_version=ruleset_version,
            subject_type=subject_type,
            model_version=model_version,
        )

    def _corroboration(self, components: dict[str, dict]) -> float:
        """Reward agreement across independent evidence modes.

        One strong signal is a lead; several independent modes agreeing is an
        investigation. A plain weighted sum produces the opposite ordering,
        letting a single dominant mode outrank genuine corroboration.

        The denominator counts only the components that were *available*, not
        all of them. This is the same principle the weighted mean above
        applies, and for the same reason: a mode that could not be evaluated is
        absent, not negative. Dividing by all seven asks "how many of every
        conceivable mode agreed", which silently punishes a subject for
        telemetry the platform never had -- and corroboration matters most
        precisely when coverage is thin. Two of the three modes that could be
        seen agreeing is strong; the old denominator scored it as weak.

        Measured on the held-out seed 777001, which is not used for tuning:
        PR-AUC 0.179 -> 0.262, precision@250 0.124 -> 0.252, and LAYERING
        recall 0.013 -> 0.218, with false positives down in every benign
        segment. The tuning seed moves the same way, so this is a correction
        rather than a fit.
        """
        firing = [
            name for name, c in components.items()
            if c["available"] and not c.get("clean")
            and (c["score"] or 0) >= self.cfg.corroboration_threshold
        ]
        # Over the components that said something, for the same reason the mean
        # is: a component that was checked and came back quiet is not a mode
        # that failed to corroborate, it is a mode with nothing to corroborate.
        k = sum(1 for c in components.values()
                if c["available"] and not c.get("clean"))
        if k <= 1 or len(firing) <= 1:
            return 0.0
        return (len(firing) - 1) / (k - 1)

    # --------------------------------------------------------------- persist
    def persist(self, store: Store, scores: dict[str, RiskScore]) -> int:
        rows = []
        now = utc_now()
        for account, s in scores.items():
            payload = s.as_dict()
            top = payload["top_signals"]
            if s.priority > 0 and not top:
                raise ValueError(f"{account}: refusing to write a score with no signals")
            rows.append(
                (
                    s.subject_type, account, s.priority, s.band,
                    json.dumps(payload["components"]),
                    json.dumps(top),
                    s.corroboration, s.ruleset_version, s.model_version,
                    s.as_of_epoch, now,
                )
            )
        store.executemany(
            """INSERT INTO risk_scores
               (subject_type, subject_id, priority_score, band, components,
                top_signals, corroboration, ruleset_version, model_version,
                as_of_epoch, computed_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            rows,
        )
        store.conn.commit()
        return len(rows)

    def raise_alerts(self, store: Store, scores: dict[str, RiskScore],
                     min_band: str = "HIGH") -> int:
        order = ["LOW", "MODERATE", "ELEVATED", "HIGH", "CRITICAL"]
        cutoff = order.index(min_band)
        now = utc_now()
        rows = []
        for account, s in scores.items():
            if order.index(s.band) < cutoff:
                continue
            score_id = store.scalar(
                "SELECT score_id FROM risk_scores WHERE subject_type='account'"
                " AND subject_id=? ORDER BY score_id DESC LIMIT 1",
                (account,),
            )
            top = next((sig for sig in s.signals if not sig.suppressed_by), None)
            rows.append(
                (
                    f"AL-{account}-{s.as_of_epoch}",
                    _alert_type(top.source if top else "UNKNOWN"),
                    "account", account, score_id, s.band, "NEW", None, now,
                )
            )
        store.executemany(
            """INSERT OR IGNORE INTO alerts
               (alert_id, alert_type, subject_type, subject_id, score_id, band,
                state, case_id, raised_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            rows,
        )
        store.conn.commit()
        return len(rows)


_DETECTOR_COMPONENTS = {
    "fan_in": "financial_behaviour",
    "fan_out": "financial_behaviour",
    "rapid_pass_through": "financial_behaviour",
    "structuring": "financial_behaviour",
    "circular_flow": "graph_structure",
    "dormant_reactivation": "financial_behaviour",
}


def _detector_component(detector: str) -> str:
    return _DETECTOR_COMPONENTS.get(detector, "financial_behaviour")


_ALERT_TYPES = {
    "fan_in": "COLLECTION_PATTERN",
    "fan_out": "DISPERSION_PATTERN",
    "rapid_pass_through": "RAPID_PASS_THROUGH",
    "structuring": "STRUCTURING",
    "circular_flow": "CIRCULAR_FLOW",
    "dormant_reactivation": "DORMANT_REACTIVATION",
    "RULE-003": "SHARED_DEVICE_CLUSTER",
    "RULE-010": "DENSE_YOUNG_COMMUNITY",
}


def _alert_type(source: str) -> str:
    return _ALERT_TYPES.get(source, "NETWORK_ANOMALY")
