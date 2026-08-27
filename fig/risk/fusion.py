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

    def as_dict(self) -> dict[str, Any]:
        return {
            "subject": {"type": "account", "id": self.account},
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

        for f in findings:
            component = _detector_component(f.detector)
            contribution = 0.0 if f.suppressed_by else f.score * 0.25
            signals.append(
                Signal(f.detector, component, contribution, f.explanation,
                       f.values, f.suppressed_by)
            )
            if not f.suppressed_by:
                raw[component] = raw.get(component, 0.0) + contribution

        # component scores are capped at 100 before weighting
        components: dict[str, dict[str, Any]] = {}
        for name, weight in self.cfg.weights.items():
            available = name in raw
            components[name] = {
                "score": round(min(100.0, raw.get(name, 0.0)), 2) if available else None,
                "weight": weight,
                "available": available,
            }

        numer = sum(
            c["weight"] * c["score"] for c in components.values() if c["available"]
        )
        denom = sum(c["weight"] for c in components.values() if c["available"])
        base = (numer / denom) if denom else 0.0

        corroboration = self._corroboration(components)
        score = base * (1.0 + self.cfg.alpha * corroboration)
        priority = int(round(max(self.cfg.baseline_priority, min(100.0, score)))) if raw else 0

        signals.sort(key=lambda s: -s.contribution)

        if priority > 0 and not any(not s.suppressed_by for s in signals):
            # a score must always decompose into at least one live signal
            raise ValueError(f"{account}: non-zero priority with no contributing signal")

        return RiskScore(
            account=account,
            priority=priority,
            band=band_for(priority),
            components=components,
            signals=signals,
            corroboration=corroboration,
            as_of_epoch=int(profile.get("as_of_epoch", 0)),
            ruleset_version=ruleset_version,
        )

    def _corroboration(self, components: dict[str, dict]) -> float:
        """Reward agreement across independent evidence modes.

        One strong signal is a lead; several independent modes agreeing is an
        investigation. A plain weighted sum produces the opposite ordering,
        letting a single dominant mode outrank genuine corroboration.
        """
        firing = [
            name for name, c in components.items()
            if c["available"] and (c["score"] or 0) >= self.cfg.corroboration_threshold
        ]
        k = len(components)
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
                    "account", account, s.priority, s.band,
                    json.dumps(payload["components"]),
                    json.dumps(top),
                    s.corroboration, s.ruleset_version, None,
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
