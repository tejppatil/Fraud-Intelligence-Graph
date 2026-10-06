"""Declarative rule engine.

Rules are stored as data and evaluated against account feature profiles.
Deterministic rules run before any statistical signal: they are always
explainable, and a model outage degrades quality without affecting correctness.

Each firing produces a rendered sentence containing the actual values, not a
rule identifier, together with the values that caused it.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..config import SETTINGS
from ..db.store import Store, utc_now

OPS = {
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
    "in": lambda a, b: a in b,
    "not in": lambda a, b: a not in b,
}


@dataclass
class RuleHit:
    rule_id: str
    version: int
    name: str
    component: str
    severity: str
    contribution: float
    account: str
    values: dict[str, Any]
    explanation: str
    suppressed_by: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "version": self.version,
            "name": self.name,
            "component": self.component,
            "severity": self.severity,
            "contribution": self.contribution,
            "explanation": self.explanation,
            "values": self.values,
            "suppressed_by": self.suppressed_by,
        }


@dataclass
class Rule:
    rule_id: str
    version: int
    name: str
    component: str
    severity: str
    contribution: float
    conditions: dict
    explanation: str
    suppressions: dict = field(default_factory=dict)

    # ------------------------------------------------------------ evaluation
    def _test(self, clause: dict, feats: dict) -> tuple[bool, dict]:
        feature = clause["feature"]
        op = OPS.get(clause["op"])
        if op is None:
            raise ValueError(f"{self.rule_id}: unknown operator {clause['op']!r}")
        actual = feats.get(feature)
        if actual is None:
            return False, {}
        try:
            return bool(op(actual, clause["value"])), {feature: actual}
        except TypeError:
            return False, {}

    def _clause(self, clause: dict, feats: dict) -> tuple[bool, dict]:
        """A clause is either a leaf comparison or a nested all/any group."""
        if "all" in clause or "any" in clause:
            return self._group(clause, feats)
        return self._test(clause, feats)

    def _group(self, group: dict, feats: dict) -> tuple[bool, dict]:
        used: dict[str, Any] = {}
        if "all" in group:
            for clause in group["all"]:
                ok, vals = self._clause(clause, feats)
                used.update(vals)
                if not ok:
                    return False, used
            return True, used
        if "any" in group:
            for clause in group["any"]:
                ok, vals = self._clause(clause, feats)
                if ok:
                    used.update(vals)
                    return True, used
            return False, used
        return False, used

    def evaluate(self, account: str, feats: dict) -> RuleHit | None:
        fired, used = self._group(self.conditions, feats)
        if not fired:
            return None

        suppressed_by = None
        if self.suppressions:
            supp, supp_vals = self._group(self.suppressions, feats)
            if supp:
                suppressed_by = ", ".join(f"{k}={v}" for k, v in supp_vals.items())

        return RuleHit(
            rule_id=self.rule_id,
            version=self.version,
            name=self.name,
            component=self.component,
            severity=self.severity,
            contribution=0.0 if suppressed_by else float(self.contribution),
            account=account,
            values=used,
            explanation=self._render(feats),
            suppressed_by=suppressed_by,
        )

    def describe(self, group: dict | None = None) -> list[str]:
        """The rule's conditions as lines a person can read.

        `account_age_days < 60` rather than a nested mapping. A top-level
        `all` becomes one line per clause (every line must hold); a nested
        group is written inline as "any of: ..." or "all of: ...".
        """
        group = self.conditions if group is None else group
        if not group:
            return []
        key = "all" if "all" in group else "any"
        return [_clause_text(c) for c in group.get(key, [])]

    def _render(self, feats: dict) -> str:
        """Render the explanation template with real values."""
        ctx = dict(feats)
        # convenience derivations used by templates
        for key in list(ctx):
            if key.endswith("_paise") and isinstance(ctx[key], (int, float)):
                ctx[key.replace("_paise", "_rupees")] = ctx[key] / 100.0
        try:
            return " ".join(self.explanation.format(**_SafeDict(ctx)).split())
        except Exception:
            return " ".join(self.explanation.split())


def _clause_text(clause: dict) -> str:
    if "all" in clause or "any" in clause:
        key = "all" if "all" in clause else "any"
        inner = "; ".join(_clause_text(c) for c in clause[key])
        return f"{key} of: {inner}"
    value = clause.get("value")
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(v) for v in value)
    return f"{clause.get('feature')} {clause.get('op')} {value}"


class _SafeDict(dict):
    """Missing template keys render as a marker rather than raising."""

    def __missing__(self, key):  # noqa: D105
        return "n/a"

    def __getitem__(self, key):
        v = super().get(key, None)
        return _Missing() if v is None else v


class _Missing:
    def __format__(self, spec: str) -> str:  # noqa: D105
        return "n/a"

    def __str__(self) -> str:  # noqa: D105
        return "n/a"


class RuleEngine:
    def __init__(self, rules: list[Rule], version: str) -> None:
        self.rules = rules
        self.version = version

    @classmethod
    def load(cls, path: Path | None = None) -> "RuleEngine":
        p = path or (SETTINGS.rules_dir / "rules.yaml")
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        rules = [
            Rule(
                rule_id=r["rule_id"],
                version=int(r.get("version", 1)),
                name=r["name"],
                component=r.get("component", "financial_behaviour"),
                severity=r.get("severity", "MEDIUM"),
                contribution=float(r.get("contribution", 10)),
                conditions=r["conditions"],
                explanation=r.get("explanation", r["name"]),
                suppressions=r.get("suppressions", {}) or {},
            )
            for r in doc.get("rules", [])
        ]
        return cls(rules, doc.get("ruleset_version", "unversioned"))

    def evaluate(self, profiles: dict[str, dict]) -> dict[str, list[RuleHit]]:
        out: dict[str, list[RuleHit]] = {}
        for account, feats in profiles.items():
            hits = [h for h in (r.evaluate(account, feats) for r in self.rules) if h]
            if hits:
                out[account] = hits
        return out

    # ---------------------------------------------------------------- persist
    def persist(self, store: Store, hits: dict[str, list[RuleHit]],
                profiles: dict[str, dict]) -> int:
        rows = []
        now = utc_now()
        for account, account_hits in hits.items():
            as_of = profiles.get(account, {}).get("as_of_epoch", 0)
            for h in account_hits:
                rows.append(
                    (
                        h.rule_id, h.version, "account", account, as_of,
                        h.contribution, h.explanation, json.dumps(h.values, default=str),
                        None, now,
                    )
                )
        store.execute("DELETE FROM rule_hits WHERE subject_type='account'")
        store.executemany(
            """INSERT INTO rule_hits
               (rule_id, rule_version, subject_type, subject_id, as_of_epoch,
                contribution, explanation, values_json, evidence_ids, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            rows,
        )
        store.conn.commit()
        return len(rows)
