"""The analysis pipeline, as a callable.

This is the sequence that `fig.cli analyse` runs: project the graph, build
behavioural profiles, run the pattern detectors, evaluate the rules, score the
IP origin, and fuse everything into an Investigation Priority Score per
account.

It lives here rather than inside the CLI command because it now has two
callers. The CLI runs it once, over a batch, and prints its progress. The live
API runs it on a debounce as payments arrive from the companion app, so that
the ranked queue, the network view and the payee-side signals a transaction
assessment reads all stay current. Both must run *the same* pipeline: an
account scored one way in batch and another way live would make every
comparison between them meaningless.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .analytics.detectors import DetectorSuite
from .analytics.profile import ProfileBuilder
from .db.store import Store
from .graph import FraudGraph
from .ip_intelligence import IpIntelligenceCache, compute_ip_features, score_ip_risk
from .risk.fusion import FusionEngine
from .risk.rules import RuleEngine


@dataclass
class AnalysisResult:
    accounts: int = 0
    edges: int = 0
    profiles: int = 0
    findings: int = 0
    rule_hits: int = 0
    rule_hits_suppressed: int = 0
    ip_signals: int = 0
    scored: int = 0
    alerts: int = 0
    ruleset_version: str = ""
    model_version: str | None = None
    bands: dict[str, int] = field(default_factory=dict)
    seconds: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "accounts": self.accounts,
            "edges": self.edges,
            "profiles": self.profiles,
            "findings": self.findings,
            "rule_hits": self.rule_hits,
            "rule_hits_suppressed": self.rule_hits_suppressed,
            "ip_signals": self.ip_signals,
            "scored": self.scored,
            "alerts": self.alerts,
            "ruleset_version": self.ruleset_version,
            "model_version": self.model_version,
            "bands": self.bands,
            "seconds": round(self.seconds, 2),
        }


def run_analysis(
    store: Store,
    window: str = "24h",
    as_of_mode: str = "PEAK",
    ip_window: int = 60,
    use_model: bool = False,
    on_progress: Callable[[str], None] | None = None,
) -> AnalysisResult:
    """Profile, detect, apply rules, score origin, fuse.

    `on_progress` receives one human-readable line per stage. The CLI passes
    `print`; the live rescorer passes a logger, or nothing at all.

    `use_model` is off by default, and that default is a finding rather than a
    convenience. The classifier reaches a held-out PR-AUC of 1.0 on the
    synthetic population, which means the population is separable and the score
    describes the generator instead of any transferable capability. Including
    it would make every account score look excellent for the wrong reason. See
    `fig/ml/audit.py`; turn it on with `analyse --with-model` once the
    generator produces a population that is actually hard.
    """
    say = on_progress or (lambda _msg: None)
    res = AnalysisResult()
    t0 = time.time()

    say("projecting graph ...")
    t = time.time()
    fg = FraudGraph.from_store(store)
    res.accounts = len(fg.financial)
    res.edges = fg.financial.edge_count()
    say(f"  {res.accounts} accounts, {res.edges} edges ({time.time() - t:.1f}s)")

    as_of = store.scalar("SELECT MAX(ts_epoch) FROM transactions")
    say("building profiles ...")
    t = time.time()
    pb = ProfileBuilder(store, fg.financial, fg.digital, as_of, as_of_mode=as_of_mode)
    profiles = pb.build_all(window)
    pb.persist(profiles, window)
    res.profiles = len(profiles)
    say(f"  {res.profiles} profiles ({time.time() - t:.1f}s)")

    say("running detectors ...")
    t = time.time()
    findings = DetectorSuite(fg.financial, profiles).run_all()
    res.findings = sum(len(v) for v in findings.values())
    say(f"  {res.findings} findings across {len(findings)} accounts "
        f"({time.time() - t:.1f}s)")

    say("evaluating rules ...")
    engine = RuleEngine.load()
    hits = engine.evaluate(profiles)
    engine.persist(store, hits, profiles)
    res.ruleset_version = engine.version
    res.rule_hits = sum(len(v) for v in hits.values())
    res.rule_hits_suppressed = sum(
        1 for v in hits.values() for h in v if h.suppressed_by
    )
    say(f"  ruleset {engine.version}: {res.rule_hits} hits "
        f"({res.rule_hits_suppressed} suppressed) across {len(hits)} accounts")

    say("scoring IP origin ...")
    t = time.time()
    ip_cache = IpIntelligenceCache(store)
    ip_risk_by_account: dict[str, dict] = {}
    accounts_with_sessions = {
        r[0] for r in store.query("SELECT DISTINCT account_id FROM sessions")
    }
    for account in profiles:
        if account not in accounts_with_sessions:
            continue                      # no telemetry: source stays unavailable
        feats = compute_ip_features(store, account, time_window_minutes=ip_window)
        if not feats.addresses:
            continue
        intel = ip_cache.enrich(feats.addresses[0])
        risk = score_ip_risk(feats, intel)
        if risk["risk_score"] > 0:
            ip_risk_by_account[account] = risk
    res.ip_signals = len(ip_risk_by_account)
    say(f"  {res.ip_signals} accounts with an IP-origin signal "
        f"({time.time() - t:.1f}s); cache {ip_cache.summary()['session']}")

    model_scores: dict[str, tuple[float, list[str]]] = {}
    model_version: str | None = None
    if use_model:
        say("scoring with the classifier ...")
        from .ml import load_classifier
        clf = load_classifier()
        if clf is None:
            say("  no trained model found; the component stays unavailable")
        else:
            model_version = clf.version
            scored = clf.score_accounts(store, window, profiles=profiles)
            model_scores = {a: s.as_tuple() for a, s in scored.items()}
            say(f"  {len(model_scores)} accounts scored by {model_version}")

    say("fusing risk ...")
    fusion = FusionEngine()
    # alerts reference risk_scores, so they are cleared first. Only the
    # account-level rows are replaced: transaction assessments are the record
    # of a decision taken at a moment and are never recomputed.
    store.execute("DELETE FROM alerts WHERE subject_type='account'")
    store.execute("DELETE FROM risk_scores WHERE subject_type='account'")
    scores = {}
    for account in profiles:
        rh = hits.get(account, [])
        fd = findings.get(account, [])
        ipr = ip_risk_by_account.get(account)
        mdl = model_scores.get(account)
        if not rh and not fd and not ipr and not mdl:
            continue
        scores[account] = fusion.fuse(
            account, profiles[account], rh, fd, engine.version, ip_risk=ipr,
            model=mdl, model_version=model_version,
        )
    fusion.persist(store, scores)
    res.alerts = fusion.raise_alerts(store, scores)
    res.scored = len(scores)

    res.model_version = model_version
    for sc in scores.values():
        res.bands[sc.band] = res.bands.get(sc.band, 0) + 1
    res.seconds = time.time() - t0
    return res
