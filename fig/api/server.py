"""Investigator workbench: REST API and static app.

The reference architecture names Next.js and React here. This build serves a
self-contained single-page application from FastAPI instead: it has no external
dependencies, works offline, and exposes exactly the API surface a React front
end would consume, so replacing the client is a change to the static directory
only.

Design commitments carried over from the workbench chapter of the design:

  * answer first -- the case view opens with the ranked reasons, not the score
  * no unexplained numbers -- every figure can be traced to its signal
  * progressive disclosure -- the graph starts at one hop and expands on request
  * absence is visible -- a missing component renders as "no data", never as 0
  * colour is never the only encoding -- every band carries a text label
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from ..analytics.profile import load_profiles
from ..analytics.trace import MoneyTrailEngine
from ..config import SETTINGS
from ..db.store import Store, epoch_to_iso
from ..graph import FraudGraph
from ..ip_intelligence import IpIntelligenceCache, compute_ip_features, score_ip_risk
from ..ip_intelligence.schemas import (
    IpCacheStatsSchema,
    IpEnrichRequest,
    IpEnrichResponse,
)
from ..risk import policy as access_policy
from ..risk.catalogue import POLICY_CODES, check_catalogue
from ..risk.rules import RuleEngine
from . import app_logins, investigators, live, security

STATIC_DIR = Path(__file__).parent / "static"
PAYAPP_DIR = Path(__file__).parent / "payapp"

app = FastAPI(title="Fraud Intelligence Graph", version="0.1.0")

# The Next.js client runs on its own port in development. Origins are listed
# explicitly rather than wildcarded: this API serves investigative material
# about identifiable people and should not be readable from any origin.
# The companion payment app runs on a phone, which reaches this API on a
# private LAN address rather than on localhost, so a fixed list of loopback
# origins cannot cover it. The regex is deliberately restricted to loopback and
# the three RFC-1918 private ranges: it admits devices on the same network and
# nothing from the public internet.
LAN_ORIGIN_RE = (
    r"http://("
    r"localhost"
    r"|127\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r")(:\d+)?"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:3001",
        "http://127.0.0.1:3001",
    ],
    allow_origin_regex=LAN_ORIGIN_RE,
    # Credentials are off because the platform does not use any. Authority is
    # carried by a bearer token the client puts in a header deliberately, not
    # by a cookie the browser attaches on its own. The combination this used to
    # have -- credentials permitted against a pattern-matched origin -- is the
    # one that turns any page on the local network into an authenticated
    # client of this API.
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-FIG-Session",
                   "X-Demo-Origin-IP"],
)

# ------------------------------------------------------------------- access
#
# The workbench answers questions about identifiable people: who paid whom,
# from which handset, at which address, and why the platform thought it was
# worth stopping. Until this gate existed every one of those answers was
# readable by anything that could open a socket to the port -- and the CORS
# policy above, which admits the whole private network so that a phone can
# reach the payment app, meant that "anything on the LAN" was the real
# audience.
#
# The default is therefore *closed*. Everything under `/api/` needs a signed-in
# investigator unless it appears in one of the two sets below. That direction
# matters more than the sets do: an endpoint added next month is protected
# because nobody did anything, rather than exposed because somebody forgot. A
# list of paths to protect fails open on the one that was overlooked; a list of
# paths to exempt fails closed on it.
#
#: The companion payment app's own endpoints. These are not unauthenticated --
#: they carry a wallet session in `X-FIG-Session`, checked inside each handler
#: against the customer's own account -- but the credential is a customer's,
#: not an investigator's, so the gate here must let them past to be checked
#: there. Registration, sign-in and device linking are the three that cannot
#: require a session, because they are how a session is obtained; they are rate
#: limited instead.
WALLET_PATHS = frozenset({
    "/api/live/register",
    "/api/live/login",
    "/api/live/link",
    "/api/live/me",
    "/api/live/topup",
    "/api/live/payees",
    "/api/live/pay",
    "/api/live/channels",
    "/api/live/beneficiaries",
})

#: Genuinely public. `health` is what a container orchestrator polls before it
#: has any credential at all; the investigator sign-in endpoints are how a
#: credential is obtained; `investigator/status` reports one bit -- whether any
#: account exists -- so that a sign-in page can tell a fresh installation from
#: a wrong password instead of silently rejecting everything.
PUBLIC_PATHS = frozenset({
    "/api/health",
    "/api/investigator/login",
    "/api/investigator/logout",
    "/api/investigator/status",
})


def _needs_investigator(path: str) -> bool:
    if not path.startswith("/api/"):
        return False
    if path in PUBLIC_PATHS or path in WALLET_PATHS:
        return False
    return True


@app.middleware("http")
async def access_control(request: Request, call_next):
    """Throttle every API call, and require a workbench session for most.

    Written as middleware rather than as a dependency on each route for one
    reason: a dependency protects the handlers somebody remembered to decorate,
    and this protects the ones they did not.

    Pre-flight requests pass through untouched. A browser sends `OPTIONS`
    without the `Authorization` header precisely to ask whether it may send it,
    so refusing the pre-flight for lacking the header makes every cross-origin
    request fail with a CORS error that says nothing about the real cause.
    """
    path = request.url.path
    if request.method == "OPTIONS" or not path.startswith("/api/"):
        return await call_next(request)

    tier = "credential" if path in (
        "/api/investigator/login", "/api/live/login",
        "/api/live/register", "/api/live/link",
    ) else "read"
    # The credential tier is counted inside the handlers, which also record
    # that the throttle engaged; counting it twice here would halve the
    # allowance without recording anything.
    if tier == "read":
        verdict = security.limiter("read").hit(security.client_key(request))
        if not verdict.allowed:
            return JSONResponse(
                {"detail": f"too many requests; retry in {verdict.retry_after}s"},
                status_code=429,
                headers={"Retry-After": str(verdict.retry_after)},
            )

    if _needs_investigator(path):
        store = live.get_store()
        who = investigators.resolve(
            store, investigators.bearer_token(request.headers.get("authorization")),
        )
        if who is None:
            return JSONResponse(
                {"detail": "sign in to the workbench to use this endpoint",
                 "bootstrap_needed": investigators.bootstrap_needed(store)},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )

    response = await call_next(request)
    for header, value in security.SECURITY_HEADERS.items():
        response.headers.setdefault(header, value)
    # Case material is not cached. A browser holding a copy of somebody's case
    # file after the investigator has signed out is a copy nobody revoked.
    for header, value in security.NO_STORE.items():
        response.headers.setdefault(header, value)
    return response


# ---------------------------------------------------------------- app state
_state: dict[str, Any] = {
    "db_path": str(SETTINGS.db_path),
    "graph": None,
    "graph_built_at": None,
    "profiles": None,
    "ip_cache": None,
}


investigators.configure(_state["db_path"])
live.configure(_state["db_path"])


def get_store() -> Store:
    return Store(_state["db_path"])


def get_graph(store: Store) -> FraudGraph:
    """The graph is a rebuildable projection, so it is cached in process and
    regenerated on demand rather than treated as durable state."""
    if _state["graph"] is None:
        t = time.time()
        _state["graph"] = FraudGraph.from_store(store)
        _state["graph_built_at"] = round(time.time() - t, 2)
    return _state["graph"]


def get_profiles(store: Store) -> dict[str, dict]:
    if _state["profiles"] is None:
        _state["profiles"] = load_profiles(store, "24h")
    return _state["profiles"]


def get_ip_cache(store: Store) -> IpIntelligenceCache:
    """One cache per process so the TTL and hit counters are shared across
    requests rather than reset on every call."""
    if _state["ip_cache"] is None:
        _state["ip_cache"] = IpIntelligenceCache(store)
    else:
        _state["ip_cache"].store = store
    return _state["ip_cache"]


def invalidate() -> None:
    _state["graph"] = None
    _state["profiles"] = None
    _state["ip_cache"] = None


def _envelope(payload: Any, store: Store, completeness: dict | None = None) -> JSONResponse:
    """Every response states the data cut-off and whether it was truncated.

    These two fields are what make an interface honest about what it is showing.
    """
    as_of = store.scalar("SELECT MAX(ts_epoch) FROM transactions")
    return JSONResponse(
        {
            "data": payload,
            "as_of": epoch_to_iso(as_of) if as_of else None,
            "completeness": completeness or {"complete": True},
        }
    )


# ------------------------------------------------------------------ endpoints
@app.get("/api/summary")
def api_summary() -> JSONResponse:
    s = get_store()
    counts = s.summary()
    bands = {
        r["band"]: r["n"]
        for r in s.query(
            """SELECT band, COUNT(*) AS n FROM risk_scores r
               WHERE subject_type='account'
                 AND score_id = (SELECT MAX(score_id) FROM risk_scores r2
                                 WHERE r2.subject_id=r.subject_id)
               GROUP BY band"""
        )
    }
    alerts = {
        r["state"]: r["n"]
        for r in s.query("SELECT state, COUNT(*) AS n FROM alerts GROUP BY state")
    }
    top_rules = [
        {"rule_id": r["rule_id"], "fires": r["n"]}
        for r in s.query(
            """SELECT rule_id, COUNT(*) AS n FROM rule_hits
               WHERE contribution > 0 GROUP BY rule_id ORDER BY n DESC LIMIT 8"""
        )
    ]
    ruleset = s.scalar(
        "SELECT ruleset_version FROM risk_scores ORDER BY score_id DESC LIMIT 1"
    )
    exposure = s.scalar(
        """SELECT SUM(amount_paise) FROM transactions WHERE dst_account_id IN
           (SELECT subject_id FROM risk_scores WHERE band IN ('CRITICAL','HIGH'))"""
    )
    return _envelope(
        {
            "counts": counts,
            "bands": bands,
            "alerts": alerts,
            "top_rules": top_rules,
            "ruleset_version": ruleset,
            "flagged_inflow_paise": exposure or 0,
            "has_ground_truth": counts.get("ground_truth", 0) > 0,
        },
        s,
    )


@app.get("/api/queue")
def api_queue(
    limit: int = Query(50, ge=1, le=500),
    band: str | None = None,
    q: str | None = None,
    rule: str | None = None,
) -> JSONResponse:
    s = get_store()
    sql = """SELECT subject_id, priority_score, band, top_signals, corroboration,
                    as_of_epoch
             FROM risk_scores r WHERE subject_type='account'
               AND score_id = (SELECT MAX(score_id) FROM risk_scores r2
                               WHERE r2.subject_id=r.subject_id)"""
    params: list[Any] = []
    if band:
        sql += " AND band = ?"
        params.append(band.upper())
    if q:
        sql += " AND subject_id LIKE ?"
        params.append(f"%{q}%")
    if rule:
        # Accounts the rule is firing on, counted the same way /api/rules
        # counts them, so the link from a rule's firing count lands on a queue
        # of exactly that many accounts. Each analysis pass replaces every
        # account's hits, so the table holds the current pass and nothing else.
        sql += (" AND subject_id IN (SELECT subject_id FROM rule_hits "
                "WHERE subject_type = 'account' AND rule_id = ? "
                "AND contribution > 0)")
        params.append(rule)
    sql += " ORDER BY priority_score DESC, subject_id LIMIT ?"
    params.append(limit)

    rows = []
    truth = _truth_map(s)
    for r in s.query(sql, params):
        signals = json.loads(r["top_signals"])
        rows.append(
            {
                "account": r["subject_id"],
                "priority": r["priority_score"],
                "band": r["band"],
                "corroboration": round(r["corroboration"], 2),
                "signal_count": len(signals),
                "top_signal": signals[0]["text"] if signals else None,
                "top_source": signals[0]["source"] if signals else None,
                "as_of": epoch_to_iso(r["as_of_epoch"]),
                "truth": truth.get(r["subject_id"]),
            }
        )
    return _envelope(rows, s)


def _truth_map(store: Store) -> dict[str, dict]:
    """Ground truth is shown in the UI only as an evaluation overlay, clearly
    labelled. No detector, rule or score has access to it."""
    try:
        return {
            r["account_id"]: {"role": r["role"], "network": r["network_id"]}
            for r in store.query(
                "SELECT account_id, role, network_id FROM ground_truth"
            )
        }
    except Exception:
        return {}


@app.get("/api/accounts/{account_id}")
def api_account(account_id: str) -> JSONResponse:
    s = get_store()
    row = s.one(
        """SELECT * FROM risk_scores WHERE subject_type='account' AND subject_id=?
           ORDER BY score_id DESC LIMIT 1""",
        (account_id,),
    )
    meta = s.one("SELECT * FROM accounts WHERE account_id=?", (account_id,))
    if meta is None:
        raise HTTPException(404, f"unknown account {account_id}")

    profile = get_profiles(s).get(account_id, {})
    history = [
        {"priority": r["priority_score"], "band": r["band"],
         "as_of": epoch_to_iso(r["as_of_epoch"])}
        for r in s.query(
            """SELECT priority_score, band, as_of_epoch FROM risk_scores
               WHERE subject_type='account' AND subject_id=?
               ORDER BY score_id DESC LIMIT 12""",
            (account_id,),
        )
    ]
    rule_hits = [
        {
            "rule_id": r["rule_id"], "contribution": r["contribution"],
            "explanation": r["explanation"], "values": json.loads(r["values_json"]),
        }
        for r in s.query(
            """SELECT rule_id, contribution, explanation, values_json FROM rule_hits
               WHERE subject_type='account' AND subject_id=?
               ORDER BY contribution DESC""",
            (account_id,),
        )
    ]
    flows = _flow_summary(s, account_id)

    payload = {
        "account": account_id,
        "meta": {
            "institution": meta["institution_id"],
            "account_type": meta["account_type"],
            "opened": epoch_to_iso(meta["opened_epoch"]),
            "status": meta["status"],
            "merchant_registered": bool(meta["merchant_registered"]),
            "kyc_tier": meta["kyc_tier"],
        },
        "scored": row is not None,
        "priority": row["priority_score"] if row else None,
        "band": row["band"] if row else None,
        "corroboration": round(row["corroboration"], 3) if row else 0.0,
        "components": json.loads(row["components"]) if row else {},
        "signals": json.loads(row["top_signals"]) if row else [],
        "ruleset_version": row["ruleset_version"] if row else None,
        "profile": profile,
        "rule_hits": rule_hits,
        "history": history,
        "flows": flows,
        "truth": _truth_map(s).get(account_id),
        "disclaimer": "Investigation priority assessment. Not a determination of "
                      "fraud or of any person's conduct.",
    }
    return _envelope(payload, s)


def _flow_summary(store: Store, account_id: str) -> dict[str, Any]:
    inflow = store.one(
        """SELECT COUNT(*) n, COALESCE(SUM(amount_paise),0) v,
                  COUNT(DISTINCT src_account_id) cp
           FROM transactions WHERE dst_account_id=? AND status='SUCCESS'""",
        (account_id,),
    )
    outflow = store.one(
        """SELECT COUNT(*) n, COALESCE(SUM(amount_paise),0) v,
                  COUNT(DISTINCT dst_account_id) cp
           FROM transactions WHERE src_account_id=? AND status='SUCCESS'""",
        (account_id,),
    )
    recent = [
        {
            "txn": r["transaction_id"],
            "direction": "IN" if r["dst_account_id"] == account_id else "OUT",
            "counterparty": r["src_account_id"] if r["dst_account_id"] == account_id
                            else r["dst_account_id"],
            "amount_paise": r["amount_paise"],
            "ts": epoch_to_iso(r["ts_epoch"]),
            "channel": r["channel"],
        }
        for r in store.query(
            """SELECT * FROM transactions
               WHERE (src_account_id=? OR dst_account_id=?) AND status='SUCCESS'
               ORDER BY ts_epoch DESC LIMIT 25""",
            (account_id, account_id),
        )
    ]
    return {
        "in": {"count": inflow["n"], "value_paise": inflow["v"], "counterparties": inflow["cp"]},
        "out": {"count": outflow["n"], "value_paise": outflow["v"], "counterparties": outflow["cp"]},
        "recent": recent,
    }


@app.get("/api/trace")
def api_trace(
    seed: str,
    depth: int = Query(4, ge=1, le=6),
    window: int = Query(24, ge=1, le=720),
    policy: str = Query("FIFO", pattern="^(FIFO|PRORATA|MAXIMAL)$"),
    direction: str = Query("forward", pattern="^(forward|backward)$"),
) -> JSONResponse:
    s = get_store()
    engine = MoneyTrailEngine(get_graph(s).financial)
    try:
        if direction == "backward":
            res = engine.trace_backward(seed, max_depth=depth, window_hours=window)
        elif seed.upper().startswith("TX"):
            res = engine.trace_forward(seed_txn=seed, max_depth=depth,
                                       window_hours=window, policy=policy)
        else:
            res = engine.trace_forward(seed_account=seed, max_depth=depth,
                                       window_hours=window, policy=policy)
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    d = res.as_dict()
    return _envelope(d, s, completeness=d["completeness"])


@app.get("/api/network/{account_id}")
def api_network(
    account_id: str,
    money_hops: int = Query(1, ge=1, le=3),
    limit: int = Query(60, ge=5, le=300),
) -> JSONResponse:
    """Cross-modal expansion rendered as a graph.

    Money edges and infrastructure edges are returned with distinct types so
    the client can style them differently: that distinction is the whole point
    of the fused graph.
    """
    s = get_store()
    fg = get_graph(s)
    if account_id not in fg.financial.accounts:
        raise HTTPException(404, f"unknown account {account_id}")

    nb = fg.cross_modal_neighbourhood(account_id, money_hops=money_hops,
                                      then_money_hops=1)
    priorities = {
        r["subject_id"]: r["priority_score"]
        for r in s.query(
            """SELECT subject_id, MAX(priority_score) AS priority_score
               FROM risk_scores WHERE subject_type='account' GROUP BY subject_id"""
        )
    }
    truth = _truth_map(s)

    infra = [a for a, m in nb.items() if m["via"] == "INFRASTRUCTURE"]
    money = [a for a, m in nb.items() if m["via"] == "MONEY"]
    money.sort(key=lambda a: -(priorities.get(a) or -1))
    infra.sort(key=lambda a: -(priorities.get(a) or -1))

    keep = [account_id] + infra[: limit // 2] + money[: limit // 2]
    keep_set = set(keep)
    truncated = len(nb) + 1 - len(keep_set)

    nodes = [
        {
            "id": a,
            "priority": priorities.get(a),
            "band": _band_of(priorities.get(a)),
            "via": "SEED" if a == account_id else nb[a]["via"],
            "links": nb.get(a, {}).get("links", []),
            "truth": truth.get(a),
        }
        for a in keep
    ]

    edges: list[dict] = []
    seen: set[tuple] = set()
    for a in keep:
        for e in fg.financial.out.get(a, ())[:40]:
            if e.dst in keep_set and (a, e.dst, "MONEY") not in seen:
                seen.add((a, e.dst, "MONEY"))
                edges.append({"source": a, "target": e.dst, "type": "MONEY",
                              "amount_paise": e.amount, "ts": epoch_to_iso(e.ts)})
        for peer, devs in fg.digital.device_peers(a).items():
            if peer in keep_set and (a, peer, "DEVICE") not in seen \
                    and (peer, a, "DEVICE") not in seen:
                seen.add((a, peer, "DEVICE"))
                edges.append({"source": a, "target": peer, "type": "DEVICE",
                              "via": devs[:3]})
        for peer, ips in fg.digital.ip_peers(a).items():
            if peer in keep_set and (a, peer, "IP") not in seen \
                    and (peer, a, "IP") not in seen:
                seen.add((a, peer, "IP"))
                edges.append({"source": a, "target": peer, "type": "IP",
                              "via": ips[:3]})

    return _envelope(
        {
            "seed": account_id,
            "nodes": nodes,
            "edges": edges,
            "counts": {
                "money_only": len(money),
                "infrastructure_only": len(infra),
                "total_reached": len(nb),
            },
        },
        s,
        completeness={"complete": truncated == 0, "nodes_truncated": max(0, truncated)},
    )


def _band_of(priority: int | None) -> str | None:
    if priority is None:
        return None
    from ..config import band_for

    return band_for(priority)


@app.get("/api/evaluate")
def api_evaluate() -> JSONResponse:
    from ..evaluate import Evaluator

    s = get_store()
    ev = Evaluator(s)
    try:
        result = ev.run()
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc
    payload = result.as_dict()
    payload["random_baseline"] = ev.baseline_random()
    return _envelope(payload, s)


@app.get("/api/intel")
def api_intel(
    home_country: str = "India",
    limit: int = Query(25, ge=1, le=200),
) -> JSONResponse:
    """Digital-origin analysis over session telemetry.

    Ranked by address count and capped: on a retail population this covers
    thousands of accounts, and returning them all produces a page nobody can
    read. The full count is reported so the truncation is visible.
    """
    from ..analytics.intel import DigitalIntelAnalyser

    s = get_store()
    an = DigitalIntelAnalyser(s, home_country=home_country)
    everything = an.analyse()
    if not everything:
        raise HTTPException(409, "no session telemetry loaded")

    ranked = sorted(
        everything.items(), key=lambda kv: -kv[1].distinct_ips
    )[:limit]
    accounts = {k: v.as_dict() for k, v in ranked}
    return _envelope(
        {
            "accounts": accounts,
            "proxy_pools": an.proxy_pools(),
            "total_accounts": len(everything),
            "shown": len(accounts),
        },
        s,
        completeness={
            "complete": len(accounts) == len(everything),
            "accounts_truncated": len(everything) - len(accounts),
        },
    )


@app.post("/api/ip/enrich", response_model=IpEnrichResponse,
          tags=["ip-intelligence"],
          summary="Enrich an address and score its origin risk")
def api_ip_enrich(req: IpEnrichRequest) -> JSONResponse:
    """Enrich one address, optionally with account behaviour, and score it.

    The response is a risk *signal* with named reasons, never a verdict: a VPN,
    datacenter or foreign address all have ordinary legitimate explanations, and
    what the signal is worth is decided by the fusion engine alongside
    everything else known about the subject.
    """
    store = get_store()
    cache = get_ip_cache(store)

    intel = cache.enrich(req.ip_address, force_refresh=req.force_refresh)
    cache_meta = intel.pop("_cache", {})

    features = None
    if req.account_id:
        known = store.scalar(
            "SELECT COUNT(*) FROM accounts WHERE account_id = ?", (req.account_id,)
        )
        if not known:
            raise HTTPException(404, f"unknown account {req.account_id}")
        features = compute_ip_features(
            store, req.account_id, time_window_minutes=req.window_minutes
        )

    risk = score_ip_risk(features, intel)

    store.audit(
        "api", "INVESTIGATOR", "IP_ENRICH", "ip", req.ip_address,
        reason_code=req.account_id,
        detail={"risk_score": risk["risk_score"], "provider": intel.get("source")},
    )
    store.conn.commit()

    return JSONResponse({
        "ip_address": req.ip_address,
        "account_id": req.account_id,
        "intelligence": intel,
        "features": features.as_dict() if features else None,
        "risk": risk,
        "cache": cache_meta,
        "provider": intel.get("source", "unknown"),
    })


@app.get("/api/ip/cache", response_model=IpCacheStatsSchema, tags=["ip-intelligence"],
         summary="TTL cache statistics")
def api_ip_cache_stats() -> JSONResponse:
    return JSONResponse(get_ip_cache(get_store()).summary())


# ------------------------------------------------------- rules and policy
@app.get("/api/rules")
def api_rules() -> JSONResponse:
    """Every rule and check the platform applies, in words.

    An investigator looking at a held payment is owed the rule that held it
    with its thresholds, not an identifier. Account rules come from
    `rules.yaml`; payment-time checks from `fig.risk.catalogue`.
    """
    s = get_store()
    engine = RuleEngine.load()
    fires = {
        r["rule_id"]: r["n"]
        for r in s.query(
            # Each analysis pass replaces every account's hits (RuleEngine.
            # persist), so this is the current pass. `as_of_epoch` is per
            # account, not per pass, and must not be used to pick one.
            """SELECT rule_id, COUNT(DISTINCT subject_id) AS n FROM rule_hits
               WHERE subject_type = 'account' AND contribution > 0
               GROUP BY rule_id"""
        )
    }
    rules = [
        {
            "rule_id": r.rule_id,
            "version": r.version,
            "name": r.name,
            "component": r.component,
            "severity": r.severity,
            "contribution": r.contribution,
            "conditions": r.describe(),
            "suppressions": r.describe(r.suppressions),
            "explanation": " ".join(r.explanation.split()),
            "fires": int(fires.get(r.rule_id, 0)),
        }
        for r in engine.rules
    ]
    policy_cfg = SETTINGS.decision
    return _envelope(
        {
            "ruleset_version": engine.version,
            "thresholds": {"hold_at": policy_cfg.hold_at,
                           "decline_at": policy_cfg.decline_at},
            "rules": rules,
            "checks": check_catalogue(),
        },
        s,
    )


@app.get("/api/policy")
def api_policy() -> JSONResponse:
    """The access policy as it is configured right now, and what it has done.

    `vpn_detection` is reported rather than implied: without an
    IPQualityScore key the platform recognises VPNs only from a bundled list,
    and the page that shows this policy must be able to say so.
    """
    s = get_store()
    cfg = access_policy.PolicyConfig.from_env()
    provider = live.get_ip_cache(s).provider.name
    since = int(time.time()) - 24 * 3600
    blocks = {
        code: int(s.scalar(
            "SELECT COUNT(*) FROM txn_decisions WHERE decided_epoch >= ? "
            "AND reasons LIKE ?", (since, f'%"policy:{code}"%')) or 0)
        for code in POLICY_CODES
    }
    return _envelope(
        {
            **cfg.as_dict(),
            "provider": provider,
            "detection_source": ("cloudflare+" if cfg.trusted_proxy == "cloudflare"
                                 else "") + provider,
            "vpn_detection": ("FULL" if provider in access_policy.FULL_VPN_PROVIDERS
                              else "LIMITED"),
            "blocks_24h": blocks,
        },
        s,
    )


# ------------------------------------------------------------------ chains
def _chain_view(s: Store, row: Any) -> dict[str, Any]:
    """A stored chain, with each hop's phone, outcome and fired checks."""
    body = json.loads(row["hops_json"])
    hops = []
    for h in body.get("hops", []):
        tid = h.get("transaction_id")
        decision = s.one(
            "SELECT outcome FROM txn_decisions WHERE transaction_id=? "
            "ORDER BY decided_epoch DESC LIMIT 1", (tid,)) if tid else None
        checks = s.scalar(
            "SELECT checks FROM txn_assessments WHERE transaction_id=? "
            "ORDER BY rowid DESC LIMIT 1", (tid,)) if tid else None
        device = s.one(
            "SELECT platform, user_agent FROM app_device_attributes "
            "WHERE device_id=?", (h.get("device_id"),)) if h.get("device_id") else None
        label = None
        if h.get("device_id"):
            kind = (device["platform"] if device and device["platform"] else "phone")
            label = f"{kind} {h['device_id'][-6:]}"
        hops.append({
            "transaction_id": tid,
            "src": h["src"],
            "dst": h["dst"],
            "amount_paise": h["amount_paise"],
            "at": epoch_to_iso(h["ts_epoch"]),
            "device_id": h.get("device_id"),
            "device_label": label,
            "method": h.get("method"),
            "outcome": decision["outcome"] if decision else None,
            "fired": [c["code"] for c in json.loads(checks or "[]") if c["fired"]],
        })
    last = s.one(
        "SELECT outcome FROM txn_decisions WHERE transaction_id=? "
        "ORDER BY decided_epoch DESC LIMIT 1", (row["transaction_id"],))
    return {
        "chain_id": row["chain_id"],
        "transaction_id": row["transaction_id"],
        "length": row["length"],
        "total_paise": row["total_paise"],
        "first_at": epoch_to_iso(row["first_epoch"]),
        "last_at": epoch_to_iso(row["last_epoch"]),
        "outcome": last["outcome"] if last else None,
        "added_hops": body.get("added_hops", 0),
        "shared_phone": body.get("shared_phone", False),
        "truncated": body.get("truncated", False),
        "hops": hops,
    }


@app.get("/api/chains")
def api_chains(limit: int = Query(25, ge=1, le=200)) -> JSONResponse:
    s = get_store()
    rows = s.query("SELECT * FROM mule_chains ORDER BY last_epoch DESC LIMIT ?",
                   (limit,))
    return _envelope({"chains": [_chain_view(s, r) for r in rows]}, s)


@app.get("/api/chains/{chain_id}")
def api_chain(chain_id: str) -> JSONResponse:
    s = get_store()
    row = s.one("SELECT * FROM mule_chains WHERE chain_id=?", (chain_id,))
    if row is None:
        raise HTTPException(404, f"no chain {chain_id}")
    return _envelope(_chain_view(s, row), s)


@app.get("/api/health")
def api_health() -> dict[str, Any]:
    s = get_store()
    # The projection's distance from its ceiling is reported here rather than
    # only enforced at build time. A limit whose approach is invisible is one
    # that gets discovered by reaching it, during a demonstration, on the
    # largest database anybody has yet built.
    projection = _state["graph"].size() if _state["graph"] is not None else None
    return {
        "ok": True,
        "db": _state["db_path"],
        "graph_cached": _state["graph"] is not None,
        "graph_build_seconds": _state["graph_built_at"],
        "projection": projection,
        "transactions": s.count("transactions"),
    }


# --------------------------------------------------------------------- static
@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


# --------------------------------------------------------------- payment app
# The companion payment application is served from this same process, on this
# same origin, rather than from a second dev server. That is not laziness: a
# phone on the local network then reaches the app and the API at one address,
# so there is no CORS exception to grant, no second port to open, and the
# address the server reads off the socket is genuinely the address the payment
# was made from.
@app.get("/app", include_in_schema=False)
def payapp_index() -> FileResponse:
    return FileResponse(PAYAPP_DIR / "index.html")


if PAYAPP_DIR.exists():
    app.mount("/payapp", StaticFiles(directory=PAYAPP_DIR), name="payapp")

# The live acquisition endpoints the companion payment app calls. They share
# this app, and therefore this CORS policy and this database, rather than
# running as a second service: the app is a client of the platform, not a
# separate system that has to be reconciled with it.
app.include_router(live.router)

# Workbench identity. Sign-in, sign-out, and the accounts that
# `txn_reviews.reviewer_id` now refers to.
app.include_router(investigators.router)

# FigPay logins issued by a supervisor for accounts that already exist, so a
# phone can operate an account the platform is investigating.
app.include_router(app_logins.router)


def configure(db_path: str) -> None:
    _state["db_path"] = db_path
    live.configure(db_path)
    investigators.configure(db_path)
    invalidate()
