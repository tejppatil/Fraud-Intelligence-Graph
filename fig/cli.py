"""Command-line pipeline for the Fraud Intelligence Graph."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from .analytics.detectors import DetectorSuite
from .analytics.profile import ProfileBuilder, load_profiles
from .analytics.trace import MoneyTrailEngine
from .config import SETTINGS
from .db.store import Store, epoch_to_iso
from .generate import Generator, GeneratorConfig
from .graph import FraudGraph
from .ingest import Ingestor
from .ip_intelligence import IpIntelligenceCache, compute_ip_features, score_ip_risk
from .risk.fusion import FusionEngine
from .risk.rules import RuleEngine


def _rs(paise: int | float | None) -> str:
    if paise is None:
        return "n/a"
    return f"Rs. {paise / 100:,.0f}"


def _store(args) -> Store:
    return Store(args.db)


# ------------------------------------------------------------------ commands
def cmd_init(args) -> int:
    s = _store(args)
    if args.force:
        s.reset()
        print(f"database reset: {s.path}")
    else:
        s.init_schema()
        print(f"schema ready: {s.path}")
    print(json.dumps(s.summary(), indent=2))
    return 0


def cmd_generate(args) -> int:
    cfg = GeneratorConfig(
        seed=args.seed,
        n_accounts=args.accounts,
        n_days=args.days,
    )
    out = Path(args.out or (SETTINGS.data_dir / "generated"))
    print(f"generating: {args.accounts} accounts, {args.days} days, seed {args.seed}")
    t = time.time()
    gen = Generator(cfg)
    stats = gen.run()
    paths = gen.write(out)
    print(f"generated in {time.time() - t:.1f}s -> {out}")
    print(json.dumps(stats, indent=2))
    print("files: " + ", ".join(sorted(p.name for p in paths.values())))
    return 0


def cmd_ingest(args) -> int:
    src = Path(args.source or (SETTINGS.data_dir / "generated"))
    if not src.exists():
        print(f"no dataset at {src}; run `generate` first", file=sys.stderr)
        return 2
    s = _store(args)
    s.init_schema()
    t = time.time()
    results = Ingestor(s).ingest_dataset(src)
    print(f"ingested in {time.time() - t:.1f}s from {src}")
    for r in results:
        d = r.as_dict()
        print(f"  {Path(d['source']).name:<20} seen={d['seen']:>7} "
              f"loaded={d['loaded']:>7} dup={d['duplicate']:>7} rej={d['rejected']:>5}")
    print(json.dumps(s.summary(), indent=2))
    return 0


def cmd_analyse(args) -> int:
    s = _store(args)
    if s.count("transactions") == 0:
        print("no transactions; run `ingest` first", file=sys.stderr)
        return 2

    t0 = time.time()
    print("projecting graph ...")
    fg = FraudGraph.from_store(s)
    print(f"  {len(fg.financial)} accounts, {fg.financial.edge_count()} edges "
          f"({time.time() - t0:.1f}s)")

    as_of = s.scalar("SELECT MAX(ts_epoch) FROM transactions")
    print("building profiles ...")
    t = time.time()
    pb = ProfileBuilder(s, fg.financial, fg.digital, as_of, as_of_mode=args.as_of_mode)
    profiles = pb.build_all(args.window)
    pb.persist(profiles, args.window)
    print(f"  {len(profiles)} profiles ({time.time() - t:.1f}s)")

    print("running detectors ...")
    t = time.time()
    findings = DetectorSuite(fg.financial, profiles).run_all()
    n_find = sum(len(v) for v in findings.values())
    print(f"  {n_find} findings across {len(findings)} accounts ({time.time() - t:.1f}s)")

    print("evaluating rules ...")
    engine = RuleEngine.load()
    hits = engine.evaluate(profiles)
    engine.persist(s, hits, profiles)
    n_hits = sum(len(v) for v in hits.values())
    n_supp = sum(1 for v in hits.values() for h in v if h.suppressed_by)
    print(f"  ruleset {engine.version}: {n_hits} hits ({n_supp} suppressed) "
          f"across {len(hits)} accounts")

    print("scoring IP origin ...")
    t = time.time()
    ip_cache = IpIntelligenceCache(s)
    ip_risk_by_account: dict[str, dict] = {}
    accounts_with_sessions = {
        r[0] for r in s.query("SELECT DISTINCT account_id FROM sessions")
    }
    for account in profiles:
        if account not in accounts_with_sessions:
            continue                      # no telemetry: source stays unavailable
        feats = compute_ip_features(s, account, time_window_minutes=args.ip_window)
        if not feats.addresses:
            continue
        intel = ip_cache.enrich(feats.addresses[0])
        risk = score_ip_risk(feats, intel)
        if risk["risk_score"] > 0:
            ip_risk_by_account[account] = risk
    print(f"  {len(ip_risk_by_account)} accounts with an IP-origin signal "
          f"({time.time() - t:.1f}s); cache {ip_cache.summary()['session']}")

    print("fusing risk ...")
    fusion = FusionEngine()
    # alerts reference risk_scores, so they are cleared first
    s.execute("DELETE FROM alerts WHERE subject_type='account'")
    s.execute("DELETE FROM risk_scores WHERE subject_type='account'")
    scores = {}
    for account in profiles:
        rh = hits.get(account, [])
        fd = findings.get(account, [])
        ipr = ip_risk_by_account.get(account)
        if not rh and not fd and not ipr:
            continue
        scores[account] = fusion.fuse(
            account, profiles[account], rh, fd, engine.version,
            ip_risk=ip_risk_by_account.get(account),
        )
    fusion.persist(s, scores)
    n_alerts = fusion.raise_alerts(s, scores)

    bands: dict[str, int] = {}
    for sc in scores.values():
        bands[sc.band] = bands.get(sc.band, 0) + 1
    print(f"  scored {len(scores)} accounts; alerts raised: {n_alerts}")
    for band in ("CRITICAL", "HIGH", "ELEVATED", "MODERATE", "LOW"):
        if bands.get(band):
            print(f"    {band:<9} {bands[band]}")
    print(f"total {time.time() - t0:.1f}s")
    return 0


def cmd_queue(args) -> int:
    s = _store(args)
    rows = s.query(
        """SELECT subject_id, priority_score, band, top_signals, corroboration
           FROM risk_scores WHERE subject_type='account'
           ORDER BY priority_score DESC, subject_id LIMIT ?""",
        (args.limit,),
    )
    if not rows:
        print("queue empty; run `analyse` first")
        return 0
    print(f"{'ACCOUNT':<12} {'PRI':>4} {'BAND':<9} {'CORR':>5}  TOP SIGNAL")
    print("-" * 100)
    for r in rows:
        sigs = json.loads(r["top_signals"])
        top = sigs[0]["text"][:58] if sigs else "n/a"
        print(f"{r['subject_id']:<12} {r['priority_score']:>4} {r['band']:<9} "
              f"{r['corroboration']:>5.2f}  {top}")
    print("\nInvestigation priority assessment. Not a determination of fraud.")
    return 0


def cmd_explain(args) -> int:
    s = _store(args)
    row = s.one(
        """SELECT * FROM risk_scores WHERE subject_type='account' AND subject_id=?
           ORDER BY score_id DESC LIMIT 1""",
        (args.account,),
    )
    if row is None:
        print(f"no score for {args.account}")
        return 1
    prof = load_profiles(s, args.window).get(args.account, {})

    print(f"\nACCOUNT {args.account}")
    print(f"  priority {row['priority_score']}  band {row['band']}  "
          f"corroboration x{1 + 0.35 * row['corroboration']:.2f}")
    print(f"  as of {epoch_to_iso(row['as_of_epoch'])}  ruleset {row['ruleset_version']}")

    print("\nWHY THIS IS PRIORITISED")
    for i, sig in enumerate(json.loads(row["top_signals"]), start=1):
        print(f"  {i}. [{sig['source']}] +{sig['contribution']:.0f}  {sig['text']}")

    print("\nCOMPONENTS")
    for name, c in json.loads(row["components"]).items():
        if c["available"]:
            print(f"  {name:<22} {c['score']:>6.1f}  (weight {c['weight']:.2f})")
        else:
            print(f"  {name:<22} {'no data':>6}   <- absence, not zero")

    if prof:
        print("\nPROFILE")
        for f in ("account_age_days", "unique_senders", "unique_receivers",
                  "forward_ratio", "median_retention_s", "new_counterparty_ratio",
                  "shared_device_peers", "ip_count", "community_size"):
            v = prof.get(f)
            z = prof.get(f"{f}_z")
            zs = f"  (peer z {z:+.1f})" if z is not None else ""
            print(f"  {f:<26} {v}{zs}")
        if not prof.get("has_telemetry"):
            print("  telemetry                  NOT AVAILABLE  <- absence, not zero")

    print("\nInvestigation priority assessment. Not a determination of fraud "
          "or of any person's conduct.")
    return 0


def cmd_trace(args) -> int:
    s = _store(args)
    fg = FraudGraph.from_store(s)
    eng = MoneyTrailEngine(fg.financial)
    try:
        if args.backward:
            res = eng.trace_backward(args.seed, max_depth=args.depth,
                                     window_hours=args.window)
        elif args.seed.startswith("TX"):
            res = eng.trace_forward(seed_txn=args.seed, max_depth=args.depth,
                                    window_hours=args.window, policy=args.policy)
        else:
            res = eng.trace_forward(seed_account=args.seed, max_depth=args.depth,
                                    window_hours=args.window, policy=args.policy)
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    d = res.as_dict()
    if args.json:
        print(json.dumps(d, indent=2))
        return 0

    print(f"\nTRACE {d['trace_id']}  {d['direction']}  policy={d['policy']}")
    print(f"seed: {d['seed']['type']} {d['seed']['id']}")
    sm = d["summary"]
    print(f"\n  accounts touched     {sm['accounts_touched']}")
    print(f"  hops                 {sm['hops']}")
    print(f"  seed amount          {_rs(sm['seed_amount_paise'])}")
    print(f"  traced to rest       {_rs(sm['total_traced_paise'])} "
          f"({sm['traced_fraction']:.0%})")
    if sm["median_retention_seconds"] is not None:
        print(f"  median hop retention {sm['median_retention_seconds'] / 60:.1f} min")
    print(f"  terminal cash-out    {sm['terminal_cashout_fraction']:.0%}")
    print(f"  terminal reasons     {sm['terminal_reasons']}")

    print("\n  FLOW")
    for e in d["edges"][:args.limit]:
        print(f"    {e['from']:<12} -> {e['to']:<12} {_rs(e['carried_paise']):>16}  "
              f"{e['ts']}  {e['channel']}")
    if len(d["edges"]) > args.limit:
        print(f"    ... {len(d['edges']) - args.limit} more hops")

    c = d["completeness"]
    print(f"\n  completeness: branches_truncated={c['branches_truncated']} "
          f"hubs_suppressed={c['hubs_suppressed']} complete={c['complete']}")
    return 0


def cmd_network(args) -> int:
    """Cross-modal expansion: money -> shared infrastructure -> money."""
    s = _store(args)
    fg = FraudGraph.from_store(s)
    nb = fg.cross_modal_neighbourhood(
        args.account, money_hops=args.money_hops, then_money_hops=1
    )
    priorities = {
        r["subject_id"]: r["priority_score"]
        for r in s.query(
            """SELECT subject_id, MAX(priority_score) AS priority_score
               FROM risk_scores WHERE subject_type='account' GROUP BY subject_id"""
        )
    }
    by_via: dict[str, list[str]] = {}
    for acct, meta in nb.items():
        by_via.setdefault(meta["via"], []).append(acct)

    print(f"\nNETWORK around {args.account}")
    for via in ("MONEY", "INFRASTRUCTURE", "INFRASTRUCTURE_THEN_MONEY"):
        members = by_via.get(via, [])
        # rank by priority: the reach of a money traversal is broad by nature,
        # so an alphabetical listing buries whatever is worth looking at
        members.sort(key=lambda a: -(priorities.get(a) or -1))
        print(f"\n  {via}: {len(members)} (top {min(args.limit, len(members))} by priority)")
        for acct in members[:args.limit]:
            pri = priorities.get(acct)
            links = nb[acct].get("links", [])
            extra = f"  via {','.join(links[:3])}" if links else ""
            print(f"    {acct:<12} priority={pri if pri is not None else '-':>4}{extra}")
    print("\n  Accounts reached only through shared infrastructure are the "
          "discovery\n  the financial graph structurally cannot make.")
    return 0


def cmd_evaluate(args) -> int:
    """Measure the ranked queue against ground truth."""
    from .evaluate import Evaluator, format_report

    s = _store(args)
    ev = Evaluator(s)
    try:
        result = ev.run()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result.as_dict(), indent=2))
        return 0
    print(format_report(result, ev.baseline_random()))
    return 0


def cmd_load_intel(args) -> int:
    """Load authorised access logs and IP intelligence."""
    from .ingest.rbl import RblLoader

    src = Path(args.source)
    if not src.exists():
        print(f"no such directory: {src}", file=sys.stderr)
        return 2
    s = _store(args)
    s.init_schema()
    res = RblLoader(s).load_directory(src)
    print(f"loaded from {src}")
    print(json.dumps(res.as_dict(), indent=2))
    for e in res.evidence_ids:
        print(f"  evidence: {e}")
    return 0


def cmd_intel(args) -> int:
    """Digital-origin analysis over session telemetry."""
    from .analytics.intel import DigitalIntelAnalyser

    s = _store(args)
    an = DigitalIntelAnalyser(s, home_country=args.home_country)
    results = an.analyse()
    if not results:
        print("no session telemetry; run `load-intel` first")
        return 0

    for acct, x in sorted(results.items(), key=lambda kv: -kv[1].distinct_ips):
        d = x.as_dict()
        print("=" * 78)
        print(f"ACCOUNT {acct}")
        print(f"  sessions {d['sessions']}   addresses {d['distinct_ips']}   "
              f"devices {d['distinct_devices']}   ASNs {d['distinct_asns']}")
        print(f"  window   {d['first_seen']} -> {d['last_seen']} "
              f"({d['span_days']} days, churn {d['ip_churn_per_day']}/day)")
        print(f"  geography {d['countries']}")
        print(f"  networks  {d['network_types']}")
        print("\n  OBSERVATIONS")
        for o in d["observations"]:
            print(f"    - {o}")

    pools = an.proxy_pools()
    if pools:
        print("=" * 78)
        print("CONTIGUOUS ADDRESS BLOCKS IN USE")
        print("  Sequential addresses inside one prefix indicate pool rotation;")
        print("  a user moving between networks does not produce consecutive addresses.\n")
        for p in pools:
            print(f"  {p['prefix']:<20} {p['addresses_used']:>3} addresses  "
                  f"range .{p['octet_range']:<10} density {p['density']:.2f}")
            print(f"      {p['asn'] or '-'} / {(p['isp'] or '-')[:40]}  "
                  f"[{p['country'] or '-'}]")

    print("\n  These are observations computed from recorded telemetry, not")
    print("  findings about any person. Intelligence-list membership is a")
    print("  Tier-2 signal requiring corroboration.")
    return 0


def cmd_serve(args) -> int:
    """Run the investigator workbench."""
    try:
        import uvicorn
    except ImportError:
        print("uvicorn is required: pip install fastapi uvicorn", file=sys.stderr)
        return 2
    from .api import server

    s = _store(args)
    s.init_schema()
    server.configure(str(Path(args.db).resolve()))
    print(f"database : {Path(args.db).resolve()}")
    print(f"workbench: http://{args.host}:{args.port}")
    print(json.dumps(s.summary(), indent=2))
    s.close()
    uvicorn.run(server.app, host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_status(args) -> int:
    s = _store(args)
    print(json.dumps(s.summary(), indent=2))
    return 0


# --------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="fig", description="Fraud Intelligence Graph"
    )
    p.add_argument("--db", default=str(SETTINGS.db_path), help="database path")
    sub = p.add_subparsers(dest="command", required=True)

    q = sub.add_parser("init", help="create the database schema")
    q.add_argument("--force", action="store_true", help="drop and recreate")
    q.set_defaults(func=cmd_init)

    q = sub.add_parser("generate", help="generate a synthetic evaluation dataset")
    q.add_argument("--seed", type=int, default=20260819)
    q.add_argument("--accounts", type=int, default=5000)
    q.add_argument("--days", type=int, default=30)
    q.add_argument("--out")
    q.set_defaults(func=cmd_generate)

    q = sub.add_parser("ingest", help="load a dataset into the store")
    q.add_argument("--source")
    q.set_defaults(func=cmd_ingest)

    q = sub.add_parser("analyse", help="profile, detect, apply rules, fuse risk")
    q.add_argument("--window", default="24h", choices=["24h", "7d", "30d"])
    q.add_argument("--as-of-mode", dest="as_of_mode", default="PEAK",
                   choices=["PEAK", "ACTIVITY", "GLOBAL"])
    q.add_argument("--ip-window", dest="ip_window", type=int, default=60,
                   help="look-back window in minutes for IP-origin features")
    q.set_defaults(func=cmd_analyse)

    q = sub.add_parser("queue", help="ranked investigation queue")
    q.add_argument("--limit", type=int, default=25)
    q.set_defaults(func=cmd_queue)

    q = sub.add_parser("explain", help="why an account is prioritised")
    q.add_argument("account")
    q.add_argument("--window", default="24h")
    q.set_defaults(func=cmd_explain)

    q = sub.add_parser("trace", help="trace money flow")
    q.add_argument("seed", help="transaction id (TX...) or account id")
    q.add_argument("--depth", type=int, default=4)
    q.add_argument("--window", type=int, default=24, help="hours")
    q.add_argument("--policy", default="FIFO", choices=["FIFO", "PRORATA", "MAXIMAL"])
    q.add_argument("--backward", action="store_true")
    q.add_argument("--limit", type=int, default=25)
    q.add_argument("--json", action="store_true")
    q.set_defaults(func=cmd_trace)

    q = sub.add_parser("network", help="cross-modal network expansion")
    q.add_argument("account")
    q.add_argument("--money-hops", dest="money_hops", type=int, default=2)
    q.add_argument("--limit", type=int, default=15)
    q.set_defaults(func=cmd_network)

    q = sub.add_parser("evaluate", help="measure the queue against ground truth")
    q.add_argument("--json", action="store_true")
    q.set_defaults(func=cmd_evaluate)

    q = sub.add_parser("load-intel",
                       help="load authorised access logs and IP intelligence")
    q.add_argument("source", help="directory containing the log and enrichment files")
    q.set_defaults(func=cmd_load_intel)

    q = sub.add_parser("intel", help="digital-origin analysis over session telemetry")
    q.add_argument("--home-country", dest="home_country", default="India")
    q.set_defaults(func=cmd_intel)

    q = sub.add_parser("serve", help="run the investigator workbench")
    q.add_argument("--host", default="127.0.0.1")
    q.add_argument("--port", type=int, default=8000)
    q.set_defaults(func=cmd_serve)

    q = sub.add_parser("status", help="row counts")
    q.set_defaults(func=cmd_status)
    return p


def main(argv: list[str] | None = None) -> int:
    SETTINGS.ensure_dirs()
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
