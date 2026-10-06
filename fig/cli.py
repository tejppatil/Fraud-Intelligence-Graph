"""Command-line pipeline for the Fraud Intelligence Graph."""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .analytics.profile import load_profiles
from .analytics.trace import MoneyTrailEngine
from .config import SETTINGS
from .db.store import Store, epoch_to_iso
from .generate import Generator, GeneratorConfig
from .graph import FraudGraph
from .ingest import Ingestor
from .ip_intelligence import IpIntelligenceCache, compute_ip_features, score_ip_risk
from .pipeline import run_analysis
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


def _resolve_start_date(raw: str | None) -> str | None:
    """Accept an ISO date, or `today-N` meaning N days before today (UTC)."""
    if not raw:
        return None
    raw = raw.strip()
    if raw.lower().startswith("today"):
        offset = 0
        rest = raw[5:].strip()
        if rest:
            offset = int(rest.replace(" ", ""))
        day = datetime.now(timezone.utc).date() + timedelta(days=offset)
        return day.isoformat()
    return raw


def cmd_generate(args) -> int:
    start_date = _resolve_start_date(args.start_date)
    cfg = GeneratorConfig(
        seed=args.seed,
        n_accounts=args.accounts,
        n_days=args.days,
        payer_model=args.payer_model,
        profile=args.profile,
        **({"start_date": start_date} if start_date else {}),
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

    res = run_analysis(
        s,
        window=args.window,
        as_of_mode=args.as_of_mode,
        ip_window=args.ip_window,
        use_model=args.with_model,
        on_progress=print,
    )

    print(f"  scored {res.scored} accounts; alerts raised: {res.alerts}")
    for band in ("CRITICAL", "HIGH", "ELEVATED", "MODERATE", "LOW"):
        if res.bands.get(band):
            print(f"    {band:<9} {res.bands[band]}")
    print(f"total {res.seconds:.1f}s")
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

    if getattr(args, "deep", False):
        from .baselines import BaselineSuite, format_baselines
        from .evaluate_depth import (
            TraversalEvaluator, band_analysis, format_bands, format_prevalence,
            format_traversal, prevalence_sensitivity,
        )

        train = Store(args.train) if args.train else None
        print()
        print(format_baselines(BaselineSuite(s, train).run()))
        if train is not None:
            train.close()

        print()
        print(format_traversal(TraversalEvaluator(s).run(k=args.k)))

        print()
        n_all = s.scalar("SELECT COUNT(*) FROM accounts") or 1
        print(format_prevalence(prevalence_sensitivity(
            result.precision_at, result.recall_at, n_all, result.n_positive)))

        print()
        print(format_bands(band_analysis(s)))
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


def cmd_evaluate_txn(args) -> int:
    """Score the authorisation layer's decisions against ground truth.

    Separate from `evaluate` because it answers a different question. `evaluate`
    asks how well the platform *ranks accounts*; this asks whether its
    *payment decisions* were right -- the claim the whole authorisation design
    rests on, and the one nothing measured until now.
    """
    from .evaluate_txn import evaluate_transactions, format_report

    dataset = Path(args.dataset)
    if not dataset.exists():
        print(f"no dataset at {dataset}; pass --dataset", file=sys.stderr)
        return 2
    work = Path(args.work or (Path(args.db).parent / "txneval"))
    work.mkdir(parents=True, exist_ok=True)
    ev = evaluate_transactions(
        dataset=dataset, full_db=Path(args.db), work_dir=work,
        cut_fraction=args.cut, limit=args.limit, on_progress=print,
    )
    print()
    print(format_report(ev))
    if args.json:
        import json as _json
        out = work / "transaction_evaluation.json"
        out.write_text(_json.dumps(ev.as_dict(), indent=2), encoding="utf-8")
        print()
        print(f"written: {out}")
    return 0


def cmd_app_login(args) -> int:
    """Issue a FigPay login for an existing account, or list issued logins.

    The PIN is printed once and never again: it is stored only as a salted
    hash, so there is nothing to look it up from afterwards. Re-issue to
    replace it.
    """
    from .api.app_logins import IssueError, issue_login, list_logins

    s = _store(args)
    s.init_schema()
    if args.action == "list":
        rows = list_logins(s)
        if not rows:
            print("no issued logins yet")
            return 0
        print(f"{'account':<14} {'phone':<12} {'issued at':<22} {'by':<16} state")
        for r in rows:
            print(f"{r['account_id']:<14} {r['phone']:<12} {r['issued_at']:<22} "
                  f"{r['issued_by']:<16} {'active' if r['active'] else 'revoked'}")
        return 0
    if not args.account:
        print("app-login issue needs an account id", file=sys.stderr)
        return 2
    try:
        made = issue_login(s, args.account, "cli", phone=args.phone,
                           reissue=args.reissue)
    except IssueError as exc:
        print(exc.detail, file=sys.stderr)
        return 2
    print(f"FigPay login for {made['account_id']} ({made['vpa']})")
    print(f"  phone  {made['phone']}")
    print(f"  PIN    {made['pin']}    <- shown once; not stored")
    return 0


def cmd_investigator(args) -> int:
    """Create a workbench account, or list the ones that exist.

    The workbench requires a signed-in investigator, and this is how the first
    one comes into being. The password is read from a prompt rather than taken
    as an argument: an argument is in the shell history, in the process list
    and in whatever terminal recording is running, and none of those forget.
    """
    from getpass import getpass
    from .api import investigators

    s = _store(args)
    s.init_schema()
    if args.action == "list":
        rows = s.query(
            "SELECT username, display_name, role, status, last_login_epoch "
            "FROM investigators ORDER BY username"
        )
        if not rows:
            print("no workbench accounts yet -- create one with:")
            print("  python -m fig.cli investigator add --username <name>")
            return 0
        print(f"{'username':<16} {'name':<24} {'role':<14} {'status':<10} last sign-in")
        for r in rows:
            seen = epoch_to_iso(r["last_login_epoch"]) if r["last_login_epoch"] else "never"
            print(f"{r['username']:<16} {r['display_name']:<24} "
                  f"{r['role']:<14} {r['status']:<10} {seen}")
        return 0

    password = args.password or getpass("password: ")
    if not args.password:
        if getpass("confirm : ") != password:
            print("passwords do not match", file=sys.stderr)
            return 2
    try:
        made = investigators.create_investigator(
            s, args.username, args.name or args.username, password, args.role,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(f"created {made['username']} ({made['role']}) as {made['investigator_id']}")
    return 0


def cmd_latency(args) -> int:
    """The measured cost of deciding, read back out of the decision record."""
    from .risk.decision import latency_report

    s = _store(args)
    report = latency_report(s)
    overall = report["overall"]
    if not overall["count"]:
        print("no decisions recorded yet -- run some payments through the app "
              "or `python scripts/demo_scenarios.py --scenario all`")
        return 0
    print(f"policy {report['policy_version']}  budget {report['budget_ms']} ms")
    print(f"{'arm':<14} {'n':>7} {'p50':>7} {'p95':>7} {'p99':>7} {'max':>7}")
    rows = [("overall", overall)] + sorted(report["by_outcome"].items())
    for name, v in rows:
        print(f"{name:<14} {v['count']:>7} {v['p50_ms']:>6}ms {v['p95_ms']:>6}ms "
              f"{v['p99_ms']:>6}ms {v['max_ms']:>6}ms")
    print()
    print(f"over budget      : {report['over_budget']} "
          f"({report['over_budget_share'] * 100:.2f}%)")
    print(f"decided degraded : {report['decided_while_degraded']}")
    print(f"basis            : {report['basis']}")
    return 0


def cmd_demo_reset(args) -> int:
    """Clear the payment app's state so a scenario can be performed again.

    Removes only what the app itself created. The schema, the generated
    population, its ground truth and the workbench accounts survive, and so does
    the audit trail -- which is append-only and could not be removed even if
    this wanted to.
    """
    from .demo import format_reset, preview, reset

    s = _store(args)
    if args.dry_run:
        counts = preview(s)
        if not counts:
            print("nothing to remove; the database holds no payment-app state")
            return 0
        print("a reset would remove:")
        for table, n in sorted(counts.items(), key=lambda kv: -kv[1]):
            print(f"  {n:>6,}  {table}")
        print(f"  {sum(counts.values()):>6,}  rows in total")
        return 0
    print(format_reset(reset(s)))
    return 0


def cmd_status(args) -> int:
    s = _store(args)
    summary = s.summary()
    # How close this database is to the size one projection may hold. Cheap to
    # compute from row counts, and the number a reader wants before starting a
    # run that will take forty seconds and then fail.
    limits = SETTINGS.projection.env_overridden()
    summary["projection_limits"] = {
        "transactions": summary.get("transactions", 0),
        "max_edges": limits.max_edges,
        "sessions": summary.get("sessions", 0),
        "max_telemetry_rows": limits.max_telemetry_rows,
        "accounts": summary.get("accounts", 0),
        "max_accounts": limits.max_accounts,
    }
    print(json.dumps(summary, indent=2))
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
    # The seeded population's history has to end where live activity begins,
    # or every 24-hour window a live assessment reads is empty. `--start-date
    # today-N` places the last generated day at the present, so the payee-side
    # and velocity signals see a populated recent past.
    q.add_argument("--payer-model", default="circles",
                   choices=["circles", "uniform"],
                   help="'uniform' reproduces the original generator defect and "
                        "exists only to keep the published baseline reproducible")
    q.add_argument("--profile", default="standard",
                   choices=["standard", "hard"],
                   help="'hard' uses the held-out topology, L4, and adversarial "
                        "parameters the rules were not written against")
    q.add_argument("--start-date", dest="start_date",
                   help="ISO date of day one, or 'today-N' for N days ago")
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
    # Off by default on purpose. The classifier reaches a held-out PR-AUC of
    # 1.0 on this synthetic population, which says the population is separable
    # rather than that the model is good; including it by default would make
    # every score look excellent for the wrong reason. See fig/ml/audit.py.
    q.add_argument("--with-model", dest="with_model", action="store_true",
                   help="include the trained classifier as a fusion component")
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
    q.add_argument("--deep", action="store_true",
                   help="also run baselines, traversal, prevalence and bands")
    q.add_argument("--train", help="tuning database, for the out-of-sample "
                                   "baseline arms")
    q.add_argument("--k", type=int, default=250,
                   help="queue depth the traversal seeds are taken from")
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
    # 0.0.0.0 binds every interface, which is what lets a phone on the same
    # network reach the API. It stays opt-in: the default is loopback.
    q.add_argument("--host", default="127.0.0.1")
    q.add_argument("--port", type=int, default=8642)
    q.set_defaults(func=cmd_serve)

    q = sub.add_parser("evaluate-txn",
                       help="score the authorisation decisions against truth")
    q.add_argument("--dataset", required=True,
                   help="the generated source directory the database was built from")
    q.add_argument("--work", help="where to build the point-in-time history")
    q.add_argument("--cut", type=float, default=0.5,
                   help="fraction of the window kept as history (default 0.5)")
    q.add_argument("--limit", type=int, help="stop after this many replays")
    q.add_argument("--json", action="store_true", help="also write a JSON report")
    q.set_defaults(func=cmd_evaluate_txn)

    q = sub.add_parser("investigator", help="workbench accounts")
    q.add_argument("action", choices=["add", "list"])
    q.add_argument("--username")
    q.add_argument("--name", help="display name shown in the audit trail")
    q.add_argument("--role", default="INVESTIGATOR",
                   choices=["INVESTIGATOR", "SUPERVISOR"])
    # Present for scripted setup only. Prefer the prompt: an argument is in the
    # shell history and the process list.
    q.add_argument("--password", help=argparse.SUPPRESS)
    q.set_defaults(func=cmd_investigator)

    q = sub.add_parser("app-login",
                       help="FigPay logins for accounts that already exist")
    q.add_argument("action", choices=["issue", "list"])
    q.add_argument("account", nargs="?", help="account id, for issue")
    q.add_argument("--phone", help="ten-digit number to issue it under")
    q.add_argument("--reissue", action="store_true",
                   help="replace the PIN of an existing issued login")
    q.set_defaults(func=cmd_app_login)

    q = sub.add_parser("latency", help="measured decision latency")
    q.set_defaults(func=cmd_latency)

    q = sub.add_parser("demo-reset",
                       help="clear the payment app's state, keeping everything else")
    q.add_argument("--dry-run", action="store_true",
                   help="report what would be removed and change nothing")
    q.set_defaults(func=cmd_demo_reset)

    q = sub.add_parser("status", help="row counts")
    q.set_defaults(func=cmd_status)
    return p


def main(argv: list[str] | None = None) -> int:
    SETTINGS.ensure_dirs()
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
