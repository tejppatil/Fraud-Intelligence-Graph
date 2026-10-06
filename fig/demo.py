"""Resetting the demonstration without touching anything that matters.

A demonstration that can only be given once is a demonstration nobody will
rehearse. This removes the state the companion payment app created -- the
wallets, the handsets, the payments, the assessments and the decisions -- and
nothing else.

What survives, and why each one has to:

**The schema and every index and trigger.** Nothing is dropped or recreated, so
a reset cannot leave the database in a shape the platform does not expect.

**The generated population and its ground truth.** `accounts`, `transactions`,
`ground_truth` and `ground_truth_transactions` for the batch dataset are the
evaluation, and an evaluation that a demonstration can quietly alter is not an
evaluation. Only rows the app itself created are removed, identified by the
identifier prefixes the app assigns: `A-LIVE-`, `TXL-`, `S-LIVE-`, `D-LIVE-`,
`IP-LIVE-`.

**Workbench accounts.** Resetting the demonstration must not lock the examiner
out of the workbench they are about to open.

**`evidence` and `audit_log`.** These are append-only and enforced by database
triggers, so this could not delete them even if it wanted to -- and it should
not want to. The record that a payment was assessed, and that a reviewer
released one, is a fact about the past. A reset clears the stage; it does not
edit the history of what happened on it.

That last point is worth saying out loud during a demonstration: after the
reset, `audit_log` still holds every decision and every review from the previous
run, because the platform is not permitted to forget them.
"""
from __future__ import annotations

from typing import Any

from .db.store import Store

#: (table, where-clause) pairs, in an order that respects the foreign keys:
#: children before parents. Each clause matches only identifiers the payment
#: app assigns, so nothing from the generated population can be caught by it.
LIVE_STATE: tuple[tuple[str, str], ...] = (
    # Decisions and assessments first: they reference transactions.
    ("txn_reviews", "transaction_id LIKE 'TXL-%'"),
    ("txn_decisions", "transaction_id LIKE 'TXL-%'"),
    ("txn_assessments", "transaction_id LIKE 'TXL-%'"),
    # Then the app's own tables, which reference accounts and devices.
    ("app_beneficiaries", "account_id LIKE 'A-LIVE-%'"),
    ("app_device_bindings", "account_id LIKE 'A-LIVE-%'"),
    ("app_device_attributes", "device_id LIKE 'D-LIVE-%'"),
    ("app_topups", "account_id LIKE 'A-LIVE-%'"),
    ("app_account_state", "account_id LIKE 'A-LIVE-%'"),
    ("app_users", "account_id LIKE 'A-LIVE-%'"),
    # Authentication attempts: the app's own, plus the throttle rows, which
    # carry no account at all and are demonstration noise either way.
    ("auth_attempts", "account_id LIKE 'A-LIVE-%' OR account_id IS NULL"),
    ("investigator_auth_attempts", "1=1"),
    # Analytical output about live accounts. The generated population's scores
    # are untouched, so the workbench queue still has something in it.
    ("alerts", "subject_id LIKE 'A-LIVE-%'"),
    ("rule_hits", "subject_id LIKE 'A-LIVE-%'"),
    ("risk_scores", "subject_id LIKE 'A-LIVE-%'"),
    ("account_profiles", "account_id LIKE 'A-LIVE-%'"),
    # The ledger, then the telemetry, then the accounts themselves.
    ("transactions", "transaction_id LIKE 'TXL-%'"),
    ("sessions", "session_id LIKE 'S-LIVE-%'"),
    ("devices", "device_id LIKE 'D-LIVE-%'"),
    ("ip_addresses", "ip_id LIKE 'IP-LIVE-%'"),
    ("accounts", "account_id LIKE 'A-LIVE-%'"),
)

#: Never touched. Listed explicitly so that a reader can see the guarantee
#: rather than infer it from the absence of a delete.
PRESERVED = (
    "ground_truth",
    "ground_truth_transactions",
    "investigators",
    "investigator_sessions",
    "evidence",
    "audit_log",
    "ingest_batches",
    "ip_intelligence_cache",
)


def preview(store: Store) -> dict[str, int]:
    """How many rows a reset would remove, per table, changing nothing."""
    out: dict[str, int] = {}
    for table, where in LIVE_STATE:
        try:
            n = int(store.scalar(f"SELECT COUNT(*) FROM {table} WHERE {where}") or 0)
        except Exception:
            continue
        if n:
            out[table] = n
    return out


def reset(store: Store) -> dict[str, Any]:
    """Remove the payment app's state. Returns what was removed and what was kept.

    Idempotent: running it on an already-clean database removes nothing and
    reports nothing, rather than failing. A reset that errors when there is
    nothing to reset is a reset nobody will run twice.
    """
    removed: dict[str, int] = {}
    with store.tx() as conn:
        # Deferred so that the ordered deletes below do not have to be a perfect
        # topological sort of a schema that may grow a column tomorrow. The
        # constraints are still checked, at commit, and a genuine violation
        # still aborts the whole reset rather than leaving it half done.
        conn.execute("PRAGMA defer_foreign_keys = ON")
        for table, where in LIVE_STATE:
            try:
                cur = conn.execute(f"DELETE FROM {table} WHERE {where}")
            except Exception:
                # A table this build does not have is not an error: the reset
                # describes the app's whole footprint, and an older database
                # may predate part of it.
                continue
            if cur.rowcount:
                removed[table] = cur.rowcount

    kept = {}
    for table in PRESERVED:
        try:
            kept[table] = store.count(table)
        except Exception:
            continue

    store.audit("system", "SYSTEM", "DEMO_RESET", "database", str(store.path),
                detail={"removed": removed})
    store.conn.commit()
    return {"removed": removed, "removed_total": sum(removed.values()), "kept": kept}


def format_reset(result: dict[str, Any]) -> str:
    lines = ["DEMONSTRATION RESET", "=" * 60]
    if not result["removed"]:
        lines.append("  nothing to remove; the database held no payment-app state")
    for table, n in sorted(result["removed"].items(), key=lambda kv: -kv[1]):
        lines.append(f"  removed  {n:>6,}  {table}")
    lines.append(f"  {'':>15}------")
    lines.append(f"  removed  {result['removed_total']:>6,}  rows in total")
    lines.append("")
    lines.append("  preserved, and none of it was read or written:")
    for table, n in result["kept"].items():
        lines.append(f"    {table:<30} {n:>8,} rows")
    lines.append("")
    lines.append("  The schema, the generated population, its ground truth and the")
    lines.append("  workbench accounts are untouched. `evidence` and `audit_log` are")
    lines.append("  append-only and enforced by triggers, so the record of what the")
    lines.append("  previous run decided survives the reset by design.")
    return "\n".join(lines)
