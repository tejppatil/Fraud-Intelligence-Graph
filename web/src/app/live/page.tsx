"use client";

import Link from "next/link";
import { useState } from "react";
import { useLiveFeed } from "@/lib/api";
import { ACTION_META, ACTION_ORDER, rupees, shortTime } from "@/lib/format";
import {
  ActionTag,
  Button,
  Card,
  Disclaimer,
  Empty,
  ErrorState,
  Loading,
  Notice,
  PriorityNumber,
  Stat,
} from "@/components/ui";
import type { Action } from "@/lib/types";

/** Payments as they arrive from the companion app, each with the assessment
 *  produced at the moment it was submitted.
 *
 *  The feed polls rather than streams. A websocket would be the obvious
 *  choice and is the wrong one here: the assessment is written synchronously
 *  before the payment response returns, so there is no event to push that a
 *  two-second poll does not already catch, and a poll degrades to a stale
 *  screen rather than to a silent one when the backend restarts. */
export default function LivePage() {
  const [action, setAction] = useState<Action | "">("");
  const [paused, setPaused] = useState(false);
  const { data, error, isLoading } = useLiveFeed({
    limit: 60,
    action: action || undefined,
    paused,
  });

  if (error)
    return (
      <ErrorState
        error={error}
        hint={
          <>
            Is the API running? Start it with{" "}
            <code className="font-mono">
              python -m fig.cli --db data/live.db serve
            </code>
            .
          </>
        }
      />
    );
  if (isLoading && !data) return <Loading what="Loading the live feed" />;
  if (!data) return null;

  const counts = data.counts;
  const rescore = data.rescore;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[15px] font-semibold">Live payments</h1>
          <p className="mt-0.5 text-xs text-[var(--faint)]">
            Assessed at the moment of submission, from the session the payment
            was authorised in.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-xs text-[var(--faint)]">
            {paused ? (
              "paused"
            ) : (
              <span className="inline-flex items-center gap-1.5">
                <span
                  className="inline-block h-1.5 w-1.5 rounded-full bg-[var(--ok)]"
                  style={{ animation: "pulse 2s ease-in-out infinite" }}
                  aria-hidden
                />
                refreshing every 2s
              </span>
            )}
          </span>
          <Button onClick={() => setPaused((p) => !p)}>
            {paused ? "Resume" : "Pause"}
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 xl:grid-cols-5">
        <Stat label="Payments assessed" value={String(data.total)} />
        {/* Each tile is also the filter for its action. The count and the
            control are the same object, so there is no separate filter bar
            restating what the numbers already say. */}
        {ACTION_ORDER.map((a) => {
          const selected = action === a;
          return (
            <button
              key={a}
              onClick={() => setAction(selected ? "" : a)}
              aria-pressed={selected}
              className={`rounded-xl border p-5 text-left shadow-[var(--shadow)] transition-colors ${
                selected
                  ? "border-[var(--accent)] bg-[var(--accent-soft)]"
                  : "border-[var(--border)] bg-[var(--surface)] hover:border-[var(--faint)]"
              }`}
            >
              <span className="kpi-label flex items-center gap-1.5">
                <span aria-hidden style={{ color: ACTION_META[a].color }}>
                  {ACTION_META[a].mark}
                </span>
                {a}
              </span>
              <span
                className="kpi-value mt-1.5 block"
                style={{ color: ACTION_META[a].color }}
              >
                {counts[a] ?? 0}
              </span>
            </button>
          );
        })}
      </div>

      {rescore.running || rescore.pending > 0 ? (
        <Notice tone="info">
          {rescore.running
            ? "Account-level analysis is re-running over the whole population."
            : `${rescore.pending} payment(s) waiting for the next account-level pass.`}
          {rescore.last?.scored
            ? ` Last pass scored ${rescore.last.scored} accounts in ${rescore.last.seconds}s.`
            : null}
        </Notice>
      ) : null}

      <Card
        title={action ? `Payments assessed ${action}` : "All payments"}
        action={
          action ? (
            <button
              className="text-[11px] text-[var(--accent)] hover:underline"
              onClick={() => setAction("")}
            >
              clear filter
            </button>
          ) : undefined
        }
      >
        {data.rows.length === 0 ? (
          <Empty>
            No payments yet. Make one in the companion app, or run{" "}
            <code className="font-mono">
              python scripts/demo_scenarios.py --scenario all
            </code>
            .
          </Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[880px] text-left text-[13px]">
              <thead>
                <tr className="border-b border-[var(--border)]">
                  <th className="eyebrow py-2.5 pr-3 font-semibold">Time</th>
                  <th className="eyebrow py-2.5 pr-3 font-semibold">From</th>
                  <th className="eyebrow py-2.5 pr-3 font-semibold">To</th>
                  <th className="eyebrow py-2.5 pr-3 text-right font-semibold">
                    Amount
                  </th>
                  <th className="eyebrow py-2.5 pr-3 font-semibold">Action</th>
                  <th className="eyebrow py-2.5 pr-3 text-right font-semibold">
                    Priority
                  </th>
                  <th className="eyebrow py-2.5 pr-3 font-semibold">
                    Leading reason
                  </th>
                </tr>
              </thead>
              <tbody>
                {data.rows.map((r) => (
                  <tr
                    key={r.assessment_id}
                    className="border-b border-[var(--hair)] transition-colors hover:bg-[var(--sunken)]"
                  >
                    <td className="py-3 pr-3 whitespace-nowrap font-mono text-[12px] text-[var(--faint)]">
                      {shortTime(r.at)}
                      {r.origin === "SIMULATED" ? (
                        <span
                          className="ml-1.5 rounded border border-[var(--border)] px-1 text-[10px]"
                          title="The originating address was supplied by the demonstration header, not observed from the connection."
                        >
                          sim
                        </span>
                      ) : null}
                    </td>
                    <td className="py-3 pr-3 font-mono text-[12px]">
                      <Link
                        href={`/case/${r.src_account_id}`}
                        className="hover:text-[var(--accent)] hover:underline"
                      >
                        {r.src_account_id}
                      </Link>
                    </td>
                    <td className="py-3 pr-3 font-mono text-[12px]">
                      <Link
                        href={`/case/${r.dst_account_id}`}
                        className="hover:text-[var(--accent)] hover:underline"
                      >
                        {r.dst_account_id}
                      </Link>
                    </td>
                    <td className="tnum py-3 pr-3 text-right font-mono whitespace-nowrap">
                      {rupees(r.amount_paise)}
                    </td>
                    <td className="py-3 pr-3">
                      <Link href={`/transaction/${r.transaction_id}`}>
                        <ActionTag action={r.action} />
                      </Link>
                      {/* What happened to the money, beside what was advised.
                          The two use different vocabularies: an assessment at
                          97 recommends HOLD and the policy DECLINES, and a
                          reader shown only the advice looks for that payment
                          in the held queue -- where it correctly is not. */}
                      {r.decision && r.decision !== "AUTHORISED" ? (
                        <span
                          className="mt-1 block font-[family-name:var(--font-mono)] text-[10px] uppercase tracking-wide text-[var(--faint)]"
                          title="the binding decision, which is what happened to the money"
                        >
                          {r.decision === "DECLINED"
                            ? "declined · nothing moved"
                            : "held · funds reserved"}
                        </span>
                      ) : null}
                    </td>
                    <td className="py-3 pr-3 text-right">
                      <PriorityNumber value={r.priority} band={r.band} />
                    </td>
                    <td className="py-3 pr-3">
                      <Link
                        href={`/transaction/${r.transaction_id}`}
                        className="hover:text-[var(--accent)] hover:underline"
                      >
                        {r.top_factor ?? (
                          <span className="text-[var(--ok)]">
                            ✓ {r.checks_run} checks ran across{" "}
                            {r.components_evaluated} of {r.components_total}{" "}
                            components — nothing unusual
                          </span>
                        )}
                      </Link>
                      {r.factor_count > 1 ? (
                        <span className="ml-1.5 text-[var(--faint)]">
                          +{r.factor_count - 1} more
                        </span>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Disclaimer />
    </div>
  );
}
