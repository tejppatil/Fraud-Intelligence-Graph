"use client";

import { Suspense, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { useTrace } from "@/lib/api";
import { duration, percent, rupees, shortTime } from "@/lib/format";
import {
  AccountLink,
  Card,
  CompletenessNote,
  Empty,
  ErrorState,
  Loading,
  Notice,
  Stat,
  inputCls,
} from "@/components/ui";

/** The URL is the single source of truth for a trace.
 *
 * Trace parameters are not incidental UI state: a trace is only meaningful
 * alongside the attribution policy, depth and window that produced it, so the
 * whole specification lives in the address and a link reproduces the result
 * exactly. Form fields are local drafts until submitted.
 */
function TraceInner() {
  const router = useRouter();
  const params = useSearchParams();

  const seed = params.get("seed") ?? "";
  const depth = Number(params.get("depth") ?? 4);
  const win = Number(params.get("window") ?? 24);
  const policy = params.get("policy") ?? "FIFO";
  const direction = params.get("direction") ?? "forward";

  const [draft, setDraft] = useState({ seed, depth, win, policy, direction });

  const { data, error, isLoading } = useTrace(
    seed ? { seed, depth, window: win, policy, direction } : null,
  );

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!draft.seed.trim()) return;
    router.push(
      `/trace?${new URLSearchParams({
        seed: draft.seed.trim(),
        depth: String(draft.depth),
        window: String(draft.win),
        policy: draft.policy,
        direction: draft.direction,
      })}`,
    );
  };

  return (
    <div className="space-y-4">
      <form className="flex flex-wrap items-center gap-2" onSubmit={submit}>
        <input
          className={`${inputCls} w-56`}
          placeholder="TX00166753 or A-004001"
          value={draft.seed}
          onChange={(e) => setDraft({ ...draft, seed: e.target.value })}
        />
        <select
          className={inputCls}
          value={draft.direction}
          onChange={(e) => setDraft({ ...draft, direction: e.target.value })}
        >
          <option value="forward">forward</option>
          <option value="backward">backward</option>
        </select>
        <select
          className={inputCls}
          value={draft.policy}
          onChange={(e) => setDraft({ ...draft, policy: e.target.value })}
          title="fund attribution policy"
        >
          <option>FIFO</option>
          <option>PRORATA</option>
          <option>MAXIMAL</option>
        </select>
        <label className="flex items-center gap-1.5 text-xs text-[var(--color-muted)]">
          depth
          <input
            type="number"
            min={1}
            max={6}
            className={`${inputCls} w-16`}
            value={draft.depth}
            onChange={(e) =>
              setDraft({ ...draft, depth: Number(e.target.value) })
            }
          />
        </label>
        <label className="flex items-center gap-1.5 text-xs text-[var(--color-muted)]">
          window h
          <input
            type="number"
            min={1}
            max={720}
            className={`${inputCls} w-20`}
            value={draft.win}
            onChange={(e) => setDraft({ ...draft, win: Number(e.target.value) })}
          />
        </label>
        <button
          type="submit"
          className="cursor-pointer rounded-md bg-[var(--color-accent)] px-3.5 py-1.5 text-sm font-semibold text-[#04121f] hover:brightness-110"
        >
          Trace
        </button>
      </form>

      {!seed && <Empty>Trace a transaction or an account.</Empty>}
      {error && <ErrorState error={error} />}
      {seed && isLoading && <Loading what="Tracing" />}

      {data && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Stat
              value={data.data.summary.accounts_touched}
              label="accounts touched"
            />
            <Stat value={data.data.summary.hops} label="hops" />
            <Stat
              value={rupees(data.data.summary.seed_amount_paise)}
              label="seed amount"
            />
            <Stat
              value={duration(data.data.summary.median_retention_seconds)}
              label="median hop retention"
            />
          </div>

          <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
            <Card title="Flow">
              {data.data.edges.length ? (
                <ol className="divide-y divide-[var(--color-line)]/50">
                  {data.data.edges.map((e) => (
                    <li
                      key={e.txn_id}
                      className="grid grid-cols-[1fr_auto_1fr] items-center gap-3 py-2 text-[13px] sm:grid-cols-[130px_28px_130px_1fr]"
                    >
                      <AccountLink id={e.from} />
                      <span className="text-center text-[var(--color-money)]">
                        →
                      </span>
                      <AccountLink id={e.to} />
                      <span className="text-[var(--color-dim)]">
                        <b className="font-mono text-[var(--color-ink)]">
                          {rupees(e.carried_paise)}
                        </b>{" "}
                        <span className="font-mono text-xs">
                          {shortTime(e.ts)}
                        </span>{" "}
                        <span className="rounded bg-[var(--color-panel2)] px-1.5 text-xs">
                          {e.channel}
                        </span>
                      </span>
                    </li>
                  ))}
                </ol>
              ) : (
                <Empty>No onward flow within these bounds.</Empty>
              )}
            </Card>

            <Card title="Result">
              <table className="w-full border-collapse text-[13px]">
                <tbody>
                  <Row
                    k="attribution policy"
                    v={data.data.policy}
                    hint="Commingled funds have no single correct attribution; the policy is part of the result."
                  />
                  <Row k="direction" v={data.data.direction} />
                  <Row
                    k="traced to rest"
                    v={`${rupees(data.data.summary.total_traced_paise)} (${percent(
                      data.data.summary.traced_fraction,
                    )})`}
                  />
                  <Row
                    k="terminal cash-out"
                    v={percent(data.data.summary.terminal_cashout_fraction)}
                  />
                  <Row
                    k="why branches ended"
                    v={Object.entries(data.data.summary.terminal_reasons)
                      .map(([r, n]) => `${r}×${n}`)
                      .join(", ")}
                  />
                </tbody>
              </table>
              <CompletenessNote c={data.completeness} />
              <Notice tone="info">
                A trace without a stated attribution policy is meaningless. This
                one used <b>{data.data.policy}</b>.
              </Notice>
            </Card>
          </div>
        </>
      )}
    </div>
  );
}

function Row({ k, v, hint }: { k: string; v: string; hint?: string }) {
  return (
    <tr className="border-b border-[var(--color-line)]/40">
      <td className="px-1 py-1.5 align-top text-[var(--color-muted)]">
        {k}
        {hint && (
          <span className="block text-[11px] text-[var(--color-dim)]">
            {hint}
          </span>
        )}
      </td>
      <td className="px-1 py-1.5 text-right font-mono">{v}</td>
    </tr>
  );
}

export default function TracePage() {
  return (
    <Suspense fallback={<Loading />}>
      <TraceInner />
    </Suspense>
  );
}
