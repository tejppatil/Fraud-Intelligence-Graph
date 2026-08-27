"use client";

import { useQueue, useSummary } from "@/lib/api";
import { BAND_META, BAND_ORDER, compact, rupees } from "@/lib/format";
import QueueTable from "@/components/QueueTable";
import { Bar, Card, ErrorState, Loading, Stat } from "@/components/ui";

export default function DashboardPage() {
  const summary = useSummary();
  const queue = useQueue({ limit: 8 });

  if (summary.error)
    return (
      <ErrorState
        error={summary.error}
        hint={
          <>
            Is the API running? Start it with{" "}
            <code className="font-mono">python -m fig.cli serve --port 8642</code>.
          </>
        }
      />
    );
  if (!summary.data) return <Loading what="Loading dashboard" />;

  const d = summary.data.data;
  const bandMax = Math.max(1, ...BAND_ORDER.map((b) => d.bands[b] ?? 0));
  const ruleMax = Math.max(1, ...d.top_rules.map((r) => r.fires));

  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat value={compact(d.counts.accounts)} label="Accounts" />
        <Stat value={compact(d.counts.transactions)} label="Transactions" />
        <Stat value={compact(d.counts.sessions)} label="Sessions" />
        <Stat
          value={compact(d.counts.risk_scores)}
          label="Accounts scored"
          tone="var(--color-accent)"
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Priority bands">
          <div className="space-y-1.5">
            {BAND_ORDER.map((b) => (
              <div
                key={b}
                className="grid grid-cols-[128px_1fr_56px] items-center gap-3"
              >
                <span
                  className={`inline-flex items-center gap-1.5 text-[11px] font-semibold ${BAND_META[b].text}`}
                >
                  <span aria-hidden>{BAND_META[b].mark}</span>
                  {b}
                </span>
                <Bar
                  value={d.bands[b] ?? 0}
                  max={bandMax}
                  color={BAND_META[b].color}
                />
                <span className="text-right font-mono text-sm">
                  {compact(d.bands[b] ?? 0)}
                </span>
              </div>
            ))}
          </div>
          <p className="mt-3 text-xs text-[var(--color-muted)]">
            Bands rank investigative attention. They are not verdicts, and the
            schema has no field in which to store one.
          </p>
        </Card>

        <Card title="Rules firing">
          {d.top_rules.length ? (
            <div className="space-y-1.5">
              {d.top_rules.map((r) => (
                <div
                  key={r.rule_id}
                  className="grid grid-cols-[100px_1fr_56px] items-center gap-3"
                >
                  <span className="font-mono text-xs">{r.rule_id}</span>
                  <Bar value={r.fires} max={ruleMax} />
                  <span className="text-right font-mono text-sm">
                    {compact(r.fires)}
                  </span>
                </div>
              ))}
              <p className="pt-2 text-xs text-[var(--color-dim)]">
                ruleset {d.ruleset_version ?? "n/a"} · counts exclude suppressed
                firings
              </p>
            </div>
          ) : (
            <p className="italic text-[var(--color-dim)]">
              No rule hits yet — run <code className="font-mono">analyse</code>.
            </p>
          )}
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
        <Card title="Top of queue">
          {queue.data ? (
            <QueueTable rows={queue.data.data} showTruth={d.has_ground_truth} />
          ) : (
            <Loading what="Loading queue" />
          )}
        </Card>

        <Card title="Exposure">
          <Stat
            value={rupees(d.flagged_inflow_paise)}
            label="inflow to accounts in HIGH or CRITICAL"
          />
          <p className="mt-3 text-xs text-[var(--color-muted)]">
            Total value received by accounts currently in the two top bands. It
            is a scope measure, not a loss estimate: no finding has been made
            about any of this value.
          </p>
        </Card>
      </div>
    </div>
  );
}
