"use client";

import { useEvaluation } from "@/lib/api";
import { BAND_META, percent } from "@/lib/format";
import { Bar, BandTag, Card, Empty, Loading, Notice, Stat } from "@/components/ui";
import type { Band } from "@/lib/types";

export default function EvaluationPage() {
  const { data, error, isLoading } = useEvaluation();

  if (error)
    return (
      <Empty>
        Evaluation needs ground truth and scores. Run{" "}
        <code className="font-mono">generate</code>,{" "}
        <code className="font-mono">ingest</code>,{" "}
        <code className="font-mono">analyse</code>.
      </Empty>
    );
  if (isLoading || !data) return <Loading what="Loading evaluation" />;

  const d = data.data;
  const ks = Object.keys(d.precision_at_k);
  const lastK = ks[ks.length - 1];

  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat value={d.pr_auc.toFixed(3)} label="PR-AUC" tone="var(--color-accent)" />
        <Stat value={percent(d.prevalence, 2)} label="prevalence" />
        <Stat value={d.positive_accounts} label="network members" />
        <Stat value={d.scored_accounts} label="scored accounts" />
      </div>

      <Card title="Ranked queue quality">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-[13px]">
            <thead>
              <tr className="text-[11px] uppercase tracking-wider text-[var(--color-muted)]">
                {["k", "precision", "random", "lift", "account recall", "network recall"].map(
                  (h) => (
                    <th
                      key={h}
                      className="border-b border-[var(--color-line)] px-2 py-2 text-left font-medium"
                    >
                      {h}
                    </th>
                  ),
                )}
              </tr>
            </thead>
            <tbody>
              {ks.map((k) => {
                const p = d.precision_at_k[k];
                const r = d.random_baseline[k] ?? 0;
                return (
                  <tr key={k} className="border-b border-[var(--color-line)]/40">
                    <td className="px-2 py-2 font-mono">{k}</td>
                    <td className="px-2 py-2 font-mono font-semibold">
                      {p.toFixed(3)}
                    </td>
                    <td className="px-2 py-2 font-mono text-[var(--color-dim)]">
                      {r.toFixed(3)}
                    </td>
                    <td className="px-2 py-2 font-mono text-[var(--color-ok)]">
                      {r ? `${(p / r).toFixed(1)}×` : "—"}
                    </td>
                    <td className="px-2 py-2 font-mono">
                      {d.recall_at_k[k].toFixed(3)}
                    </td>
                    <td className="px-2 py-2 font-mono text-[var(--color-accent)]">
                      {d.network_recall_at_k[k].toFixed(3)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <Notice tone="info">
          Network recall is the metric the architecture is built for: catching
          one member of a network is sufficient, because cross-modal traversal
          recovers the rest.
        </Notice>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title={`Recall by role (at k=${lastK})`}>
          <Bars data={d.role_recall_at_k[lastK]} />
          <p className="mt-3 text-xs text-[var(--color-muted)]">
            Layering accounts are individually unremarkable — few counterparties,
            no distinguishing volume — and are not found by per-account scoring.
            They are recovered by traversal from a detected member.
          </p>
        </Card>

        <Card title="Recall by adversarial sophistication">
          <Bars data={d.recall_by_sophistication} mono />
          <p className="mt-3 text-xs text-[var(--color-muted)]">
            L0 is naive behaviour; L3 uses one device per account and a proxy
            pool. Degradation here is expected and is the point of measuring it.
          </p>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Precision by band">
          <table className="w-full border-collapse text-[13px]">
            <tbody>
              {Object.entries(d.band_precision).map(([b, s]) => (
                <tr key={b} className="border-b border-[var(--color-line)]/40">
                  <td className="px-2 py-1.5">
                    <BandTag band={b as Band} />
                  </td>
                  <td className="px-2 py-1.5 font-mono text-[var(--color-muted)]">
                    {s.true_positives}/{s.accounts}
                  </td>
                  <td className="px-2 py-1.5 text-right font-mono">
                    {s.precision.toFixed(3)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="mt-3 text-xs text-[var(--color-muted)]">
            Band thresholds are calibrated against analyst capacity, not fixed
            in advance: a band that produces more cases than a team can work is
            wrong regardless of what the model says.
          </p>
        </Card>

        <Card title="False positives by benign segment">
          <table className="w-full border-collapse text-[13px]">
            <tbody>
              {Object.entries(d.false_positive_composition).map(([s, n]) => (
                <tr key={s} className="border-b border-[var(--color-line)]/40">
                  <td className="px-2 py-1.5">{s}</td>
                  <td className="px-2 py-1.5 text-right font-mono">{n}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="mt-3 text-xs text-[var(--color-muted)]">
            Diagnostic, not a score. If most false positives share a segment, the
            fix is a suppression rule rather than a better model.
          </p>
        </Card>
      </div>

      {d.notes.length > 0 && (
        <Card title="Notes">
          <ul className="list-disc space-y-1 pl-5 text-[13px] text-[var(--color-muted)]">
            {d.notes.map((n) => (
              <li key={n}>{n}</li>
            ))}
          </ul>
        </Card>
      )}
    </div>
  );
}

function Bars({
  data,
  mono = false,
}: {
  data: Record<string, number>;
  mono?: boolean;
}) {
  const entries = Object.entries(data);
  return (
    <div className="space-y-1.5">
      {entries.map(([k, v]) => (
        <div
          key={k}
          className="grid grid-cols-[130px_1fr_56px] items-center gap-3 text-[13px]"
        >
          <span className={mono ? "font-mono" : ""}>{k}</span>
          <Bar
            value={v}
            max={1}
            color={
              v >= 0.7
                ? "var(--color-ok)"
                : v >= 0.3
                  ? BAND_META.ELEVATED.color
                  : BAND_META.CRITICAL.color
            }
          />
          <span className="text-right font-mono">{v.toFixed(3)}</span>
        </div>
      ))}
    </div>
  );
}
