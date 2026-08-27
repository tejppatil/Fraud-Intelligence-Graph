"use client";

import { useRouter } from "next/navigation";
import { BAND_META } from "@/lib/format";
import type { QueueRow } from "@/lib/types";
import { BandTag, Empty, TruthTag } from "./ui";

export default function QueueTable({
  rows,
  showTruth = true,
}: {
  rows: QueueRow[];
  showTruth?: boolean;
}) {
  const router = useRouter();
  if (!rows.length)
    return (
      <Empty>
        Queue is empty. Run <code className="font-mono">fig analyse</code>.
      </Empty>
    );

  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-[13px]">
        <thead>
          <tr className="text-[11px] uppercase tracking-wider text-[var(--color-muted)]">
            <th className="border-b border-[var(--color-line)] px-2 py-2 text-left font-medium">
              Account
            </th>
            <th className="border-b border-[var(--color-line)] px-2 py-2 text-right font-medium">
              Priority
            </th>
            <th className="border-b border-[var(--color-line)] px-2 py-2 text-left font-medium">
              Band
            </th>
            <th className="border-b border-[var(--color-line)] px-2 py-2 text-left font-medium">
              Corr
            </th>
            <th className="border-b border-[var(--color-line)] px-2 py-2 text-left font-medium">
              Leading reason
            </th>
            {showTruth && (
              <th className="border-b border-[var(--color-line)] px-2 py-2 text-left font-medium">
                Ground truth
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr
              key={r.account}
              onClick={() => router.push(`/case/${encodeURIComponent(r.account)}`)}
              className="cursor-pointer border-b border-[var(--color-line)]/50 hover:bg-[var(--color-panel2)]"
            >
              <td className="px-2 py-2 font-mono">{r.account}</td>
              <td
                className="px-2 py-2 text-right font-mono font-semibold"
                style={{ color: BAND_META[r.band].color }}
              >
                {r.priority}
              </td>
              <td className="px-2 py-2">
                <BandTag band={r.band} />
              </td>
              <td className="px-2 py-2 font-mono text-[var(--color-dim)]">
                {r.corroboration
                  ? `×${(1 + 0.35 * r.corroboration).toFixed(2)}`
                  : "—"}
              </td>
              <td className="max-w-[520px] px-2 py-2">
                <span className="text-[var(--color-ink)]">{r.top_signal}</span>{" "}
                <span className="font-mono text-[11px] text-[var(--color-dim)]">
                  [{r.top_source}]
                </span>
              </td>
              {showTruth && (
                <td className="px-2 py-2">
                  <TruthTag truth={r.truth} />
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
