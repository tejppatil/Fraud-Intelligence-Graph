"use client";

import { useIntel } from "@/lib/api";
import { compact } from "@/lib/format";
import { Card, Empty, Loading, Notice, Stat } from "@/components/ui";

export default function IntelPage() {
  const { data, error, isLoading } = useIntel();

  if (error)
    return (
      <Empty>
        No session telemetry in this database.
        <br />
        <code className="mt-2 block font-mono text-xs">
          python -m fig.cli --db data/intel.db load-intel &quot;&lt;dir&gt;&quot;
        </code>
        then serve that database.
      </Empty>
    );
  if (isLoading || !data) return <Loading what="Analysing telemetry" />;

  const d = data.data;
  const accounts = Object.values(d.accounts).sort(
    (a, b) => b.distinct_ips - a.distinct_ips,
  );

  return (
    <div className="space-y-4">
      {!data.completeness.complete && (
        <Notice>
          Showing the <b>{d.shown}</b> accounts with the most distinct addresses,
          of {d.total_accounts} with telemetry.
        </Notice>
      )}

      {accounts.map((a) => (
        <Card key={a.account} title={a.account}>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Stat value={compact(a.sessions)} label="sessions" />
            <Stat
              value={compact(a.distinct_ips)}
              label="distinct addresses"
              tone={a.distinct_ips > 20 ? "var(--color-elev)" : undefined}
            />
            <Stat
              value={a.ip_churn_per_day.toFixed(2)}
              label="addresses per day"
              tone={a.ip_churn_per_day > 3 ? "var(--color-high)" : undefined}
            />
            <Stat value={compact(a.distinct_asns)} label="networks (ASN)" />
          </div>

          <h3 className="mt-4 mb-2 text-[11px] font-semibold uppercase tracking-wider text-[var(--color-muted)]">
            Observations
          </h3>
          <ul className="list-disc space-y-1 pl-5 text-[13px]">
            {a.observations.map((o) => (
              <li key={o}>{o}</li>
            ))}
          </ul>

          <div className="mt-3 flex flex-wrap gap-x-6 gap-y-1 text-xs text-[var(--color-dim)]">
            <span className="font-mono">
              {a.first_seen} → {a.last_seen}
            </span>
            <span>
              geography:{" "}
              {Object.entries(a.countries)
                .map(([c, n]) => `${c} ${n}`)
                .join(", ")}
            </span>
          </div>
        </Card>
      ))}

      {d.proxy_pools.length > 0 && (
        <Card title="Contiguous address blocks in use">
          <p className="mb-3 text-xs text-[var(--color-muted)]">
            Sequential addresses inside one prefix indicate pool rotation. A user
            moving between networks does not produce consecutive addresses.
          </p>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-[13px]">
              <thead>
                <tr className="text-[11px] uppercase tracking-wider text-[var(--color-muted)]">
                  {["prefix", "addresses", "range", "density", "operator", "country"].map(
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
                {d.proxy_pools.map((p) => (
                  <tr
                    key={p.prefix}
                    className="border-b border-[var(--color-line)]/40"
                  >
                    <td className="px-2 py-1.5 font-mono">{p.prefix}</td>
                    <td className="px-2 py-1.5 font-mono">{p.addresses_used}</td>
                    <td className="px-2 py-1.5 font-mono text-[var(--color-dim)]">
                      .{p.octet_range}
                    </td>
                    <td className="px-2 py-1.5 font-mono">{p.density}</td>
                    <td className="px-2 py-1.5">
                      <span className="font-mono text-xs">{p.asn ?? "—"}</span>{" "}
                      {p.isp ?? ""}
                    </td>
                    <td className="px-2 py-1.5">{p.country ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <Notice>
        These are observations computed from recorded telemetry, not findings
        about any person. Intelligence-list membership is a Tier-2 signal
        requiring corroboration: a hosting address may be a corporate VPN, and a
        residential proxy may be an ordinary consumer product.
      </Notice>
    </div>
  );
}
