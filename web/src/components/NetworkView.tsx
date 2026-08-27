"use client";

import dynamic from "next/dynamic";
import { useRouter } from "next/navigation";
import { useCallback, useState } from "react";
import { useNetwork } from "@/lib/api";
import {
  AccountLink,
  BandTag,
  Card,
  CompletenessNote,
  ErrorState,
  Loading,
  Notice,
  Stat,
  TruthTag,
  inputCls,
} from "./ui";
import { GraphLegend } from "./NetworkGraph";

/* Cytoscape touches the DOM directly, so it is loaded client-side only. */
const NetworkGraph = dynamic(() => import("./NetworkGraph"), {
  ssr: false,
  loading: () => <Loading what="Preparing graph" />,
});

export default function NetworkView({ id }: { id: string }) {
  const router = useRouter();
  const [seed, setSeed] = useState(id);
  const [hops, setHops] = useState(1);
  const { data, error, isLoading } = useNetwork(id, hops);

  const onSelect = useCallback(
    (node: string) => router.push(`/case/${encodeURIComponent(node)}`),
    [router],
  );

  const infra = data?.data.nodes.filter((n) => n.via === "INFRASTRUCTURE") ?? [];
  const seedTruth = data?.data.nodes.find((n) => n.via === "SEED")?.truth;
  const sameNetwork = infra.filter(
    (n) => n.truth && seedTruth && n.truth.network === seedTruth.network,
  );

  return (
    <div className="space-y-4">
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (seed.trim()) router.push(`/network/${encodeURIComponent(seed.trim())}`);
        }}
      >
        <input
          className={`${inputCls} w-56`}
          value={seed}
          onChange={(e) => setSeed(e.target.value)}
          placeholder="account id"
        />
        <label className="flex items-center gap-1.5 text-xs text-[var(--color-muted)]">
          money hops
          <select
            className={inputCls}
            value={hops}
            onChange={(e) => setHops(Number(e.target.value))}
          >
            <option value={1}>1</option>
            <option value={2}>2</option>
            <option value={3}>3</option>
          </select>
        </label>
        <button
          type="submit"
          className="cursor-pointer rounded-md bg-[var(--color-accent)] px-3.5 py-1.5 text-sm font-semibold text-[#04121f] hover:brightness-110"
        >
          Expand
        </button>
      </form>

      {error && <ErrorState error={error} />}
      {isLoading && <Loading what={`Expanding ${id}`} />}

      {data && (
        <>
          <div className="grid gap-4 sm:grid-cols-3">
            <Stat
              value={data.data.counts.infrastructure_only}
              label="reached only via shared infrastructure"
              tone="var(--color-device)"
            />
            <Stat
              value={data.data.counts.money_only}
              label="reached via money flow"
              tone="var(--color-money)"
            />
            <Stat
              value={data.data.counts.total_reached}
              label="total accounts reached"
            />
          </div>

          <Card>
            <NetworkGraph data={data.data} onSelect={onSelect} />
            <GraphLegend />
            <CompletenessNote c={data.completeness} />
            <Notice>
              Accounts reached only through shared infrastructure are the
              discovery the financial graph structurally cannot make: two
              accounts operated by the same actor that deliberately never
              transact with each other.
              {infra.length > 0 && seedTruth && (
                <>
                  {" "}
                  Here <b>{infra.length}</b> such accounts, <b>
                    {sameNetwork.length}
                  </b>{" "}
                  of which are in the seed&apos;s true network (evaluation
                  overlay).
                </>
              )}
            </Notice>
          </Card>

          {infra.length > 0 && (
            <Card title="Infrastructure-only discoveries">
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
                        Shared via
                      </th>
                      <th className="border-b border-[var(--color-line)] px-2 py-2 text-left font-medium">
                        Ground truth
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {infra.map((n) => (
                      <tr
                        key={n.id}
                        className="border-b border-[var(--color-line)]/40"
                      >
                        <td className="px-2 py-1.5">
                          <AccountLink id={n.id} />
                        </td>
                        <td className="px-2 py-1.5 text-right font-mono">
                          {n.priority ?? "—"}
                        </td>
                        <td className="px-2 py-1.5">
                          <BandTag band={n.band} />
                        </td>
                        <td className="px-2 py-1.5 font-mono text-xs text-[var(--color-dim)]">
                          {n.links.slice(0, 3).join(", ")}
                        </td>
                        <td className="px-2 py-1.5">
                          <TruthTag truth={n.truth} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}
        </>
      )}
    </div>
  );
}
