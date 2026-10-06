"use client";

import Link from "next/link";
import { Fragment, useState } from "react";
import { useChains } from "@/lib/api";
import { rupees, shortTime } from "@/lib/format";
import { AccountLink, Card, Empty, ErrorState, Loading, Stat } from "@/components/ui";
import type { ChainHop, MuleChain } from "@/lib/types";

/** Mule chains: money hopping through several accounts on several phones.
 *
 *  Each hop on its own is an ordinary payment. The chain is recorded at the
 *  payment that completes a third hop, and this view draws it the way an
 *  investigator reads it: who sent to whom, from which phone, how the
 *  account came to be on that phone, and what the platform did at each step.
 *
 *  Drawn as a row of steps rather than a force-directed graph. A chain is a
 *  line, and laying a line out with physics only makes it harder to read.
 */

const OUTCOME_TONE: Record<string, string> = {
  AUTHORISED: "var(--ok)",
  HELD: "var(--high)",
  DECLINED: "var(--crit)",
};

export default function ChainsPage() {
  const [paused, setPaused] = useState(false);
  const [picked, setPicked] = useState<string | null>(null);
  const { data, error, isLoading } = useChains(paused);

  if (error) return <ErrorState error={error} />;
  if (isLoading || !data) return <Loading what="Loading chains" />;

  const chains = data.data.chains;
  const selected = chains.find((c) => c.chain_id === picked) ?? chains[0];
  const held = chains.filter((c) => c.outcome !== "AUTHORISED").length;
  const moved = chains.reduce((sum, c) => sum + c.total_paise, 0);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Chains recorded" value={String(chains.length)} />
        <Stat label="Stopped at the last hop" value={String(held)} tone="var(--high)" />
        <Stat label="Value moved along them" value={rupees(moved)} />
        <div className="flex items-center justify-center rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            className="rounded-md border border-[var(--border)] px-3 py-1.5 text-sm hover:bg-[var(--raised)]"
            aria-pressed={paused}
          >
            {paused ? "▶ Resume live updates" : "⏸ Pause live updates"}
          </button>
        </div>
      </div>

      {chains.length === 0 ? (
        <Card>
          <Empty>
            No chain yet. A chain is recorded when money that arrived in the
            last 24 hours is sent on for a third hop, each hop forwarding at
            least half of what it received. Make three payments in a row
            across phones (A → B → C → D) and it appears here within seconds.
          </Empty>
        </Card>
      ) : (
        <div className="grid gap-4 xl:grid-cols-[340px_minmax(0,1fr)]">
          <Card title="Recent chains">
            <ul className="-mx-2 space-y-1" aria-label="Recorded chains">
              {chains.map((c) => {
                const active = c.chain_id === selected?.chain_id;
                return (
                  <li key={c.chain_id}>
                    <button
                      type="button"
                      onClick={() => setPicked(c.chain_id)}
                      aria-current={active ? "true" : undefined}
                      className={`w-full rounded-lg px-2 py-2 text-left hover:bg-[var(--raised)] ${
                        active ? "bg-[var(--accent-soft)] ring-1 ring-[var(--accent-line)]" : ""
                      }`}
                    >
                      <div className="flex items-baseline justify-between gap-2">
                        <span className="font-mono text-xs">{c.length} hops · {rupees(c.total_paise)}</span>
                        <OutcomeText outcome={c.outcome} />
                      </div>
                      <div className="mt-0.5 truncate font-mono text-[11px] text-[var(--muted)]">
                        {[c.hops[0]?.src, ...c.hops.map((h) => h.dst)].join(" → ")}
                      </div>
                      <div className="text-[11px] text-[var(--faint)]">{shortTime(c.last_at)}</div>
                    </button>
                  </li>
                );
              })}
            </ul>
          </Card>

          {selected && <ChainDetail chain={selected} />}
        </div>
      )}
    </div>
  );
}

function OutcomeText({ outcome }: { outcome: string | null }) {
  if (!outcome) return <span className="text-[11px] text-[var(--faint)]">—</span>;
  const mark = outcome === "AUTHORISED" ? "✓" : outcome === "HELD" ? "⏸" : "✕";
  return (
    <span className="text-[11px] font-semibold" style={{ color: OUTCOME_TONE[outcome] }}>
      {mark} {outcome}
    </span>
  );
}

function ChainDetail({ chain }: { chain: MuleChain }) {
  const accounts = [chain.hops[0]?.src, ...chain.hops.map((h) => h.dst)].filter(Boolean) as string[];
  const phones = new Set(chain.hops.map((h) => h.device_id).filter(Boolean));

  return (
    <Card
      title={`Chain ${chain.chain_id}`}
      action={
        <Link
          href={`/transaction/${encodeURIComponent(chain.transaction_id)}`}
          className="rounded-md border border-[var(--border)] px-3 py-1 text-xs hover:bg-[var(--raised)]"
        >
          Open the last payment
        </Link>
      }
    >
      <p className="text-sm">
        {rupees(chain.total_paise)} moved through {accounts.length} accounts on{" "}
        {phones.size} phone{phones.size === 1 ? "" : "s"} between{" "}
        {shortTime(chain.first_at)} and {shortTime(chain.last_at)}.
        {chain.added_hops > 0 && (
          <> {chain.added_hops} hop{chain.added_hops === 1 ? " was" : "s were"} sent from a phone the account had been <strong>added</strong> to.</>
        )}
        {chain.shared_phone && <> One phone sent hops for more than one account.</>}
      </p>

      {/* The hop diagram: account, then the payment that left it, and so on. */}
      <ol
        className="mt-4 flex flex-wrap items-stretch gap-y-3"
        aria-label={`Chain of ${chain.length} payments`}
      >
        {chain.hops.map((h, i) => (
          <Fragment key={`${h.transaction_id}-${i}`}>
            <AccountStep id={h.src} hop={h} />
            <PaymentStep hop={h} index={i + 1} />
          </Fragment>
        ))}
        <AccountStep id={chain.hops[chain.hops.length - 1].dst} hop={null} />
      </ol>

      <h3 className="eyebrow mt-6 mb-2">Each hop</h3>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[640px] text-sm">
          <thead>
            <tr className="text-left text-[11px] uppercase tracking-wider text-[var(--muted)]">
              <th className="py-2 pr-3 font-semibold">#</th>
              <th className="py-2 pr-3 font-semibold">From → to</th>
              <th className="py-2 pr-3 text-right font-semibold">Amount</th>
              <th className="py-2 pr-3 font-semibold">Phone</th>
              <th className="py-2 pr-3 font-semibold">Outcome</th>
              <th className="py-2 font-semibold">Checks that fired</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border)]">
            {chain.hops.map((h, i) => (
              <tr key={`row-${i}`} className="align-top">
                <td className="py-2 pr-3 font-mono text-xs text-[var(--faint)]">{i + 1}</td>
                <td className="py-2 pr-3 font-mono text-xs">
                  <AccountLink id={h.src} /> → <AccountLink id={h.dst} />
                  <div className="text-[11px] text-[var(--faint)]">{shortTime(h.at)}</div>
                </td>
                <td className="py-2 pr-3 text-right font-mono">{rupees(h.amount_paise)}</td>
                <td className="py-2 pr-3 text-xs">
                  {h.device_label ?? <span className="text-[var(--faint)]">no app session</span>}
                  {h.method && (
                    <div className={h.method === "ADDED" ? "text-[var(--high)]" : "text-[var(--faint)]"}>
                      account {h.method === "ADDED" ? "added to this phone" : "opened on this phone"}
                    </div>
                  )}
                </td>
                <td className="py-2 pr-3">
                  {h.transaction_id ? (
                    <Link href={`/transaction/${encodeURIComponent(h.transaction_id)}`} className="hover:underline">
                      <OutcomeText outcome={h.outcome} />
                    </Link>
                  ) : (
                    <OutcomeText outcome={h.outcome} />
                  )}
                </td>
                <td className="py-2">
                  <div className="flex flex-wrap gap-1">
                    {h.fired.length === 0 ? (
                      <span className="text-xs text-[var(--faint)]">none</span>
                    ) : (
                      h.fired.map((code) => (
                        <Link
                          key={code}
                          href={`/rules#${code}`}
                          className="rounded bg-[var(--accent-soft)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--accent)] hover:underline"
                        >
                          {code}
                        </Link>
                      ))
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-3 text-[11px] text-[var(--faint)]">
        A chain is evidence, not a verdict: money legitimately moves through
        several accounts too. It can hold a payment for review; on its own it
        cannot decline one.
      </p>
    </Card>
  );
}

function AccountStep({ id, hop }: { id: string; hop: ChainHop | null }) {
  return (
    <li className="flex min-w-[124px] flex-col justify-center rounded-lg border border-[var(--border)] bg-[var(--raised)] px-3 py-2">
      <span className="font-mono text-xs font-semibold">
        <AccountLink id={id} />
      </span>
      <span className="text-[11px] text-[var(--muted)]">
        {hop ? (hop.device_label ?? "no app session") : "end of chain"}
      </span>
      {hop?.method === "ADDED" && (
        <span className="text-[11px] font-semibold text-[var(--high)]">added to phone</span>
      )}
    </li>
  );
}

function PaymentStep({ hop, index }: { hop: ChainHop; index: number }) {
  const tone = hop.outcome ? OUTCOME_TONE[hop.outcome] : "var(--faint)";
  return (
    <li className="flex min-w-[112px] flex-col items-center justify-center px-2 text-center" aria-label={`Payment ${index}: ${rupees(hop.amount_paise)}, ${hop.outcome ?? "no decision"}`}>
      <span className="font-mono text-[11px] text-[var(--muted)]">{rupees(hop.amount_paise)}</span>
      <span aria-hidden className="text-lg leading-none" style={{ color: tone }}>
        ⟶
      </span>
      <span className="text-[10px] font-semibold uppercase tracking-wide" style={{ color: tone }}>
        {hop.outcome ?? "—"}
      </span>
    </li>
  );
}
