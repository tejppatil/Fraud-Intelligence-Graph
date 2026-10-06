"use client";

import Link from "next/link";
import { useAccount } from "@/lib/api";
import { BAND_META, duration, percent, rupees, shortTime } from "@/lib/format";
import type { AccountDetail } from "@/lib/types";
import IssueLogin from "./IssueLogin";
import {
  AccountLink,
  Bar,
  BandTag,
  Card,
  Disclaimer,
  ErrorState,
  Loading,
  NoData,
  Notice,
  TruthTag,
} from "./ui";

export default function CaseView({ id }: { id: string }) {
  const { data, error, isLoading } = useAccount(id);

  if (error) return <ErrorState error={error} />;
  if (isLoading || !data) return <Loading what={`Loading ${id}`} />;

  const d = data.data;
  const live = d.signals.filter((s) => !s.suppressed_by);
  const suppressed = d.signals.filter((s) => s.suppressed_by);

  return (
    <div className="space-y-4">
      <div className="grid gap-4 xl:grid-cols-[minmax(380px,460px)_minmax(0,1fr)]">
        <div className="space-y-4">
          {/* Answer first. The reasons come before the score, because the
              reasons are the part an analyst can act on or challenge. */}
          <Card title="Why this is prioritised">
            {live.length ? (
              <ol className="divide-y divide-[var(--border)]/50">
                {live.map((s, i) => (
                  <li key={`${s.source}-${i}`} className="flex gap-3 py-2.5">
                    <span className="w-4 shrink-0 font-mono text-xs text-[var(--faint)]">
                      {i + 1}
                    </span>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <SourceTag source={s.source} />
                        <span className="font-mono text-xs font-semibold text-[var(--ok)]">
                          +{s.contribution.toFixed(0)}
                        </span>
                      </div>
                      <p className="mt-1 text-[13px]">{s.text}</p>
                    </div>
                  </li>
                ))}
              </ol>
            ) : (
              <p className="italic text-[var(--faint)]">
                No contributing signal.
              </p>
            )}

            {suppressed.length > 0 && (
              <>
                <h3 className="mt-4 mb-1 text-[11px] font-semibold uppercase tracking-wider text-[var(--muted)]">
                  Suppressed
                </h3>
                <p className="mb-2 text-xs text-[var(--muted)]">
                  These fired but contribute nothing: the account belongs to a
                  population the rule declares it must not flag.
                </p>
                <ul className="divide-y divide-[var(--border)]/50 opacity-60">
                  {suppressed.map((s, i) => (
                    <li key={`sup-${i}`} className="py-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <SourceTag source={s.source} plain />
                        <span className="rounded border border-[var(--color-elev)] px-1.5 text-[11px] text-[var(--color-elev)]">
                          suppressed: {s.suppressed_by}
                        </span>
                      </div>
                      <p className="mt-1 text-[13px]">{s.text}</p>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </Card>

          <Card title="Assessment">
            <div className="flex flex-wrap items-baseline gap-3">
              <span
                className="font-mono text-3xl font-semibold"
                style={{
                  color: d.band ? BAND_META[d.band].color : "var(--faint)",
                }}
              >
                {d.priority ?? "—"}
              </span>
              <BandTag band={d.band} />
              <span className="font-mono text-xs text-[var(--faint)]">
                corroboration ×{(1 + 0.35 * d.corroboration).toFixed(2)}
              </span>
            </div>

            <h3 className="mt-4 mb-2 text-[11px] font-semibold uppercase tracking-wider text-[var(--muted)]">
              Components
            </h3>
            <div className="space-y-1.5">
              {Object.entries(d.components).map(([name, c]) => (
                <div
                  key={name}
                  className="grid grid-cols-[150px_1fr_72px] items-center gap-3 text-[13px]"
                >
                  <span
                    className={
                      c.available ? "" : "text-[var(--muted)]"
                    }
                  >
                    {name.replace(/_/g, " ")}
                  </span>
                  {c.available ? (
                    <>
                      <Bar value={c.score ?? 0} />
                      <span className="text-right font-mono text-xs">
                        {c.score?.toFixed(0)}
                        <span className="text-[var(--faint)]">
                          {" "}
                          ×{c.weight}
                        </span>
                      </span>
                    </>
                  ) : (
                    <span className="col-span-2 text-xs">
                      <NoData />
                    </span>
                  )}
                </div>
              ))}
            </div>
            <p className="mt-3 text-[11px] text-[var(--faint)]">
              Unavailable components are excluded from the weighted mean rather
              than counted as zero. ruleset {d.ruleset_version ?? "n/a"}.
            </p>
          </Card>
        </div>

        <div className="space-y-4">
          <Card
            title={`Account ${d.account}`}
            action={
              <div className="flex gap-2">
                <Link
                  href={`/trace?seed=${encodeURIComponent(d.account)}`}
                  className="rounded-md border border-[var(--border)] px-3 py-1 text-xs hover:bg-[var(--raised)]"
                >
                  Trace funds
                </Link>
                <Link
                  href={`/network/${encodeURIComponent(d.account)}`}
                  className="rounded-md border border-[var(--border)] px-3 py-1 text-xs hover:bg-[var(--raised)]"
                >
                  Expand network
                </Link>
              </div>
            }
          >
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <Field label="type" value={d.meta.account_type} />
              <Field
                label="age at assessment"
                value={
                  d.profile.account_age_days != null
                    ? `${Math.round(Number(d.profile.account_age_days))} d`
                    : "—"
                }
              />
              <Field label="total inflow" value={rupees(d.flows.in.value_paise)} />
              <Field
                label="total outflow"
                value={rupees(d.flows.out.value_paise)}
              />
            </div>
            <Notice tone="info">
              Evaluation overlay — ground truth: <TruthTag truth={d.truth} />.
              Never available to any detector, rule or score.
            </Notice>
            <IssueLogin account={d.account} />
          </Card>

          <Card title="Behavioural profile">
            <ProfileTable d={d} />
          </Card>

          <Card title="Recent movement">
            <div className="max-h-72 overflow-auto">
              <table className="w-full border-collapse text-[13px]">
                <thead>
                  <tr className="text-[11px] uppercase tracking-wider text-[var(--muted)]">
                    <th className="border-b border-[var(--border)] px-2 py-1.5 text-left font-medium" />
                    <th className="border-b border-[var(--border)] px-2 py-1.5 text-left font-medium">
                      Counterparty
                    </th>
                    <th className="border-b border-[var(--border)] px-2 py-1.5 text-right font-medium">
                      Amount
                    </th>
                    <th className="border-b border-[var(--border)] px-2 py-1.5 text-left font-medium">
                      When
                    </th>
                    <th className="border-b border-[var(--border)] px-2 py-1.5 text-left font-medium">
                      Channel
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {d.flows.recent.map((t) => (
                    <tr
                      key={t.txn}
                      className="border-b border-[var(--border)]/40"
                    >
                      <td
                        className={`px-2 py-1.5 font-mono text-xs ${
                          t.direction === "IN"
                            ? "text-[var(--ok)]"
                            : "text-[var(--faint)]"
                        }`}
                      >
                        {t.direction}
                      </td>
                      <td className="px-2 py-1.5">
                        <AccountLink id={t.counterparty} />
                      </td>
                      <td className="px-2 py-1.5 text-right font-mono">
                        {rupees(t.amount_paise)}
                      </td>
                      <td className="px-2 py-1.5 font-mono text-xs text-[var(--faint)]">
                        {shortTime(t.ts)}
                      </td>
                      <td className="px-2 py-1.5">
                        <Link
                          href={`/trace?seed=${encodeURIComponent(t.txn)}`}
                          className="text-[var(--accent)] hover:underline"
                        >
                          {t.channel}
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </div>
      </div>

      <Disclaimer text={d.disclaimer} />
    </div>
  );
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <div className="font-mono text-lg font-semibold">{value}</div>
      <div className="text-xs text-[var(--muted)]">{label}</div>
    </div>
  );
}

function ProfileTable({ d }: { d: AccountDetail }) {
  const p = d.profile;
  const num = (k: string) => (p[k] == null ? null : Number(p[k]));
  const z = (k: string) => {
    const v = p[`${k}_z`];
    return v == null ? null : Number(v);
  };

  const rows: [string, React.ReactNode][] = [
    [
      "senders / receivers",
      <Val key="sr" v={`${num("unique_senders") ?? "—"} / ${num("unique_receivers") ?? "—"}`} z={z("unique_senders")} />,
    ],
    [
      "new counterparty ratio",
      <Val key="n" v={percent(num("new_counterparty_ratio"))} z={z("new_counterparty_ratio")} />,
    ],
    ["forward ratio", <Val key="f" v={percent(num("forward_ratio"))} z={z("forward_ratio")} />],
    [
      "median retention",
      <Val key="r" v={duration(num("median_retention_s"))} z={z("median_retention_s")} />,
    ],
    [
      "shared device peers",
      <Val key="d" v={String(num("shared_device_peers") ?? "—")} z={z("shared_device_peers")} />,
    ],
    ["addresses used", <Val key="i" v={String(num("ip_count") ?? "—")} z={z("ip_count")} />],
    ["community size", <Val key="c" v={String(num("community_size") ?? "—")} z={null} />],
    [
      "telemetry",
      p.has_telemetry ? (
        <span key="t" className="font-mono text-[13px]">available</span>
      ) : (
        <span key="t" className="text-xs">
          <NoData label="NOT AVAILABLE" />
        </span>
      ),
    ],
  ];

  return (
    <table className="w-full border-collapse text-[13px]">
      <tbody>
        {rows.map(([label, node]) => (
          <tr key={label} className="border-b border-[var(--border)]/40">
            <td className="px-2 py-1.5 text-[var(--muted)]">{label}</td>
            <td className="px-2 py-1.5 text-right">{node}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Val({ v, z }: { v: string; z: number | null }) {
  return (
    <span className="font-mono">
      {v}
      {z != null && (
        <span className="ml-2 text-xs text-[var(--faint)]">
          (peer z {z > 0 ? "+" : ""}
          {z.toFixed(1)})
        </span>
      )}
    </span>
  );
}

/** A signal's source, linked to its entry on the Rules page when it has one.
 *  Account rules are `RULE-nnn`; detector names have no entry, so stay text. */
function SourceTag({ source, plain = false }: { source: string; plain?: boolean }) {
  const cls = plain
    ? "font-mono text-[11px] text-[var(--accent)]"
    : "rounded bg-[var(--accent)]/10 px-1.5 py-0.5 font-mono text-[11px] text-[var(--accent)]";
  if (!/^RULE-\d+$/.test(source)) return <span className={cls}>{source}</span>;
  return (
    <Link
      href={`/rules#${source}`}
      className={`${cls} hover:underline`}
      title="What this rule tests"
    >
      {source}
    </Link>
  );
}
