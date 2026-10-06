"use client";

import Link from "next/link";
import { useState } from "react";
import { useTransaction } from "@/lib/api";
import {
  ACTION_META,
  BAND_META,
  confidenceLabel,
  rupees,
} from "@/lib/format";
import {
  AccountLink,
  ActionTag,
  BandTag,
  Bar,
  Card,
  Disclaimer,
  ErrorState,
  Loading,
  NoData,
  Notice,
} from "@/components/ui";
import type { Check } from "@/lib/types";

/** The assessment case file for one payment.
 *
 *  Laid out answer-first, like the account case view: the ranked reasons come
 *  before the number, because the number is a summary of the reasons and not
 *  the other way round. Below them sit the things a reader needs in order to
 *  disagree — the checks that ran and found nothing, the components with no
 *  data at all, and the limitations. */
export default function TransactionView({ id }: { id: string }) {
  const { data, error, isLoading } = useTransaction(id);
  const [showAllChecks, setShowAllChecks] = useState(false);

  if (error) return <ErrorState error={error} />;
  if (isLoading || !data) return <Loading what={`Loading ${id}`} />;

  const t = data.transaction;
  const a = data.assessment;

  if (!data.assessed || !a) {
    return (
      <div className="space-y-4">
        <TxnHeader t={t} />
        <Card title="Assessment">
          <p className="text-xs text-[var(--faint)]">
            This payment carries no assessment. It was loaded from a batch file
            rather than submitted through the companion app, so there was no
            session, device or address observed alongside it.
          </p>
        </Card>
      </div>
    );
  }

  const fired = a.checks.filter((c) => c.fired);
  const passed = a.checks.filter((c) => !c.fired);
  const shown = showAllChecks ? passed : passed.slice(0, 6);
  const maxContribution = Math.max(1, ...a.factors.map((f) => f.contribution));
  const evaluatedCount = Object.values(a.components).filter(
    (c) => c.available,
  ).length;
  const attrs = data.device?.attributes ?? null;

  return (
    <div className="space-y-4">
      <TxnHeader t={t} />

      <div className="grid gap-4 xl:grid-cols-[minmax(400px,520px)_minmax(0,1fr)]">
        {/* ------------------------------------------------ answer first */}
        <div className="space-y-4">
          <Card title="Why this payment is assessed as it is">
            {a.factors.length === 0 ? (
              <p className="text-xs text-[var(--faint)]">
                No signal fired. Every check below ran and came back ordinary —
                which is a different statement from the platform having nothing
                to say.
              </p>
            ) : (
              <ol className="space-y-3">
                {a.factors.map((f, i) => (
                  <li key={`${f.source}-${i}`} className="text-xs">
                    <div className="flex items-baseline gap-2">
                      <span className="font-mono text-[var(--faint)]">
                        {i + 1}.
                      </span>
                      <span className="flex-1">{f.text}</span>
                      <span className="font-mono font-semibold text-[var(--accent)]">
                        +{f.contribution.toFixed(1)}
                      </span>
                    </div>
                    <div className="mt-1 ml-5">
                      <Bar value={f.contribution} max={maxContribution} />
                      <span className="mt-0.5 block text-[10px] uppercase tracking-wide text-[var(--faint)]">
                        {f.component.replace(/_/g, " ")} ·{" "}
                        {ruleAnchor(f.source) ? (
                          <Link
                            href={`/rules#${ruleAnchor(f.source)}`}
                            className="text-[var(--accent)] hover:underline"
                          >
                            {f.source}
                          </Link>
                        ) : (
                          f.source
                        )}
                      </span>
                    </div>
                  </li>
                ))}
              </ol>
            )}
          </Card>

          <Card title="Assessment">
            <div className="flex flex-wrap items-center gap-3">
              <ActionTag action={a.action} size="lg" />
              <span
                className="font-mono text-[28px] font-semibold leading-none"
                style={{ color: BAND_META[a.band].color }}
              >
                {a.priority_score}
              </span>
              <BandTag band={a.band} />
            </div>
            <p className="mt-2 text-xs text-[var(--faint)]">
              {ACTION_META[a.action].blurb}.
            </p>

            <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs">
              <dt className="text-[var(--faint)]">Confidence</dt>
              <dd className="text-right font-mono">
                {a.confidence.toFixed(2)}{" "}
                <span className="text-[var(--faint)]">
                  {confidenceLabel(a.confidence)}
                </span>
              </dd>
              <dt className="text-[var(--faint)]">Ruleset</dt>
              <dd className="text-right font-mono">{a.ruleset_version}</dd>
              <dt className="text-[var(--faint)]">Model</dt>
              <dd className="text-right font-mono">
                {a.model_version ?? (
                  <span className="italic text-[var(--faint)]">none</span>
                )}
              </dd>
              <dt className="text-[var(--faint)]">Evidence</dt>
              <dd className="text-right font-mono">
                {a.evidence_ids.join(", ") || "-"}
              </dd>
            </dl>

            <p className="mt-3 border-t border-[var(--border)] pt-2 text-[11px] text-[var(--faint)]">
              Priority is how concerning the payment is; confidence is how much
              of the available evidence could actually be observed. They are not
              the same number, and a high priority on thin evidence is a weaker
              object than the same priority on thick evidence.
            </p>
          </Card>

          <Card title="Components">
            <p className="mb-2.5 text-[11px] text-[var(--faint)]">
              {evaluatedCount} of {Object.keys(a.components).length} components
              could be evaluated for this payment.
            </p>
            <ul className="space-y-2">
              {Object.entries(a.components).map(([name, c]) => (
                <li key={name} className="text-xs">
                  <div className="flex items-baseline justify-between gap-2">
                    <span>{name.replace(/_/g, " ")}</span>
                    <span className="font-mono text-[var(--faint)]">
                      {c.available && !c.clean ? c.score?.toFixed(1) : null}
                      <span className="ml-1.5 text-[10px]">
                        w {c.weight.toFixed(2)}
                      </span>
                    </span>
                  </div>
                  {/* Three states, never two. "Checked, nothing unusual" is a
                      finding; "no data" is the absence of one, and an
                      interface that shows them the same way tells a reader
                      that a payment it examined closely was never looked at. */}
                  {!c.available ? (
                    <span className="mt-0.5 block text-[11px]">
                      <NoData />
                    </span>
                  ) : c.clean ? (
                    <span className="mt-0.5 block text-[11px] text-[var(--ok)]">
                      ✓ checked — nothing unusual
                    </span>
                  ) : (
                    <Bar value={c.score ?? 0} />
                  )}
                </li>
              ))}
            </ul>
          </Card>
        </div>

        {/* ----------------------------------------------- the observations */}
        <div className="space-y-4">
          {a.origin === "SIMULATED" ? (
            <Notice>
              The originating address for this payment came from the
              demonstration header, not from the connection. Every origin signal
              below rests on a simulated value.
            </Notice>
          ) : null}

          <Card title="Session, device and address">
            {data.session ? (
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-xs">
                <dt className="text-[var(--faint)]">Session</dt>
                <dd className="font-mono">{data.session.session_id}</dd>
                <dt className="text-[var(--faint)]">Authenticated by</dt>
                <dd className="font-mono">
                  {data.session.auth_method ?? "-"} ·{" "}
                  {data.session.auth_result ?? "-"}
                </dd>
                {data.device ? (
                  <>
                    <dt className="text-[var(--faint)]">Device</dt>
                    <dd className="font-mono">{data.device.device_id}</dd>
                    <dt className="text-[var(--faint)]">Handset</dt>
                    <dd>
                      {data.device.os ?? "-"} · {data.device.model_class ?? "-"}{" "}
                      · app {data.device.app_version ?? "-"}
                    </dd>
                    <dt className="text-[var(--faint)]">
                      Fingerprint rarity
                    </dt>
                    <dd className="font-mono">
                      {data.device.population_share === null ? (
                        <NoData />
                      ) : (
                        `${data.device.population_share.toFixed(5)} of the population`
                      )}
                    </dd>
                    <dt className="text-[var(--faint)]">First seen</dt>
                    <dd className="font-mono">
                      {data.device.first_seen ?? "-"}
                    </dd>
                  </>
                ) : (
                  <>
                    <dt className="text-[var(--faint)]">Device</dt>
                    <dd>
                      <NoData label="no device telemetry" />
                    </dd>
                  </>
                )}
                {data.ip ? (
                  <>
                    <dt className="text-[var(--faint)]">Address</dt>
                    <dd className="font-mono">{data.ip.ip_address}</dd>
                    <dt className="text-[var(--faint)]">Network</dt>
                    <dd>
                      {data.ip.isp ?? "unknown"} · {data.ip.asn ?? "-"} ·{" "}
                      {data.ip.network_type ?? "unknown"}
                      {data.ip.cgnat_suspected ? (
                        <span className="ml-1.5 rounded border border-[var(--border)] px-1 text-[10px] text-[var(--faint)]">
                          CGNAT
                        </span>
                      ) : null}
                    </dd>
                    <dt className="text-[var(--faint)]">Geography</dt>
                    <dd>
                      {[data.ip.geo_city, data.ip.geo_region, data.ip.geo_country]
                        .filter(Boolean)
                        .join(", ") || <NoData label="no geolocation" />}
                    </dd>
                  </>
                ) : (
                  <>
                    <dt className="text-[var(--faint)]">Address</dt>
                    <dd>
                      <NoData label="no address recorded" />
                    </dd>
                  </>
                )}
              </dl>
            ) : (
              <p className="text-xs">
                <NoData label="no session accompanied this payment" />
              </p>
            )}
          </Card>

          {attrs ? (
            <Card title="What the handset reported">
              <p className="mb-2.5 text-[11px] text-[var(--faint)]">
                Every field here is supplied by the client and is a claim about
                the device, not a proof. The fingerprint&apos;s rarity, above,
                is measured server-side against the observed population for
                exactly that reason.
              </p>
              {attrs.emulator_hints?.length ? (
                <Notice>
                  <span className="font-semibold">
                    {attrs.emulator_hints.length} weak automation indicator
                    {attrs.emulator_hints.length === 1 ? "" : "s"}:
                  </span>
                  <ul className="mt-1 ml-4 list-disc space-y-0.5">
                    {attrs.emulator_hints.map((h, i) => (
                      <li key={i}>{h}</li>
                    ))}
                  </ul>
                  <p className="mt-1.5 opacity-80">
                    None is evidence on its own — a laptop browser trips
                    several of these legitimately.
                  </p>
                </Notice>
              ) : null}
              <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-xs">
                <Attr label="Platform" value={attrs.platform} />
                <Attr label="Screen" value={attrs.screen} />
                <Attr label="Viewport" value={attrs.viewport} />
                <Attr
                  label="Pixel ratio"
                  value={attrs.pixel_ratio ? `${attrs.pixel_ratio}×` : null}
                />
                <Attr label="Timezone" value={attrs.timezone} />
                <Attr
                  label="UTC offset"
                  value={
                    attrs.tz_offset_min === null
                      ? null
                      : `${-attrs.tz_offset_min / 60} h`
                  }
                />
                <Attr label="Language" value={attrs.languages || attrs.language} />
                <Attr
                  label="CPU cores"
                  value={attrs.cpu_cores ? String(attrs.cpu_cores) : null}
                />
                <Attr
                  label="Memory"
                  value={
                    attrs.device_memory_gb ? `${attrs.device_memory_gb} GB` : null
                  }
                />
                <Attr
                  label="Touch points"
                  value={
                    attrs.touch_points === null ? null : String(attrs.touch_points)
                  }
                />
                <Attr label="GPU" value={attrs.gpu_renderer || attrs.gpu_vendor} />
                <Attr label="Canvas hash" value={attrs.canvas_hash} mono />
                <Attr label="WebGL hash" value={attrs.webgl_hash} mono />
              </dl>
              <details className="mt-2.5">
                <summary className="cursor-pointer text-[11px] text-[var(--faint)]">
                  User agent
                </summary>
                <p className="mt-1 break-all font-mono text-[11px] text-[var(--muted)]">
                  {attrs.user_agent || "not reported"}
                </p>
              </details>
            </Card>
          ) : null}

          {data.payee ? (
            <Card title="Payee">
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-xs">
                <dt className="text-[var(--faint)]">Account</dt>
                <dd>
                  <AccountLink id={data.payee.account_id} />
                </dd>
                <dt className="text-[var(--faint)]">Opened</dt>
                <dd className="font-mono">{data.payee.opened_at}</dd>
                <dt className="text-[var(--faint)]">Type</dt>
                <dd>
                  {data.payee.account_type}
                  {data.payee.merchant_registered
                    ? " · registered merchant"
                    : ""}
                </dd>
                <dt className="text-[var(--faint)]">
                  Investigation priority
                </dt>
                <dd>
                  {data.payee.priority === null ? (
                    <NoData label="not scored" />
                  ) : (
                    <span className="flex items-center gap-2">
                      <span className="font-mono">{data.payee.priority}</span>
                      <BandTag band={data.payee.band} />
                    </span>
                  )}
                </dd>
              </dl>
              <p className="mt-2 text-[11px] text-[var(--faint)]">
                The payee&apos;s own priority comes from account-level analysis
                over the whole population, computed independently of this
                payment.
              </p>
            </Card>
          ) : null}

          <Card
            title={`Checks that ran and found nothing (${passed.length})`}
            action={
              passed.length > 6 ? (
                <button
                  className="text-[11px] text-[var(--accent)] hover:underline"
                  onClick={() => setShowAllChecks((v) => !v)}
                >
                  {showAllChecks ? "show fewer" : `show all ${passed.length}`}
                </button>
              ) : undefined
            }
          >
            <p className="mb-2 text-[11px] text-[var(--faint)]">
              Recorded because &ldquo;we looked and it was ordinary&rdquo; is a
              different claim from &ldquo;we did not look&rdquo;.
            </p>
            <ul className="space-y-1.5">
              {shown.map((c: Check, i: number) => (
                <li
                  key={`${c.code}-${i}`}
                  className="flex gap-2 text-xs text-[var(--muted)]"
                >
                  <span className="text-[var(--ok)]" aria-hidden>
                    ✓
                  </span>
                  <span>{c.text}</span>
                </li>
              ))}
            </ul>
            {fired.length > 0 ? (
              <p className="mt-3 border-t border-[var(--border)] pt-2 text-[11px] text-[var(--faint)]">
                {fired.length} further check{fired.length === 1 ? "" : "s"} did
                fire and appear in the ranked reasons above.
              </p>
            ) : null}
          </Card>

          {data.limitations?.length ? (
            <Card title="Limitations">
              <ul className="space-y-1.5">
                {data.limitations.map((l, i) => (
                  <li key={i} className="flex gap-2 text-xs">
                    <span className="text-[var(--faint)]" aria-hidden>
                      —
                    </span>
                    <span>{l}</span>
                  </li>
                ))}
              </ul>
            </Card>
          ) : null}
        </div>
      </div>

      <Disclaimer text={data.disclaimer} />
    </div>
  );
}

/** One reported attribute. Renders an explicit absence rather than a blank:
 *  a field the browser declined to answer is information too. */
function Attr({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: string | null | undefined;
  mono?: boolean;
}) {
  return (
    <>
      <dt className="text-[var(--faint)]">{label}</dt>
      <dd className={mono ? "font-mono break-all" : "break-words"}>
        {value ? (
          value
        ) : (
          <span className="italic text-[var(--faint)]">not reported</span>
        )}
      </dd>
    </>
  );
}

function TxnHeader({
  t,
}: {
  t: {
    transaction_id: string;
    at: string;
    src_account_id: string;
    dst_account_id: string;
    amount_paise: number;
    channel: string;
    txn_type: string;
    status: string;
    note: string | null;
  };
}) {
  return (
    <Card>
      <div className="flex flex-wrap items-baseline justify-between gap-3">
        <div>
          <h1 className="font-mono text-[15px] font-semibold">
            {t.transaction_id}
          </h1>
          <p className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-[var(--faint)]">
            <AccountLink id={t.src_account_id} />
            <span aria-hidden>→</span>
            <AccountLink id={t.dst_account_id} />
            <span>· {t.channel}</span>
            <span>· {t.txn_type}</span>
            <span>· {t.status}</span>
          </p>
        </div>
        <div className="text-right">
          <span className="block font-mono text-[20px] font-semibold">
            {rupees(t.amount_paise)}
          </span>
          <span className="block text-xs text-[var(--faint)]">{t.at}</span>
        </div>
      </div>
      {t.note ? (
        <p className="mt-2 border-t border-[var(--border)] pt-2 text-xs text-[var(--muted)]">
          &ldquo;{t.note}&rdquo;
        </p>
      ) : null}
      <div className="mt-3 flex gap-2">
        <Link
          href={`/trace?seed=${encodeURIComponent(t.transaction_id)}`}
          className="rounded border border-[var(--border)] px-2.5 py-1 text-xs hover:border-[var(--accent)] hover:text-[var(--accent)]"
        >
          Trace funds
        </Link>
        <Link
          href={`/network/${encodeURIComponent(t.dst_account_id)}`}
          className="rounded border border-[var(--border)] px-2.5 py-1 text-xs hover:border-[var(--accent)] hover:text-[var(--accent)]"
        >
          Expand payee network
        </Link>
      </div>
    </Card>
  );
}

/** Where on the Rules page a reason's source is explained, if anywhere.
 *  `txn:mule_chain` → `mule_chain`; every access-policy refusal → the policy
 *  section; account rules keep their own id. */
function ruleAnchor(source: string): string | null {
  if (source.startsWith("policy:")) return "access_policy";
  if (source.startsWith("txn:")) return source.slice(4);
  if (/^RULE-\d+$/.test(source)) return source;
  return null;
}
