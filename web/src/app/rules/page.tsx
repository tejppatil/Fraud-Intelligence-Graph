"use client";

import Link from "next/link";
import { useEffect } from "react";
import { usePolicy, useRules } from "@/lib/api";
import { Card, ErrorState, Loading, Notice } from "@/components/ui";
import type { AccessPolicy, CheckEntry, RuleEntry } from "@/lib/types";

/** Every rule the platform applies, in words, in one place.
 *
 *  An investigator looking at a held payment is owed the rule that held it
 *  with its thresholds, not an identifier. Case and transaction pages link
 *  here by anchor (`/rules#RULE-005`, `/rules#mule_chain`), so each fired
 *  rule or check leads to the full statement of what it tests.
 *
 *  Three sections, in the order a payment meets them: the access policy runs
 *  first and can refuse outright; the payment-time checks score the payment;
 *  the account rules score the accounts behind it on the next analysis pass.
 */

const SEVERITY_TONE: Record<string, string> = {
  CRITICAL: "var(--crit)",
  HIGH: "var(--high)",
  MEDIUM: "var(--med)",
  LOW: "var(--muted)",
};

const COMPONENT_LABEL: Record<string, string> = {
  financial_behaviour: "Money movement",
  graph_structure: "Network position",
  digital_infra: "Device and sign-in",
  entity_linkage: "Shared identity",
  ip_origin: "Connection origin",
  external_intel: "External intelligence",
  access_policy: "Access policy",
};

const COUNTRY: Record<string, string> = { IN: "India" };

export default function RulesPage() {
  const rules = useRules();
  const policy = usePolicy();

  // Anchors only work once the section they point at has rendered, which
  // with client-side data is after the first paint. Scroll once it exists.
  const ready = Boolean(rules.data && policy.data);
  useEffect(() => {
    if (!ready || !window.location.hash) return;
    const el = document.getElementById(decodeURIComponent(window.location.hash.slice(1)));
    el?.scrollIntoView({ block: "start" });
    el?.focus({ preventScroll: true });
  }, [ready]);

  if (rules.error) return <ErrorState error={rules.error} />;
  if (policy.error) return <ErrorState error={policy.error} />;
  if (!rules.data || !policy.data) return <Loading what="Loading rules" />;

  const r = rules.data.data;
  const p = policy.data.data;

  return (
    <div className="space-y-4">
      <p className="max-w-3xl text-sm text-[var(--muted)]">
        Everything the platform applies to a payment, in the order it is
        applied. The access policy can refuse a payment outright; the checks
        and rules only weigh evidence. A payment is held for review at priority{" "}
        <strong className="font-mono text-[var(--text)]">{r.thresholds.hold_at}</strong>{" "}
        and declined at{" "}
        <strong className="font-mono text-[var(--text)]">{r.thresholds.decline_at}</strong>.
      </p>

      <PolicySection policy={p} />
      <ChecksSection checks={r.checks} />
      <RulesSection rules={r.rules} version={r.ruleset_version} />
    </div>
  );
}

/* ------------------------------------------------------------ access policy */
function PolicySection({ policy: p }: { policy: AccessPolicy }) {
  const countries = p.allowed_countries.map((c) => COUNTRY[c] ?? c).join(", ");
  const blocked = p.blocks_24h;
  const rows: { code: string; label: string; on: boolean; outcome: string; text: string; n: number }[] = [
    {
      code: "ANONYMISER_BLOCKED",
      label: "VPN, proxy, Tor or datacenter",
      on: p.block_anonymisers,
      outcome: "Declined",
      text: "A payment made over an anonymising connection is refused, however clean the rest of it looks.",
      n: blocked.ANONYMISER_BLOCKED,
    },
    {
      code: "GEO_BLOCKED",
      label: `Outside ${countries || "the allowed countries"}`,
      on: p.allowed_countries.length > 0,
      outcome: "Declined",
      text: "A payment made from any other country is refused.",
      n: blocked.GEO_BLOCKED,
    },
    {
      code: "GEO_UNKNOWN",
      label: "Country cannot be established",
      on: p.hold_unknown_country && p.allowed_countries.length > 0,
      outcome: "Held",
      text: "Held for a reviewer rather than assumed to be domestic.",
      n: blocked.GEO_UNKNOWN,
    },
  ];

  return (
    <section id="access_policy" tabIndex={-1} className="scroll-mt-20 outline-none">
      <Card title="1 · Access policy — applied first, can refuse outright">
        {p.vpn_detection === "LIMITED" && (
          <Notice>
            <strong>VPN detection is limited.</strong> No IPQualityScore key is
            configured, so VPNs are recognised only from a bundled list of known
            ranges ({p.provider}). A payment that passes is recorded as
            &ldquo;VPN check limited&rdquo;, never as &ldquo;not a VPN&rdquo;.
            Add <code className="font-mono">IPQUALITYSCORE_API_KEY</code> to{" "}
            <code className="font-mono">.env</code> for full detection.
          </Notice>
        )}
        <div className="mt-3 overflow-x-auto">
          <table className="w-full min-w-[560px] text-sm">
            <thead>
              <tr className="text-left text-[11px] uppercase tracking-wider text-[var(--muted)]">
                <th className="py-2 pr-3 font-semibold">Condition</th>
                <th className="py-2 pr-3 font-semibold">Result</th>
                <th className="py-2 pr-3 font-semibold">Status</th>
                <th className="py-2 text-right font-semibold">Last 24 h</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {rows.map((row) => (
                <tr key={row.code} className="align-top">
                  <td className="py-2.5 pr-3">
                    <div className="font-medium">{row.label}</div>
                    <div className="text-xs text-[var(--muted)]">{row.text}</div>
                    <div className="mt-0.5 font-mono text-[11px] text-[var(--faint)]">{row.code}</div>
                  </td>
                  <td className="py-2.5 pr-3">
                    <span
                      className="font-semibold"
                      style={{ color: row.outcome === "Declined" ? "var(--crit)" : "var(--high)" }}
                    >
                      {row.outcome}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3">
                    <span className={row.on ? "text-[var(--ok)]" : "text-[var(--faint)]"}>
                      {row.on ? "● on" : "○ off"}
                    </span>
                  </td>
                  <td className="py-2.5 text-right font-mono">{row.n}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <dl className="mt-4 grid gap-x-6 gap-y-2 text-xs sm:grid-cols-3">
          <div>
            <dt className="text-[var(--muted)]">Client address from</dt>
            <dd className="font-mono">
              {p.trusted_proxy === "cloudflare" ? "Cloudflare tunnel (verified)" : "direct connection"}
            </dd>
          </div>
          <div>
            <dt className="text-[var(--muted)]">Detection source</dt>
            <dd className="font-mono">{p.detection_source}</dd>
          </div>
          <div>
            <dt className="text-[var(--muted)]">VPN detection</dt>
            <dd
              className="font-mono font-semibold"
              style={{ color: p.vpn_detection === "FULL" ? "var(--ok)" : "var(--med)" }}
            >
              {p.vpn_detection}
            </dd>
          </div>
        </dl>
      </Card>
    </section>
  );
}

/* ---------------------------------------------------------- payment checks */
function ChecksSection({ checks }: { checks: CheckEntry[] }) {
  const scored = checks.filter((c) => !c.hard_block);
  return (
    <Card title="2 · Payment-time checks — score each payment as it is made">
      <p className="mb-3 text-xs text-[var(--muted)]">
        Points are on the rule scale (a strong signal is 16–30). Checks in the
        same group add together; groups are combined by a weighted average, so
        several independent groups agreeing counts for more than one group
        shouting.
      </p>
      <ul className="grid gap-3 md:grid-cols-2">
        {scored.map((c) => (
          <li
            key={c.code}
            id={c.code}
            tabIndex={-1}
            className="scroll-mt-20 rounded-lg border border-[var(--border)] p-3 outline-none target:border-[var(--accent)] target:bg-[var(--accent-soft)] focus:border-[var(--accent)]"
          >
            <div className="flex items-baseline justify-between gap-2">
              <span className="font-mono text-[13px] font-semibold">{c.code}</span>
              <span className="shrink-0 font-mono text-xs text-[var(--accent)]">
                +{c.weight.toFixed(0)}
              </span>
            </div>
            <div className="mt-0.5 text-[11px] uppercase tracking-wide text-[var(--faint)]">
              {COMPONENT_LABEL[c.component] ?? c.component}
            </div>
            <p className="mt-1.5 text-[13px] text-[var(--muted)]">{c.description}</p>
          </li>
        ))}
      </ul>
    </Card>
  );
}

/* ------------------------------------------------------------ account rules */
function RulesSection({ rules, version }: { rules: RuleEntry[]; version: string }) {
  return (
    <Card title={`3 · Account rules — score the accounts behind each payment · ruleset ${version}`}>
      <p className="mb-3 text-xs text-[var(--muted)]">
        Run over every account on each analysis pass. The count is how many
        accounts the rule is firing on now; it links to exactly those accounts
        in the queue. <em>Never fires on</em> lists the legitimate populations a
        rule is written to leave alone.
      </p>
      <ul className="space-y-3">
        {rules.map((rule) => (
          <li
            key={rule.rule_id}
            id={rule.rule_id}
            tabIndex={-1}
            className="scroll-mt-20 rounded-lg border border-[var(--border)] p-4 outline-none target:border-[var(--accent)] target:bg-[var(--accent-soft)] focus:border-[var(--accent)]"
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs text-[var(--accent)]">{rule.rule_id}</span>
                  <span
                    className="rounded border px-1.5 text-[10px] font-semibold uppercase tracking-wide"
                    style={{
                      color: SEVERITY_TONE[rule.severity] ?? "var(--muted)",
                      borderColor: SEVERITY_TONE[rule.severity] ?? "var(--border)",
                    }}
                  >
                    {rule.severity}
                  </span>
                  <span className="text-[11px] text-[var(--faint)]">
                    {COMPONENT_LABEL[rule.component] ?? rule.component} · +{rule.contribution.toFixed(0)}
                  </span>
                </div>
                <h3 className="mt-1 font-semibold">{rule.name}</h3>
              </div>
              {rule.fires > 0 ? (
                <Link
                  href={`/queue?rule=${encodeURIComponent(rule.rule_id)}`}
                  className="shrink-0 rounded-md border border-[var(--accent-line)] px-2.5 py-1 text-xs text-[var(--accent)] hover:bg-[var(--accent-soft)]"
                >
                  firing on {rule.fires} account{rule.fires === 1 ? "" : "s"} →
                </Link>
              ) : (
                <span className="shrink-0 text-xs text-[var(--faint)]">not firing</span>
              )}
            </div>
            <div className="mt-2 grid gap-3 text-xs sm:grid-cols-2">
              <div>
                <div className="mb-1 font-semibold text-[var(--muted)]">Fires when all of</div>
                <ul className="space-y-0.5 font-mono">
                  {rule.conditions.map((c) => (
                    <li key={c}>{c}</li>
                  ))}
                </ul>
              </div>
              {rule.suppressions.length > 0 && (
                <div>
                  <div className="mb-1 font-semibold text-[var(--muted)]">Never fires on</div>
                  <ul className="space-y-0.5 font-mono">
                    {rule.suppressions.map((c) => (
                      <li key={c}>{c}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}

