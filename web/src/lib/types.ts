/** Types mirroring the FIG API contract.
 *
 * Two fields appear on every response and are load-bearing rather than
 * decorative: `as_of` states the data cut-off, and `completeness` states
 * whether the result was truncated. An interface that hides either is not
 * honest about what it is showing.
 */

export type Band = "CRITICAL" | "HIGH" | "ELEVATED" | "MODERATE" | "LOW";

export interface Completeness {
  complete: boolean;
  branches_truncated?: number;
  hubs_suppressed?: number;
  nodes_truncated?: number;
  accounts_truncated?: number;
}

export interface Envelope<T> {
  data: T;
  as_of: string | null;
  completeness: Completeness;
}

export interface Truth {
  role: string;
  network: string | null;
}

/* ------------------------------------------------------------------ summary */
export interface Summary {
  counts: Record<string, number>;
  bands: Partial<Record<Band, number>>;
  alerts: Record<string, number>;
  top_rules: { rule_id: string; fires: number }[];
  ruleset_version: string | null;
  flagged_inflow_paise: number;
  has_ground_truth: boolean;
}

/* -------------------------------------------------------------------- queue */
export interface QueueRow {
  account: string;
  priority: number;
  band: Band;
  corroboration: number;
  signal_count: number;
  top_signal: string | null;
  top_source: string | null;
  as_of: string;
  truth: Truth | null;
}

/* ------------------------------------------------------------------ account */
export interface Signal {
  source: string;
  component: string;
  contribution: number;
  text: string;
  values: Record<string, unknown>;
  suppressed_by: string | null;
}

export interface Component {
  score: number | null;
  weight: number;
  available: boolean;
}

export interface Movement {
  txn: string;
  direction: "IN" | "OUT";
  counterparty: string;
  amount_paise: number;
  ts: string;
  channel: string;
}

export interface AccountDetail {
  account: string;
  meta: {
    institution: string;
    account_type: string;
    opened: string;
    status: string;
    merchant_registered: boolean;
    kyc_tier: number | null;
  };
  scored: boolean;
  priority: number | null;
  band: Band | null;
  corroboration: number;
  components: Record<string, Component>;
  signals: Signal[];
  ruleset_version: string | null;
  profile: Record<string, number | string | null>;
  rule_hits: {
    rule_id: string;
    contribution: number;
    explanation: string;
    values: Record<string, unknown>;
  }[];
  history: { priority: number; band: Band; as_of: string }[];
  flows: {
    in: { count: number; value_paise: number; counterparties: number };
    out: { count: number; value_paise: number; counterparties: number };
    recent: Movement[];
  };
  truth: Truth | null;
  disclaimer: string;
}

/* -------------------------------------------------------------------- trace */
export interface TraceEdge {
  txn_id: string;
  from: string;
  to: string;
  amount_paise: number;
  carried_paise: number;
  ts: string;
  channel: string;
}

export interface TraceNode {
  account: string;
  carried_paise: number;
  t_in: string;
  depth: number;
  via_txn: string | null;
  parent: string | null;
  retention_seconds: number | null;
  fraction_of_parent: number;
  terminal_reason: string | null;
}

export interface TraceResult {
  trace_id: string;
  direction: string;
  seed: { type: string; id: string };
  /** The attribution policy is part of the result, not a setting: a trace
   *  without a stated policy is meaningless because commingled funds have no
   *  single correct attribution. */
  policy: "FIFO" | "PRORATA" | "MAXIMAL" | "BOTTLENECK";
  parameters: Record<string, number>;
  summary: {
    accounts_touched: number;
    hops: number;
    seed_amount_paise: number;
    total_traced_paise: number;
    traced_fraction: number;
    median_retention_seconds: number | null;
    terminal_cashout_fraction: number;
    terminal_reasons: Record<string, number>;
  };
  nodes: TraceNode[];
  edges: TraceEdge[];
  completeness: Completeness;
}

/* ------------------------------------------------------------------ network */
export type Via = "SEED" | "MONEY" | "INFRASTRUCTURE" | "INFRASTRUCTURE_THEN_MONEY";

export interface NetworkNode {
  id: string;
  priority: number | null;
  band: Band | null;
  via: Via;
  links: string[];
  truth: Truth | null;
}

export interface NetworkEdge {
  source: string;
  target: string;
  type: "MONEY" | "DEVICE" | "IP";
  amount_paise?: number;
  ts?: string;
  via?: string[];
}

export interface NetworkResult {
  seed: string;
  nodes: NetworkNode[];
  edges: NetworkEdge[];
  counts: {
    money_only: number;
    infrastructure_only: number;
    total_reached: number;
  };
}

/* --------------------------------------------------------------- evaluation */
export interface Evaluation {
  scored_accounts: number;
  positive_accounts: number;
  prevalence: number;
  pr_auc: number;
  precision_at_k: Record<string, number>;
  recall_at_k: Record<string, number>;
  network_recall_at_k: Record<string, number>;
  role_recall_at_k: Record<string, Record<string, number>>;
  band_precision: Record<
    string,
    { accounts: number; true_positives: number; precision: number }
  >;
  false_positive_composition: Record<string, number>;
  recall_by_sophistication: Record<string, number>;
  notes: string[];
  random_baseline: Record<string, number>;
}

/* -------------------------------------------------------------------- intel */
export interface IntelAccount {
  account: string;
  sessions: number;
  distinct_ips: number;
  distinct_devices: number;
  distinct_asns: number;
  countries: Record<string, number>;
  network_types: Record<string, number>;
  hosting_sessions: number;
  residential_proxy_sessions: number;
  anonymous_sessions: number;
  fraud_linked_sessions: number;
  first_seen: string;
  last_seen: string;
  span_days: number;
  ip_churn_per_day: number;
  shared_ip_count: number;
  observations: string[];
}

export interface ProxyPool {
  prefix: string;
  addresses_used: number;
  octet_range: string;
  density: number;
  asn: string | null;
  isp: string | null;
  country: string | null;
  sample: string[];
}

export interface IntelResult {
  accounts: Record<string, IntelAccount>;
  proxy_pools: ProxyPool[];
  total_accounts: number;
  shown: number;
}
