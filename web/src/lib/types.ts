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
  /** false means no telemetry existed, so nothing could be evaluated */
  available: boolean;
  /** true means the checks ran and found nothing unusual — which is a
   *  different statement from having no data, and must not look the same */
  clean?: boolean;
}

export interface DeviceAttributes {
  user_agent: string | null;
  platform: string | null;
  screen: string | null;
  viewport: string | null;
  pixel_ratio: number | null;
  timezone: string | null;
  tz_offset_min: number | null;
  language: string | null;
  languages: string | null;
  cpu_cores: number | null;
  device_memory_gb: number | null;
  touch_points: number | null;
  gpu_vendor: string | null;
  gpu_renderer: string | null;
  canvas_hash: string | null;
  webgl_hash: string | null;
  emulator_hint: number;
  emulator_hints: string[];
  first_seen: string;
  last_seen: string;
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

/* --------------------------------------------------------------- live feed */
/** What the platform recommends happens next. Deliberately not a verdict:
 *  there is no field anywhere in the schema that asserts fraud, and `HOLD`
 *  means "a person should look", not "this was fraud". */
export type Action = "CLEAR" | "MONITOR" | "REVIEW" | "HOLD";

export interface FeedRow {
  assessment_id: string;
  transaction_id: string;
  action: Action;
  /** What the platform actually did, which is not the same statement as the
   *  advisory `action`. An assessment at priority 97 recommends HOLD while the
   *  policy DECLINES outright, and a reader shown only the action goes looking
   *  for that payment in the held queue -- where it correctly is not, because
   *  no money was reserved. None moved at all. */
  decision: "AUTHORISED" | "HELD" | "DECLINED" | null;
  ledger_status: string | null;
  confidence: number;
  priority: number;
  band: Band;
  origin: "OBSERVED" | "SIMULATED";
  src_account_id: string;
  dst_account_id: string;
  amount_paise: number;
  channel: string;
  note: string | null;
  device_id: string | null;
  ip_id: string | null;
  auth_method: string | null;
  factor_count: number;
  top_factor: string | null;
  checks_run: number;
  components_evaluated: number;
  components_total: number;
  at: string;
}

export interface RescoreState {
  pending: number;
  running: boolean;
  runs?: number;
  last: {
    scored?: number;
    seconds?: number;
    ruleset_version?: string;
    error?: string;
  } | null;
}

export interface LiveFeed {
  rows: FeedRow[];
  counts: Partial<Record<Action, number>>;
  total: number;
  rescore: RescoreState;
}

/* ------------------------------------------------- transaction assessment */
/** A test that was evaluated. `fired: false` is a positive statement that the
 *  check ran and found nothing unusual — not an absence of information. */
export interface Check {
  code: string;
  fired: boolean;
  text: string;
  values: Record<string, unknown>;
}

export interface TxnAssessment {
  assessment_id: string;
  action: Action;
  confidence: number;
  priority_score: number;
  band: Band;
  components: Record<string, Component>;
  factors: Signal[];
  checks: Check[];
  evidence_ids: string[];
  origin: "OBSERVED" | "SIMULATED";
  model_version: string | null;
  ruleset_version: string;
  as_of: string;
}

export interface TxnDetail {
  transaction: {
    transaction_id: string;
    at: string;
    ts_epoch: number;
    src_account_id: string;
    dst_account_id: string;
    amount_paise: number;
    channel: string;
    txn_type: string;
    status: string;
    note: string | null;
    evidence_id: string | null;
  };
  session: {
    session_id: string;
    started_at: string;
    auth_method: string | null;
    auth_result: string | null;
    txn_count: number;
  } | null;
  device: {
    device_id: string;
    fingerprint_hash: string;
    os: string | null;
    model_class: string | null;
    app_version: string | null;
    population_share: number | null;
    first_seen: string | null;
    last_seen: string | null;
    attributes: DeviceAttributes | null;
  } | null;
  ip: {
    ip_id: string;
    ip_address: string;
    asn: string | null;
    isp: string | null;
    network_type: string | null;
    cgnat_suspected: boolean;
    geo_country: string | null;
    geo_region: string | null;
    geo_city: string | null;
  } | null;
  payee: {
    account_id: string;
    opened_at: string;
    account_type: string;
    merchant_registered: boolean;
    status: string;
    priority: number | null;
    band: Band | null;
  } | null;
  assessed: boolean;
  assessment?: TxnAssessment;
  limitations?: string[];
  disclaimer: string;
}

/* ------------------------------------------------------- authorisation */
/** What the platform did about a payment. Binding, not advisory. */
export type Outcome = "AUTHORISED" | "HELD" | "DECLINED";

export interface HeldPayment {
  transaction_id: string;
  decision_id: string;
  src_account_id: string;
  dst_account_id: string;
  amount_paise: number;
  channel: string;
  note: string | null;
  priority: number;
  band: Band;
  confidence: number;
  policy_version: string;
  degraded: boolean;
  reasons: Signal[];
  top_reason: string | null;
  held_at: string;
  held_for_seconds: number;
}

export interface HeldQueue {
  rows: HeldPayment[];
  total: number;
  reserved_paise: number;
}

/* ------------------------------------------------------- rules and policy */
export interface RuleEntry {
  rule_id: string;
  version: number;
  name: string;
  component: string;
  severity: string;
  contribution: number;
  conditions: string[];
  suppressions: string[];
  explanation: string;
  fires: number;
}

export interface CheckEntry {
  code: string;
  component: string;
  description: string;
  weight: number;
  hard_block: boolean;
}

export interface RulesCatalogue {
  ruleset_version: string;
  thresholds: { hold_at: number; decline_at: number };
  rules: RuleEntry[];
  checks: CheckEntry[];
}

export interface AccessPolicy {
  block_anonymisers: boolean;
  allowed_countries: string[];
  hold_unknown_country: boolean;
  trusted_proxy: "none" | "cloudflare";
  provider: string;
  detection_source: string;
  vpn_detection: "FULL" | "LIMITED";
  blocks_24h: Record<"GEO_BLOCKED" | "ANONYMISER_BLOCKED" | "GEO_UNKNOWN", number>;
}

/* ------------------------------------------------------------------ chains */
export interface ChainHop {
  transaction_id: string | null;
  src: string;
  dst: string;
  amount_paise: number;
  at: string;
  device_id: string | null;
  device_label: string | null;
  method: "REGISTERED" | "ADDED" | null;
  outcome: "AUTHORISED" | "HELD" | "DECLINED" | null;
  fired: string[];
}

export interface MuleChain {
  chain_id: string;
  transaction_id: string;
  length: number;
  total_paise: number;
  first_at: string;
  last_at: string;
  outcome: "AUTHORISED" | "HELD" | "DECLINED" | null;
  added_hops: number;
  shared_phone: boolean;
  truncated: boolean;
  hops: ChainHop[];
}

/* ----------------------------------------------------------- issued logins */
export interface IssuedLogin {
  account_id: string;
  user_id: string;
  phone: string;
  pin: string;
  vpa: string | null;
  reissued: boolean;
}
