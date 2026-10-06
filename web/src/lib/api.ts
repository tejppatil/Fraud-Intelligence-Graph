import useSWR, { type SWRResponse } from "swr";
import type {
  AccessPolicy,
  AccountDetail,
  Envelope,
  IssuedLogin,
  MuleChain,
  RulesCatalogue,
  Evaluation,
  LiveFeed,
  IntelResult,
  NetworkResult,
  QueueRow,
  HeldQueue,
  Summary,
  TraceResult,
  TxnDetail,
} from "./types";

/** In development the Next.js dev server proxies /api to FastAPI (see
 *  next.config.ts). Set NEXT_PUBLIC_API_URL to point at a different backend. */
const BASE = process.env.NEXT_PUBLIC_API_URL ?? "";

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

/* ---------------------------------------------------------------- session
 *
 * The workbench API answers questions about identifiable people, so every
 * request to it carries an investigator's bearer token. It is attached here,
 * in the two functions every call goes through, rather than at each call site:
 * a header that has to be remembered is a header that will be forgotten, and
 * the request it is forgotten on is the one that fails open.
 *
 * The token lives in sessionStorage, not localStorage. localStorage survives
 * the tab, the browser restart and the person walking away from the machine;
 * sessionStorage does not, which is the right lifetime for a credential that
 * can release somebody's held payment. Signing in again after a restart is the
 * cost, and it is the correct trade.
 */
const TOKEN_KEY = "fig-workbench-token";

export interface Investigator {
  investigator_id: string;
  username: string;
  display_name: string;
  role: string;
}

/** In-memory mirror of the stored token.
 *
 *  Server-side rendering has no sessionStorage at all, and a private window
 *  can throw on access rather than return null, so every read is guarded and
 *  the application has to work when it comes back empty. */
let memoryToken: string | null = null;

export function readToken(): string | null {
  if (memoryToken) return memoryToken;
  if (typeof window === "undefined") return null;
  try {
    memoryToken = window.sessionStorage.getItem(TOKEN_KEY);
  } catch {
    memoryToken = null;
  }
  return memoryToken;
}

type Listener = () => void;
const listeners = new Set<Listener>();

/** The Shell subscribes, so that a token disappearing -- including because a
 *  request came back 401 halfway through an investigation -- puts the sign-in
 *  panel up without anything having to poll for it. */
export function onSessionChange(fn: Listener): () => void {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

export function writeToken(value: string | null): void {
  memoryToken = value;
  if (typeof window !== "undefined") {
    try {
      if (value) window.sessionStorage.setItem(TOKEN_KEY, value);
      else window.sessionStorage.removeItem(TOKEN_KEY);
    } catch {
      /* private mode: the token lives in memory for this tab only */
    }
  }
  listeners.forEach((fn) => fn());
}

function authHeaders(extra?: Record<string, string>): Record<string, string> {
  const token = readToken();
  const base: Record<string, string> = { ...(extra ?? {}) };
  if (token) base.Authorization = `Bearer ${token}`;
  return base;
}

async function detailOf(res: Response, fallback: string): Promise<string> {
  try {
    const body = await res.json();
    return typeof body.detail === "string" ? body.detail : fallback;
  } catch {
    return fallback;
  }
}

/** Turn a 401 into a signed-out state rather than an error banner.
 *
 *  A session can end mid-investigation: it expires, a supervisor revokes it,
 *  the backend restarts against a different database. Clearing the token makes
 *  the Shell put the sign-in panel over the top of whatever was on screen, so
 *  signing back in returns the investigator to the view they were reading
 *  rather than to the dashboard. */
async function guard(res: Response): Promise<void> {
  if (res.status !== 401) return;
  writeToken(null);
  throw new ApiError(await detailOf(res, "Your session has ended."), 401);
}

export async function fetcher<T>(path: string): Promise<Envelope<T>> {
  const res = await fetch(`${BASE}${path}`, {
    cache: "no-store",
    headers: authHeaders(),
  });
  await guard(res);
  if (!res.ok) {
    throw new ApiError(await detailOf(res, res.statusText), res.status);
  }
  return res.json();
}

/* --------------------------------------------------------------- sign-in */
export async function signIn(
  username: string,
  password: string,
): Promise<Investigator> {
  const res = await fetch(`${BASE}/api/investigator/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new ApiError(await detailOf(res, res.statusText), res.status);
  }
  const body = await res.json();
  writeToken(body.token);
  return body as Investigator;
}

export async function signOut(): Promise<void> {
  const token = readToken();
  writeToken(null);
  if (!token) return;
  try {
    /* Revoked on the server as well as forgotten here. Dropping the token
       locally alone leaves a live session behind that a copy could still use. */
    await fetch(`${BASE}/api/investigator/logout`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });
  } catch {
    /* signing out locally is the part that must not fail */
  }
}

export interface DemoAccount {
  username: string;
  display_name: string;
  role: string;
  password: string;
  can: string;
}

export interface SignInStatus {
  bootstrap_needed: boolean;
  demo_mode: boolean;
  demo_accounts: DemoAccount[];
}

/** What the sign-in panel needs before anyone has signed in.
 *
 *  Two things, both narrow. Whether any account exists at all, so a fresh
 *  installation can be told from a wrong password instead of rejecting
 *  everything and explaining nothing. And, only when the backend is running in
 *  demonstration mode, the roster of demo sign-ins it created for the purpose.
 *
 *  `demo_accounts` is empty in any deployment that has not set FIG_DEMO_MODE,
 *  and it never contains a real account even when it is set. */
export async function signInStatus(): Promise<SignInStatus> {
  const empty: SignInStatus = {
    bootstrap_needed: false,
    demo_mode: false,
    demo_accounts: [],
  };
  try {
    const res = await fetch(`${BASE}/api/investigator/status`, {
      cache: "no-store",
    });
    if (!res.ok) return empty;
    return { ...empty, ...(await res.json()) };
  } catch {
    return empty;
  }
}

export async function currentInvestigator(): Promise<Investigator | null> {
  if (!readToken()) return null;
  const res = await fetch(`${BASE}/api/investigator/me`, {
    cache: "no-store",
    headers: authHeaders(),
  });
  if (res.status === 401) {
    writeToken(null);
    return null;
  }
  if (!res.ok) return null;
  return (await res.json()) as Investigator;
}

const opts = { revalidateOnFocus: false, shouldRetryOnError: false } as const;

export function useSummary(): SWRResponse<Envelope<Summary>, ApiError> {
  return useSWR<Envelope<Summary>, ApiError>("/api/summary", fetcher, opts);
}

/** Every rule and check, in words. Static between deployments, so fetched once. */
export function useRules(): SWRResponse<Envelope<RulesCatalogue>, ApiError> {
  return useSWR<Envelope<RulesCatalogue>, ApiError>("/api/rules", fetcher, opts);
}

/** The access policy as configured, with how many payments it refused today. */
export function usePolicy(): SWRResponse<Envelope<AccessPolicy>, ApiError> {
  return useSWR<Envelope<AccessPolicy>, ApiError>("/api/policy", fetcher, {
    ...opts,
    refreshInterval: 10_000,
  });
}

/** Mule chains, polled like the live feed: a chain forms while you watch. */
export function useChains(
  paused = false,
): SWRResponse<Envelope<{ chains: MuleChain[] }>, ApiError> {
  return useSWR<Envelope<{ chains: MuleChain[] }>, ApiError>(
    "/api/chains?limit=50",
    fetcher,
    { ...opts, refreshInterval: paused ? 0 : 2000 },
  );
}

/** Issue a FigPay login for an existing account. The PIN in the answer is
 *  the only copy there will ever be: the server keeps only its hash. */
export async function issueAppLogin(
  accountId: string,
  reissue = false,
): Promise<IssuedLogin> {
  const res = await fetch(`${BASE}/api/investigator/app-logins`, {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ account_id: accountId, reissue }),
  });
  await guard(res);
  if (!res.ok) {
    throw new ApiError(await detailOf(res, res.statusText), res.status);
  }
  return res.json();
}

export function useQueue(params: {
  limit: number;
  band?: string;
  q?: string;
  rule?: string;
}): SWRResponse<Envelope<QueueRow[]>, ApiError> {
  const search = new URLSearchParams({ limit: String(params.limit) });
  if (params.band) search.set("band", params.band);
  if (params.q) search.set("q", params.q);
  if (params.rule) search.set("rule", params.rule);
  return useSWR<Envelope<QueueRow[]>, ApiError>(
    `/api/queue?${search}`,
    fetcher,
    opts,
  );
}

export function useAccount(
  id: string | null,
): SWRResponse<Envelope<AccountDetail>, ApiError> {
  return useSWR<Envelope<AccountDetail>, ApiError>(
    id ? `/api/accounts/${encodeURIComponent(id)}` : null,
    fetcher,
    opts,
  );
}

export function useTrace(
  params: {
    seed: string;
    depth: number;
    window: number;
    policy: string;
    direction: string;
  } | null,
): SWRResponse<Envelope<TraceResult>, ApiError> {
  const key = params?.seed
    ? `/api/trace?${new URLSearchParams({
        seed: params.seed,
        depth: String(params.depth),
        window: String(params.window),
        policy: params.policy,
        direction: params.direction,
      })}`
    : null;
  return useSWR<Envelope<TraceResult>, ApiError>(key, fetcher, opts);
}

export function useNetwork(
  id: string | null,
  moneyHops: number,
): SWRResponse<Envelope<NetworkResult>, ApiError> {
  return useSWR<Envelope<NetworkResult>, ApiError>(
    id
      ? `/api/network/${encodeURIComponent(id)}?money_hops=${moneyHops}&limit=70`
      : null,
    fetcher,
    opts,
  );
}

export function useEvaluation(): SWRResponse<Envelope<Evaluation>, ApiError> {
  return useSWR<Envelope<Evaluation>, ApiError>("/api/evaluate", fetcher, opts);
}

export function useIntel(): SWRResponse<Envelope<IntelResult>, ApiError> {
  return useSWR<Envelope<IntelResult>, ApiError>("/api/intel", fetcher, opts);
}

/* ---------------------------------------------------------------- live API
 * The live acquisition endpoints return their payload directly rather than
 * inside the `{data, as_of, completeness}` envelope the analytical endpoints
 * use. The envelope exists to state a data cut-off and a truncation status;
 * for a feed of events that are, by definition, current and complete, it would
 * assert nothing. */
async function plainFetcher<T>(path: string): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    cache: "no-store",
    headers: authHeaders(),
  });
  await guard(res);
  if (!res.ok) {
    throw new ApiError(await detailOf(res, res.statusText), res.status);
  }
  return res.json();
}

/** Poll interval for the live feed, in milliseconds. Two seconds is fast
 *  enough that a payment made on a phone appears while the phone is still in
 *  the presenter's hand, and slow enough not to hammer a SQLite database that
 *  is also running whole-population rescores. */
const LIVE_REFRESH_MS = 2000;

export function useLiveFeed(params: {
  limit?: number;
  action?: string;
  paused?: boolean;
}): SWRResponse<LiveFeed, ApiError> {
  const search = new URLSearchParams({ limit: String(params.limit ?? 60) });
  if (params.action) search.set("action", params.action);
  return useSWR<LiveFeed, ApiError>(
    `/api/live/feed?${search}`,
    plainFetcher,
    { ...opts, refreshInterval: params.paused ? 0 : LIVE_REFRESH_MS },
  );
}

export function useTransaction(
  id: string | null,
): SWRResponse<TxnDetail, ApiError> {
  return useSWR<TxnDetail, ApiError>(
    id ? `/api/live/transactions/${encodeURIComponent(id)}` : null,
    plainFetcher,
    opts,
  );
}

/** The queue of payments the platform stopped and reserved.
 *
 *  Polled on the same interval as the live feed: every row is somebody's money
 *  sitting still, and how long it has been sitting is the cost of a wrong hold.
 */
export function useHeldQueue(paused = false): SWRResponse<HeldQueue, ApiError> {
  return useSWR<HeldQueue, ApiError>("/api/live/held", plainFetcher, {
    ...opts,
    refreshInterval: paused ? 0 : LIVE_REFRESH_MS,
  });
}

/** Release or reject a held payment.
 *
 *  There is no reviewer argument, and that is the point. Who acted is resolved
 *  from the bearer token by the server and written into `txn_reviews` there.
 *  A client that could name the reviewer could name anybody, which is what
 *  made the audit trail a free-text field before this endpoint required a
 *  session. */
export async function reviewHeld(
  transactionId: string,
  action: "release" | "reject",
  reason: string,
): Promise<{ status: string; reviewer: string }> {
  const res = await fetch(
    `${BASE}/api/live/held/${encodeURIComponent(transactionId)}/${action}`,
    {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ reason }),
    },
  );
  await guard(res);
  if (!res.ok) {
    throw new ApiError(await detailOf(res, res.statusText), res.status);
  }
  return res.json();
}

/** Measured decision latency, read back out of `txn_decisions`.
 *
 *  The authorisation claim is an ordering claim -- the decision happens before
 *  the money moves -- and an ordering claim with no measured distribution
 *  behind it is a design intention rather than a result. */
export function useLatency(): SWRResponse<LatencyReport, ApiError> {
  return useSWR<LatencyReport, ApiError>(
    "/api/live/latency",
    plainFetcher,
    opts,
  );
}

export interface LatencyBucket {
  count: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  max_ms: number;
}

export interface LatencyReport {
  budget_ms: number;
  policy_version: string;
  overall: LatencyBucket;
  by_outcome: Record<string, LatencyBucket>;
  over_budget: number;
  over_budget_share: number;
  decided_while_degraded: number;
  basis: string;
}
