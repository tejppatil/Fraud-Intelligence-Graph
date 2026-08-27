import useSWR, { type SWRResponse } from "swr";
import type {
  AccountDetail,
  Envelope,
  Evaluation,
  IntelResult,
  NetworkResult,
  QueueRow,
  Summary,
  TraceResult,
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

export async function fetcher<T>(path: string): Promise<Envelope<T>> {
  const res = await fetch(`${BASE}${path}`, { cache: "no-store" });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = body.detail ?? detail;
    } catch {
      /* response was not JSON */
    }
    throw new ApiError(detail, res.status);
  }
  return res.json();
}

const opts = { revalidateOnFocus: false, shouldRetryOnError: false } as const;

export function useSummary(): SWRResponse<Envelope<Summary>, ApiError> {
  return useSWR<Envelope<Summary>, ApiError>("/api/summary", fetcher, opts);
}

export function useQueue(params: {
  limit: number;
  band?: string;
  q?: string;
}): SWRResponse<Envelope<QueueRow[]>, ApiError> {
  const search = new URLSearchParams({ limit: String(params.limit) });
  if (params.band) search.set("band", params.band);
  if (params.q) search.set("q", params.q);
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
