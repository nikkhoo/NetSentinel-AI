import type { HealthResponse, Problem, ReadyResponse } from "../types/api";

export const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "/api/v1";

export class ApiError extends Error {
  readonly status: number;
  readonly requestId?: string | null;

  constructor(message: string, status: number, requestId?: string | null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.requestId = requestId;
  }
}

async function request<T>(path: string, accept503 = false): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, { headers: { Accept: "application/json" } });
  } catch {
    throw new ApiError("Cannot reach the API", 0);
  }
  // /system/ready answers 503 with a useful JSON body when not ready.
  if (response.ok || (accept503 && response.status === 503)) {
    return (await response.json()) as T;
  }
  let problem: Partial<Problem> = {};
  try {
    problem = (await response.json()) as Problem;
  } catch {
    /* non-JSON error body */
  }
  throw new ApiError(
    problem.title ?? `Request failed (${response.status})`,
    response.status,
    problem.request_id,
  );
}

export const getHealth = () => request<HealthResponse>("/system/health");
export const getReady = () => request<ReadyResponse>("/system/ready", true);
