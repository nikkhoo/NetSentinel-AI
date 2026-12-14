// Hand-written for Phase 2 (two endpoints). Replaced by types generated from OpenAPI in task P5-T12.

export interface HealthResponse {
  status: "ok";
  version: string;
}

export interface ReadyResponse {
  status: "ready" | "not_ready";
  checks: {
    database: "ok" | "unreachable";
    migrations: "ok" | "behind" | "unknown";
  };
}

/** RFC 7807 problem details returned by the backend on errors. */
export interface Problem {
  title: string;
  status: number;
  detail?: string;
  request_id?: string | null;
}
