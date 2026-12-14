import { StatusCard } from "../components/StatusCard";
import { useHealth, useReady } from "../hooks/useSystemStatus";

export function SystemStatusPage() {
  const health = useHealth();
  const ready = useReady();

  return (
    <main className="mx-auto max-w-3xl p-6">
      <h1 className="text-2xl font-bold">NetSentinel AI</h1>
      <p className="mt-1 text-slate-400">
        Foundation skeleton (Phase 2). Login, dashboard and alert pages arrive in Phase 5. This page
        shows live backend status only; no traffic or detection data is displayed or simulated.
      </p>

      <div className="mt-6 grid gap-4 sm:grid-cols-2">
        {health.isPending ? (
          <StatusCard title="API liveness" tone="neutral" headline="Checking…" />
        ) : health.isError ? (
          <StatusCard title="API liveness" tone="bad" headline="Unavailable">
            {health.error.message}
          </StatusCard>
        ) : (
          <StatusCard title="API liveness" tone="ok" headline="Alive">
            Version {health.data.version}
          </StatusCard>
        )}

        {ready.isPending ? (
          <StatusCard title="Readiness" tone="neutral" headline="Checking…" />
        ) : ready.isError ? (
          <StatusCard title="Readiness" tone="bad" headline="Unavailable">
            {ready.error.message}
          </StatusCard>
        ) : (
          <StatusCard
            title="Readiness"
            tone={ready.data.status === "ready" ? "ok" : "warn"}
            headline={ready.data.status === "ready" ? "Ready" : "Not ready"}
          >
            Database: {ready.data.checks.database} · Migrations: {ready.data.checks.migrations}
          </StatusCard>
        )}
      </div>
    </main>
  );
}
