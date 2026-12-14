import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SystemStatusPage } from "../src/pages/SystemStatusPage";

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <SystemStatusPage />
    </QueryClientProvider>,
  );
}

function jsonResponse(body: unknown, status = 200) {
  return Promise.resolve(new Response(JSON.stringify(body), { status }));
}

describe("SystemStatusPage", () => {
  beforeEach(() => vi.stubGlobal("fetch", vi.fn()));
  afterEach(() => vi.unstubAllGlobals());

  it("shows a loading state first", () => {
    (fetch as ReturnType<typeof vi.fn>).mockReturnValue(new Promise(() => {}));
    renderPage();
    expect(screen.getAllByText("Checking…")).toHaveLength(2);
  });

  it("shows alive and ready states from the API", async () => {
    (fetch as ReturnType<typeof vi.fn>).mockImplementation((url: string) =>
      url.endsWith("/health")
        ? jsonResponse({ status: "ok", version: "9.9.9" })
        : jsonResponse({ status: "ready", checks: { database: "ok", migrations: "ok" } }),
    );
    renderPage();
    expect(await screen.findByText("Alive")).toBeInTheDocument();
    expect(screen.getByText("Version 9.9.9")).toBeInTheDocument();
    expect(await screen.findByText("Ready")).toBeInTheDocument();
  });

  it("shows not-ready details when the API answers 503", async () => {
    (fetch as ReturnType<typeof vi.fn>).mockImplementation((url: string) =>
      url.endsWith("/health")
        ? jsonResponse({ status: "ok", version: "1.0.0" })
        : jsonResponse({ status: "not_ready", checks: { database: "ok", migrations: "behind" } }, 503),
    );
    renderPage();
    expect(await screen.findByText("Not ready")).toBeInTheDocument();
    expect(screen.getByText(/Migrations: behind/)).toBeInTheDocument();
  });

  it("shows an error state when the API is unreachable", async () => {
    (fetch as ReturnType<typeof vi.fn>).mockRejectedValue(new TypeError("network down"));
    renderPage();
    await waitFor(() => expect(screen.getAllByText("Unavailable")).toHaveLength(2));
    expect(screen.getAllByText("Cannot reach the API")).toHaveLength(2);
  });
});
