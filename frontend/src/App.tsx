import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { SystemStatusPage } from "./pages/SystemStatusPage";

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false } },
});

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <Routes>
          <Route path="/status" element={<SystemStatusPage />} />
          <Route path="*" element={<Navigate to="/status" replace />} />
        </Routes>
      </BrowserRouter>
    </QueryClientProvider>
  );
}
