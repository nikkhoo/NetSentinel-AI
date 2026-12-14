import { useQuery } from "@tanstack/react-query";
import { getHealth, getReady } from "../services/api";

export function useHealth() {
  return useQuery({ queryKey: ["system", "health"], queryFn: getHealth, refetchInterval: 15_000 });
}

export function useReady() {
  return useQuery({ queryKey: ["system", "ready"], queryFn: getReady, refetchInterval: 15_000 });
}
