import type { AnalysisRequest, AnalysisResponse, Sample } from "@/lib/types";

const API_BASE_URL = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...init?.headers,
    },
  });
  if (!response.ok) {
    throw new Error(`Request failed with status ${response.status}`);
  }
  return response.json() as Promise<T>;
}

export async function analyzeMessage(payload: AnalysisRequest): Promise<AnalysisResponse> {
  return requestJson<AnalysisResponse>("/api/analyze", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function fetchSamples(): Promise<Sample[]> {
  return requestJson<Sample[]>("/api/samples");
}
