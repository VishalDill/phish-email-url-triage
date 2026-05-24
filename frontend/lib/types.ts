export type Verdict = "low risk" | "suspicious" | "likely phishing";
export type Severity = "low" | "medium" | "high";

export type AnalysisRequest = {
  headers: string;
  sender: string;
  reply_to: string;
  subject: string;
  body: string;
  urls: string[];
};

export type Finding = {
  id: string;
  title: string;
  severity: Severity;
  weight: number;
  evidence: string;
  explanation: string;
};

export type Indicators = {
  urls: string[];
  domains: string[];
  email_addresses: string[];
  auth_results: Record<string, string>;
  keywords: string[];
};

export type ScoreBreakdown = {
  base_score: number;
  total_weight: number;
  capped_score: number;
  verdict_thresholds: Record<string, string>;
};

export type AnalysisResponse = {
  score: number;
  verdict: Verdict;
  findings: Finding[];
  indicators: Indicators;
  recommended_steps: string[];
  score_breakdown: ScoreBreakdown;
};

export type Sample = {
  id: string;
  label: string;
  description: string;
  request: AnalysisRequest;
};
