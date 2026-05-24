from typing import Literal

from pydantic import BaseModel, Field

Verdict = Literal["low risk", "suspicious", "likely phishing"]
Severity = Literal["low", "medium", "high"]


class AnalysisRequest(BaseModel):
    headers: str = ""
    sender: str = ""
    reply_to: str = ""
    subject: str = ""
    body: str = ""
    urls: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    weight: int
    evidence: str
    explanation: str


class Indicators(BaseModel):
    urls: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    email_addresses: list[str] = Field(default_factory=list)
    auth_results: dict[str, str] = Field(default_factory=dict)
    keywords: list[str] = Field(default_factory=list)


class ScoreBreakdown(BaseModel):
    base_score: int = 0
    total_weight: int
    capped_score: int
    verdict_thresholds: dict[str, str]


class AnalysisResponse(BaseModel):
    score: int
    verdict: Verdict
    findings: list[Finding]
    indicators: Indicators
    recommended_steps: list[str]
    score_breakdown: ScoreBreakdown


class HealthResponse(BaseModel):
    status: str


class Sample(BaseModel):
    id: str
    label: str
    description: str
    request: AnalysisRequest
