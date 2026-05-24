from app.schemas import Finding, ScoreBreakdown, Verdict

THRESHOLDS = {
    "low risk": "0-29",
    "suspicious": "30-69",
    "likely phishing": "70-100",
}


def score_findings(findings: list[Finding]) -> tuple[int, Verdict, ScoreBreakdown]:
    total = sum(finding.weight for finding in findings)
    score = min(100, total)
    if score >= 70:
        verdict: Verdict = "likely phishing"
    elif score >= 30:
        verdict = "suspicious"
    else:
        verdict = "low risk"
    return (
        score,
        verdict,
        ScoreBreakdown(
            total_weight=total,
            capped_score=score,
            verdict_thresholds=THRESHOLDS,
        ),
    )


def recommendations_for(score: int, findings: list[Finding]) -> list[str]:
    steps = ["Do not click links or open attachments until the message is verified."]
    finding_ids = {finding.id for finding in findings}
    if score >= 70:
        steps.append("Report the message to your security or IT team and preserve the full headers.")
        steps.append("If credentials were entered, reset the affected password and review account activity.")
    elif score >= 30:
        steps.append("Verify the sender through a known-good channel before responding.")
        steps.append("Hover or copy links into a safe analysis environment before visiting them.")
    else:
        steps.append("No strong phishing indicators were found, but continue to verify unexpected requests.")
    if any("auth_failure" in finding_id for finding_id in finding_ids):
        steps.append("Compare SPF, DKIM, and DMARC results with the claimed sending domain.")
    if "raw_ip_url" in finding_ids or "shortened_url" in finding_ids:
        steps.append("Avoid using obscured or raw-IP links for authentication workflows.")
    return steps
