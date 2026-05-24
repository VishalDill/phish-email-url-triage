from app.detectors.rules import AnalysisContext, DETECTORS
from app.parsers.auth_parser import parse_authentication_results
from app.parsers.email_parser import extract_emails, parse_headers
from app.parsers.url_parser import extract_domains, extract_urls
from app.schemas import AnalysisRequest, AnalysisResponse, Indicators
from app.services.scoring import recommendations_for, score_findings


def analyze_message(payload: AnalysisRequest) -> AnalysisResponse:
    headers = parse_headers(payload.headers)
    sender = payload.sender or headers.get("from", "")
    reply_to = payload.reply_to or headers.get("reply-to", "")
    search_text = "\n".join([payload.headers, payload.subject, payload.body, *payload.urls])
    urls = extract_urls(search_text, payload.urls)
    domains = extract_domains(urls)
    auth_results = parse_authentication_results(headers)

    ctx = AnalysisContext(
        sender=sender,
        reply_to=reply_to,
        subject=payload.subject,
        body=payload.body,
        urls=urls,
        domains=domains,
        auth_results=auth_results,
    )

    findings = []
    for detector in DETECTORS:
        findings.extend(detector(ctx))
    findings = sorted(findings, key=lambda item: (-item.weight, item.id, item.evidence))
    score, verdict, breakdown = score_findings(findings)

    keywords = sorted(
        {
            keyword
            for finding in findings
            if finding.id.endswith("_language")
            for keyword in finding.evidence.split(", ")
            if keyword
        }
    )

    return AnalysisResponse(
        score=score,
        verdict=verdict,
        findings=findings,
        indicators=Indicators(
            urls=urls,
            domains=domains,
            email_addresses=extract_emails(payload.headers, payload.sender, payload.reply_to, payload.body),
            auth_results=auth_results,
            keywords=keywords,
        ),
        recommended_steps=recommendations_for(score, findings),
        score_breakdown=breakdown,
    )
