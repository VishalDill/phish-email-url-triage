from app.core.samples import SAMPLES
from app.schemas import AnalysisRequest
from app.services.analyzer import analyze_message


def analyze_sample(sample_id: str):
    sample = next(sample for sample in SAMPLES if sample.id == sample_id)
    return analyze_message(sample.request)


def finding_ids(response):
    return {finding.id for finding in response.findings}


def test_benign_message_returns_low_risk():
    response = analyze_sample("benign-newsletter")
    assert response.verdict == "low risk"
    assert response.score < 30
    assert response.findings == []


def test_malicious_message_returns_likely_phishing():
    response = analyze_sample("credential-phish")
    assert response.verdict == "likely phishing"
    assert response.score >= 70
    assert "credential_theft_language" in finding_ids(response)


def test_sender_reply_to_mismatch():
    response = analyze_message(
        AnalysisRequest(sender="Billing <billing@example.com>", reply_to="Support <help@gmail.com>")
    )
    assert "sender_reply_to_mismatch" in finding_ids(response)


def test_authentication_failure_parsing():
    response = analyze_message(
        AnalysisRequest(
            headers="Authentication-Results: mx; spf=fail smtp.mailfrom=bad.test; dkim=pass; dmarc=fail",
        )
    )
    ids = finding_ids(response)
    assert "spf_auth_failure" in ids
    assert "dmarc_auth_failure" in ids
    assert response.indicators.auth_results["dkim"] == "pass"


def test_raw_ip_url_detection():
    response = analyze_message(AnalysisRequest(body="Visit http://203.0.113.7/login"))
    assert "raw_ip_url" in finding_ids(response)


def test_punycode_detection():
    response = analyze_message(AnalysisRequest(urls=["https://xn--pple-43d.com/login"]))
    assert "punycode_domain" in finding_ids(response)


def test_shortened_url_detection():
    response = analyze_message(AnalysisRequest(urls=["https://bit.ly/aBc123"]))
    assert "shortened_url" in finding_ids(response)


def test_urgency_and_attachment_language_detection():
    response = analyze_message(
        AnalysisRequest(
            subject="Final notice",
            body="Open the attachment immediately and enable macros to view the invoice attached.",
        )
    )
    ids = finding_ids(response)
    assert "urgency_language" in ids
    assert "suspicious_attachment_language" in ids


def test_score_is_deterministic_and_capped():
    payload = AnalysisRequest(
        headers="Authentication-Results: mx; spf=fail; dkim=fail; dmarc=fail",
        sender="Security <security@paypa1-login.top>",
        reply_to="help@gmail.com",
        subject="URGENT final notice verify your account password immediately",
        body="Login at http://10.0.0.1/secure or https://bit.ly/pay-now and enable macros in the attached document.",
        urls=["https://xn--paypl-3ve.top/login"],
    )
    first = analyze_message(payload)
    second = analyze_message(payload)
    assert first.score == second.score
    assert first.score == 100
