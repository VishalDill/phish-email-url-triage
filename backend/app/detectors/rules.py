from dataclasses import dataclass

from app.parsers.email_parser import domain_from_email, extract_email
from app.parsers.url_parser import is_ip_hostname
from app.schemas import Finding

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
}

SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "top",
    "xyz",
    "click",
    "link",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "work",
    "support",
    "quest",
}

BRAND_TERMS = {
    "amazon",
    "apple",
    "bankofamerica",
    "chase",
    "docusign",
    "dropbox",
    "facebook",
    "github",
    "google",
    "icloud",
    "linkedin",
    "microsoft",
    "netflix",
    "office",
    "okta",
    "paypal",
}

URGENCY_TERMS = {
    "urgent",
    "immediately",
    "today",
    "within 24 hours",
    "final notice",
    "suspended",
    "locked",
    "terminated",
    "expire",
    "verify now",
}

CREDENTIAL_TERMS = {
    "password",
    "login",
    "sign in",
    "signin",
    "credentials",
    "verify your account",
    "confirm your account",
    "account verification",
    "secure portal",
}

ATTACHMENT_TERMS = {
    "invoice attached",
    "open the attachment",
    "attached document",
    "enable macros",
    "payment remittance",
    "purchase order attached",
    "view attachment",
}


@dataclass(frozen=True)
class AnalysisContext:
    sender: str
    reply_to: str
    subject: str
    body: str
    urls: list[str]
    domains: list[str]
    auth_results: dict[str, str]


def finding(
    id: str,
    title: str,
    severity: str,
    weight: int,
    evidence: str,
    explanation: str,
) -> Finding:
    return Finding(
        id=id,
        title=title,
        severity=severity,  # type: ignore[arg-type]
        weight=weight,
        evidence=evidence,
        explanation=explanation,
    )


def detect_sender_reply_to_mismatch(ctx: AnalysisContext) -> list[Finding]:
    sender_email = extract_email(ctx.sender)
    reply_email = extract_email(ctx.reply_to)
    if not sender_email or not reply_email:
        return []
    sender_domain = domain_from_email(sender_email)
    reply_domain = domain_from_email(reply_email)
    if sender_domain and reply_domain and sender_domain != reply_domain:
        return [
            finding(
                "sender_reply_to_mismatch",
                "Sender and reply-to domains differ",
                "medium",
                15,
                f"{sender_email} replies to {reply_email}",
                "Phishing messages often display one sender while directing replies to another domain.",
            )
        ]
    return []


def detect_punycode_or_idn(ctx: AnalysisContext) -> list[Finding]:
    findings = []
    for domain in ctx.domains:
        if "xn--" in domain:
            findings.append(
                finding(
                    "punycode_domain",
                    "Punycode or IDN domain detected",
                    "high",
                    18,
                    domain,
                    "Punycode domains can represent internationalized names that visually imitate trusted brands.",
                )
            )
    return findings


def detect_raw_ip_urls(ctx: AnalysisContext) -> list[Finding]:
    return [
        finding(
            "raw_ip_url",
            "URL uses a raw IP address",
            "high",
            20,
            domain,
            "Legitimate login flows rarely ask users to authenticate on raw IP address URLs.",
        )
        for domain in ctx.domains
        if is_ip_hostname(domain)
    ]


def detect_shorteners(ctx: AnalysisContext) -> list[Finding]:
    return [
        finding(
            "shortened_url",
            "Shortened URL detected",
            "medium",
            12,
            domain,
            "Shortened links hide the final destination and reduce user visibility before clicking.",
        )
        for domain in ctx.domains
        if domain in SHORTENER_DOMAINS
    ]


def detect_suspicious_tlds(ctx: AnalysisContext) -> list[Finding]:
    findings = []
    for domain in ctx.domains:
        tld = domain.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            findings.append(
                finding(
                    "suspicious_tld",
                    "Suspicious top-level domain",
                    "medium",
                    10,
                    domain,
                    "This top-level domain is commonly seen in low-cost abuse campaigns and should be reviewed carefully.",
                )
            )
    return findings


def detect_typosquatting(ctx: AnalysisContext) -> list[Finding]:
    findings = []
    for domain in ctx.domains + [domain_from_email(extract_email(ctx.sender))]:
        compact = domain.replace("-", "").replace(".", "").replace("0", "o").replace("1", "l")
        for brand in BRAND_TERMS:
            if brand in compact and not domain.endswith(f"{brand}.com") and domain != f"{brand}.com":
                findings.append(
                    finding(
                        "brand_lookalike_domain",
                        "Potential brand lookalike domain",
                        "high",
                        18,
                        domain,
                        "The domain resembles a well-known brand but is not the expected canonical domain.",
                    )
                )
                break
    return _dedupe(findings)


def detect_language(ctx: AnalysisContext) -> list[Finding]:
    text = f"{ctx.subject}\n{ctx.body}".lower()
    findings = []
    urgency_hits = sorted(term for term in URGENCY_TERMS if term in text)
    credential_hits = sorted(term for term in CREDENTIAL_TERMS if term in text)
    attachment_hits = sorted(term for term in ATTACHMENT_TERMS if term in text)
    if urgency_hits:
        findings.append(
            finding(
                "urgency_language",
                "Urgency or account pressure language",
                "medium",
                10,
                ", ".join(urgency_hits[:5]),
                "Urgent deadlines and account pressure are common social engineering patterns.",
            )
        )
    if credential_hits:
        findings.append(
            finding(
                "credential_theft_language",
                "Credential collection language",
                "high",
                16,
                ", ".join(credential_hits[:5]),
                "The message asks the user to sign in, verify, or provide account credentials.",
            )
        )
    if attachment_hits:
        findings.append(
            finding(
                "suspicious_attachment_language",
                "Suspicious attachment language",
                "medium",
                12,
                ", ".join(attachment_hits[:5]),
                "Attachment bait is often used to deliver malware or lure users into unsafe actions.",
            )
        )
    return findings


def detect_auth_failures(ctx: AnalysisContext) -> list[Finding]:
    findings = []
    for mechanism, result in sorted(ctx.auth_results.items()):
        if result in {"fail", "softfail", "permerror", "temperror"}:
            findings.append(
                finding(
                    f"{mechanism}_auth_failure",
                    f"{mechanism.upper()} authentication did not pass",
                    "high" if result == "fail" else "medium",
                    14 if result == "fail" else 8,
                    f"{mechanism}={result}",
                    "Authentication failures weaken confidence that the message was sent by the claimed domain.",
                )
            )
    return findings


def detect_domain_formatting(ctx: AnalysisContext) -> list[Finding]:
    findings = []
    for domain in ctx.domains:
        labels = domain.split(".")
        if any(label.startswith("-") or label.endswith("-") for label in labels):
            findings.append(
                finding(
                    "suspicious_domain_format",
                    "Suspicious domain formatting",
                    "medium",
                    8,
                    domain,
                    "Hyphen placement or unusual label formatting can indicate deceptive domain construction.",
                )
            )
        if domain.count("-") >= 2 or domain.count(".") >= 4:
            findings.append(
                finding(
                    "excessive_domain_segments",
                    "Domain has excessive separators",
                    "medium",
                    8,
                    domain,
                    "Many separators or nested labels can be used to obscure the registered domain.",
                )
            )
    return _dedupe(findings)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str]] = set()
    unique = []
    for item in findings:
        key = (item.id, item.evidence)
        if key not in seen:
            unique.append(item)
            seen.add(key)
    return unique


DETECTORS = [
    detect_sender_reply_to_mismatch,
    detect_punycode_or_idn,
    detect_raw_ip_urls,
    detect_shorteners,
    detect_suspicious_tlds,
    detect_typosquatting,
    detect_language,
    detect_auth_failures,
    detect_domain_formatting,
]
