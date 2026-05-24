import re
from email.parser import Parser
from email.utils import getaddresses


EMAIL_PATTERN = re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.IGNORECASE)


def parse_headers(raw_headers: str) -> dict[str, str]:
    if not raw_headers.strip():
        return {}
    message = Parser().parsestr(raw_headers)
    return {key.lower(): value for key, value in message.items()}


def extract_email(value: str) -> str:
    if not value:
        return ""
    parsed = getaddresses([value])
    if parsed and parsed[0][1]:
        return parsed[0][1].lower()
    match = EMAIL_PATTERN.search(value)
    return match.group(0).lower() if match else ""


def extract_emails(*values: str) -> list[str]:
    found: set[str] = set()
    for value in values:
        found.update(match.group(0).lower() for match in EMAIL_PATTERN.finditer(value or ""))
    return sorted(found)


def domain_from_email(email: str) -> str:
    if "@" not in email:
        return ""
    return email.rsplit("@", 1)[1].lower().strip(".")
