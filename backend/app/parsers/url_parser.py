import ipaddress
import re
from urllib.parse import urlparse


URL_PATTERN = re.compile(r"\bhttps?://[^\s<>'\")]+", re.IGNORECASE)


def extract_urls(text: str, explicit_urls: list[str] | None = None) -> list[str]:
    urls = set(explicit_urls or [])
    urls.update(match.group(0).rstrip(".,;!") for match in URL_PATTERN.finditer(text or ""))
    return sorted(urls)


def normalize_hostname(url: str) -> str:
    parsed = urlparse(url if "://" in url else f"http://{url}")
    return (parsed.hostname or "").lower().strip(".")


def extract_domains(urls: list[str]) -> list[str]:
    return sorted({host for url in urls if (host := normalize_hostname(url))})


def is_ip_hostname(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False
