import re


AUTH_PATTERN = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z]+)", re.IGNORECASE)


def parse_authentication_results(headers: dict[str, str]) -> dict[str, str]:
    values = []
    for key, value in headers.items():
        if key.lower() == "authentication-results":
            values.append(value)
    joined = " ".join(values)
    results: dict[str, str] = {}
    for mechanism, result in AUTH_PATTERN.findall(joined):
        results[mechanism.lower()] = result.lower()
    return results
