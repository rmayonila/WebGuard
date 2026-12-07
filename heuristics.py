import ipaddress
import re
from difflib import SequenceMatcher
from urllib.parse import urlsplit

import tldextract


BRAND_NAMES = (
    "adobe",
    "amazon",
    "apple",
    "bankofamerica",
    "chase",
    "dropbox",
    "facebook",
    "google",
    "instagram",
    "linkedin",
    "microsoft",
    "netflix",
    "paypal",
    "wellsfargo",
    "yahoo",
)
SUSPICIOUS_TERMS = (
    "account",
    "authenticate",
    "billing",
    "confirm",
    "credential",
    "invoice",
    "login",
    "password",
    "payment",
    "recover",
    "security",
    "signin",
    "verify",
    "wallet",
)
RISK_WEIGHTS = {
    "lookalike_domain": 25,
    "url_structure": 15,
    "suspicious_keywords": 15,
    "threat_intelligence": 45,
}
DOMAIN_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def _evidence(category, state, title, detail):
    return {
        "category": category,
        "state": state,
        "title": title,
        "detail": detail,
    }


def _registrable_domain(hostname):
    extracted = DOMAIN_EXTRACTOR(hostname)
    if extracted.domain:
        return extracted.domain.encode("idna").decode("ascii").lower()
    return hostname.lower()


def _typosquatting_match(hostname):
    registrable = _registrable_domain(hostname)
    normalized_candidate = registrable.replace("-", "").replace("_", "")
    labels = hostname.split(".")
    candidate_parts = [
        part
        for label in labels[:-1]
        for part in label.replace("_", "-").split("-")
        if part
    ]

    for brand in BRAND_NAMES:
        if registrable == brand:
            continue
        if brand in normalized_candidate:
            return brand
        if any(brand in label.replace("-", "") for label in labels[:-1]):
            return brand
        if any(
            len(part) >= 4
            and SequenceMatcher(None, part, brand).ratio() >= 0.78
            for part in candidate_parts
        ):
            return brand
        if (
            len(normalized_candidate) >= 4
            and SequenceMatcher(None, normalized_candidate, brand).ratio() >= 0.78
        ):
            return brand
    return None


def assess_url_risk(evidence, false_positive_categories=()):
    false_positives = set(false_positive_categories)
    score = 0
    basis = []
    for item in evidence:
        if not isinstance(item, dict):
            continue
        category = item.get("category", "")
        state = item.get("state", "")
        weight = RISK_WEIGHTS.get(category, 0)
        is_false_positive = state == "flagged" and category in false_positives
        points = weight if state == "flagged" and not is_false_positive else 0
        score += points
        basis.append(
            {
                "category": category,
                "title": item.get("title", category),
                "state": state,
                "weight": weight,
                "points": points,
                "false_positive": is_false_positive,
            }
        )

    return {
        "risk_score": min(score, 100),
        "recommended_verdict": "SUSPICIOUS" if score else "SAFE",
        "basis": basis,
    }


def analyze_url(raw_url, threat_lookup=None, threat_lookup_requested=False):
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("Enter a URL to analyze.")
    if len(raw_url) > 2048:
        raise ValueError("The URL must be 2,048 characters or fewer.")

    raw_url = raw_url.strip()
    try:
        parsed = urlsplit(raw_url)
        hostname = (parsed.hostname or "").rstrip(".").lower()
        parsed.port
    except ValueError as exc:
        raise ValueError("Enter a valid HTTP or HTTPS URL.") from exc

    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise ValueError("Enter a complete URL beginning with http:// or https://.")

    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Enter a valid hostname.") from exc
    labels_for_validation = ascii_hostname.split(".")
    invalid_domain = (
        len(ascii_hostname) > 253
        or any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            for label in labels_for_validation
        )
        or not re.fullmatch(r"[a-zA-Z0-9.-]+", ascii_hostname)
    )
    if invalid_domain:
        try:
            ipaddress.ip_address(hostname.strip("[]"))
        except ValueError as exc:
            raise ValueError("Enter a valid domain.") from exc

    evidence = []
    matched_brand = _typosquatting_match(hostname)
    if matched_brand:
        evidence.append(
            _evidence(
                "lookalike_domain",
                "flagged",
                "Possible look-alike brand domain",
                f"The hostname resembles or embeds the brand name '{matched_brand}'. "
                "Verify the registered domain before trusting it.",
            )
        )
    elif "xn--" in hostname:
        evidence.append(
            _evidence(
                "lookalike_domain",
                "flagged",
                "Punycode hostname",
                "An encoded internationalized hostname can visually resemble another domain.",
            )
        )
    else:
        evidence.append(
            _evidence(
                "lookalike_domain",
                "clear",
                "No configured brand look-alike detected",
                "No close match from WebGuard's built-in brand list was found. "
                "This check is not exhaustive.",
            )
        )

    structure_alerts = []
    labels = hostname.split(".")
    if len(labels) >= 5:
        structure_alerts.append(
            f"hostname contains {len(labels) - 2} subdomain labels"
        )
    if len(raw_url) > 180:
        structure_alerts.append(f"URL is {len(raw_url)} characters long")
    if parsed.username is not None or parsed.password is not None:
        structure_alerts.append("URL contains user information before the hostname")
    if parsed.scheme.lower() == "http":
        structure_alerts.append("connection uses HTTP rather than HTTPS")
    if parsed.query.count("&") >= 7:
        structure_alerts.append("query string has at least eight parameters")
    port = parsed.port
    if port is not None and port not in {80, 443}:
        structure_alerts.append(f"URL uses non-standard port {port}")

    evidence.append(
        _evidence(
            "url_structure",
            "flagged" if structure_alerts else "clear",
            "URL structure reviewed",
            "; ".join(structure_alerts)
            if structure_alerts
            else "No unusually long URL, excessive subdomains, embedded credentials, "
            "or other configured structure signals were detected.",
        )
    )

    path_and_query = f"{parsed.path} {parsed.query}".casefold()
    matched_terms = sorted(
        term for term in SUSPICIOUS_TERMS if term in path_and_query
    )
    evidence.append(
        _evidence(
            "suspicious_keywords",
            "flagged" if matched_terms else "clear",
            "Suspicious keyword scan",
            "Found: " + ", ".join(matched_terms)
            if matched_terms
            else "No configured credential or account-action keywords were found "
            "in the path or query string.",
        )
    )

    if not threat_lookup_requested:
        threat_result = {
            "status": "not_queried",
            "summary": "Not queried. No threat-intelligence lookup was requested.",
        }
    elif threat_lookup is None:
        threat_result = {
            "status": "not_configured",
            "summary": "Threat-intelligence credentials are not configured; no external query was made.",
        }
    else:
        threat_result = threat_lookup(hostname)

    threat_state = {
        "listed": "flagged",
        "not_listed": "clear",
        "not_configured": "not_configured",
        "not_queried": "not_queried",
        "unavailable": "unavailable",
    }.get(threat_result["status"], "unavailable")
    evidence.append(
        _evidence(
            "threat_intelligence",
            threat_state,
            "Threat-intelligence lookup",
            threat_result["summary"],
        )
    )

    risk_assessment = assess_url_risk(evidence)
    return {
        "url": raw_url,
        "hostname": hostname,
        "has_typosquatting": matched_brand is not None,
        "threat_status": threat_result["status"],
        "evidence": evidence,
        "risk_assessment": risk_assessment,
    }
