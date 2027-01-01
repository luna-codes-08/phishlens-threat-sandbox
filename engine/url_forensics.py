import re
from urllib.parse import urlparse
from .threat_intel import enrich_domain

PROTECTED_BRANDS = [
    "microsoft", "google", "paypal", "amazon", "apple", "netflix",
    "sbi", "hdfcbank", "icicibank", "axisbank", "github", "okta", "npci"
]

SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".zip", ".mov", ".work", ".click"}

def levenshtein(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein(s2, s1)
    if not s2:
        return len(s1)
    prev = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (c1 != c2)))
        prev = curr
    return prev[-1]

def analyze_url(raw_url: str) -> tuple:
    score = 0
    findings = []
    mitre = []

    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    full_lower = url.lower()

    if parsed.scheme == "http":
        score += 15
        findings.append("Unencrypted transport (HTTP instead of HTTPS)")

    if "@" in url:
        score += 35
        findings.append("Credential-masking '@' authority obfuscation detected")
        mitre.append("T1566.002 - Spearphishing Link")

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) or re.match(r"^0x[0-9a-f]+$", host):
        score += 45
        findings.append(f"Raw/Hex IP host ({host}) used to bypass domain reputation")
        mitre.append("T1071.001 - Web Protocols")

    if "xn--" in host:
        score += 50
        findings.append("IDN Homograph / Punycode spoofing ('xn--') detected")
        mitre.append("T1036.005 - Match Legitimate Name or Location")

    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            score += 20
            findings.append(f"High-abuse disposable TLD ({tld})")
            break

    if host.count(".") >= 3:
        score += 20
        findings.append(f"Excessive subdomain nesting ({host.count('.')} levels)")

    tokens = re.split(r"[.\-]", host)
    for token in tokens:
        for brand in PROTECTED_BRANDS:
            dist = levenshtein(token, brand)
            if token == brand and not (host.endswith(f"{brand}.com") or host.endswith(f"{brand}.co.in") or host.endswith(f"{brand}.org.in")):
                score += 40
                findings.append(f"Brand impersonation keyword '{brand}' on unofficial domain")
                mitre.append("T1583.001 - Acquire Infrastructure: Domains")
            elif 1 <= dist <= 2 and len(token) >= 4:
                score += 45
                findings.append(f"Typosquatting detected: '{token}' mimics '{brand}' (edit distance: {dist})")
                mitre.append("T1583.001 - Acquire Infrastructure: Domains")

    if any(k in full_lower for k in ["login", "verify", "secure", "update-kyc", "wallet", "signin", "mfa"]):
        score += 20
        findings.append("Credential harvesting lure keyword in URL")
        mitre.append("T1598.003 - Spearphishing Link")

    intel = enrich_domain(host)
    if intel["dga_suspected"]:
        score += 25
        findings.append(f"High subdomain Shannon entropy ({intel['subdomain_entropy']}) indicates possible DGA")
        mitre.append("T1568.002 - Domain Generation Algorithms")

    metadata = {
        "scheme": parsed.scheme,
        "path": parsed.path or "/",
        "threat_intel": intel
    }
    return score, findings, sorted(set(mitre)), metadata
