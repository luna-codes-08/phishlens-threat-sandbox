import re
from .url_forensics import analyze_url

def analyze_email(raw_email: str) -> tuple:
    score = 0
    findings = []
    mitre = []
    lower = raw_email.lower()

    if "spf=fail" in lower or "spf=softfail" in lower:
        score += 35
        findings.append("SPF validation failed (unauthorized sending server)")
        mitre.append("T1566.001 - Spearphishing Email")
    if "dkim=fail" in lower:
        score += 35
        findings.append("DKIM cryptographic signature verification failed")
    if "dmarc=fail" in lower:
        score += 40
        findings.append("DMARC policy alignment failed (high spoofing risk)")

    from_match = re.search(r"from:.*<([^>]+)>", lower)
    reply_match = re.search(r"reply-to:.*<([^>]+)>", lower)
    if from_match and reply_match and from_match.group(1) != reply_match.group(1):
        score += 35
        findings.append(f"Header mismatch: From ({from_match.group(1)}) != Reply-To ({reply_match.group(1)})")
        mitre.append("T1656 - Impersonation")

    if re.search(r"\.(exe|scr|js|vbs|bat|ps1|iso|hta|lnk)\b", lower):
        score += 50
        findings.append("High-risk executable/script attachment referenced")
        mitre.append("T1204.002 - Malicious File")

    if any(w in lower for w in ["urgent", "account suspended", "verify immediately", "wire transfer", "kyc expired"]):
        score += 20
        findings.append("Social engineering urgency / coercion trigger detected")

    urls = re.findall(r"https?://[^\s<>\"']+", raw_email)
    for u in urls[:3]:
        u_score, u_find, u_mitre, _ = analyze_url(u)
        score += u_score
        findings.extend([f"[Embedded URL] {f}" for f in u_find])
        mitre.extend(u_mitre)

    return score, findings, sorted(set(mitre)), {"extracted_urls": urls[:5]}
