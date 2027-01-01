PhishLens — Threat Intelligence & Phishing Forensic Sandbox

Tech Stack: Python 3.11 | Vercel Serverless | MITRE ATT&CK | DNS & Entropy Intel | Pytest CI/CD
Live Demo: https://phishlens-threat-sandbox.vercel.app (Replace with your live Vercel URL after deployment)
PhishLens is a zero-trust, serverless Security Operations Center (SOC) triage and forensic analysis sandbox. It safely inspects suspicious URLs and raw email headers without visiting malicious links or executing payloads, automating Indicator of Compromise (IoC) extraction, live DNS enrichment, and MITRE ATT&CK mapping in real time.

Security Engineering Highlights

• Zero-Interaction Static Forensics: Eliminates analyst exposure to drive-by downloads and tracking pixels by parsing URL structures, Punycode encodings, and email authentication headers offline.
• Algorithmic Brand & DGA Detection: Combines Levenshtein Edit Distance (to catch typosquatting against financial and enterprise brands) with Shannon Entropy scoring (to flag Domain Generation Algorithms).
• Actionable SOC Telemetry: Converts raw forensic rules into deterministic risk scores (0–100), clear verdicts (CLEAN, SUSPICIOUS, MALICIOUS), and structured JSON telemetry mapped to MITRE ATT&CK techniques.
• Automated DevSecOps Pipeline: Modular Python engine validated on every commit via automated Pytest regression suites in GitHub Actions and deployed as stateless serverless functions on Vercel.

System Architecture

text
[ index.html (SOC Web Console) ]
        |
        |  POST /api/scan (JSON Payload)
        v
[ api/scan.py (Vercel Serverless Gateway) ]
        |
        +-- [ engine/url_forensics.py ]

        |     |-- Levenshtein Brand Typosquatting
        |     |-- IDN Punycode (xn--) Homograph Detection
        |     +-- Raw/Hex IP & '@' Authority Obfuscation
        |
        +-- [ engine/email_forensics.py ]

        |     |-- SPF / DKIM / DMARC Header Validation
        |     |-- From vs. Reply-To Spoofing Detection
        |     +-- High-Risk Attachment & Embedded URL Scan
        |
        +-- [ engine/threat_intel.py ]
              |-- Live DNS A-Record Resolution
              +-- Subdomain Shannon Entropy (DGA Detection)
Use code with caution.

Repository Structure

text
phishlens-threat-sandbox/
|-- .github/
|   +-- workflows/
|       +-- security-ci.yml      # Automated Pytest CI workflow
|-- api/
|   +-- scan.py                  # Vercel Python serverless API (/api/scan)
|-- engine/

|   |-- __init__.py              # Core package exports
|   |-- url_forensics.py         # URL, Punycode & Levenshtein engine
|   |-- email_forensics.py       # Email header & payload analyzer
|   +-- threat_intel.py          # Live DNS & Shannon entropy module
|-- tests/
|   +-- test_forensics.py        # Unit & adversarial payload test cases
|-- index.html                   # Zero-dependency SOC dashboard UI
|-- requirements.txt             # Python dependencies
|-- vercel.json                  # Serverless routing configuration
+-- README.md                    # Project documentation
Use code with caution.

MITRE ATT&CK Detection Coverage

• T1566.001 — Spearphishing Attachment / Email: Detects SPF, DKIM, and DMARC authentication failures in email headers.
• T1566.002 — Spearphishing Link: Flags credential-masking @ authority symbols and credential-harvesting URL lures.
• T1036.005 — Match Legitimate Name or Location: Identifies Internationalized Domain Name (IDN) Homograph attacks (xn-- Punycode).
• T1583.001 — Acquire Infrastructure (Domains): Computes Levenshtein edit distance against protected banking and enterprise brands.
• T1568.002 — Domain Generation Algorithms: Flags high subdomain Shannon entropy (>= 3.8) indicative of algorithmic domains.
• T1071.001 — Application Layer Protocol (Web): Detects raw IPv4 and hexadecimal hostnames used to bypass domain reputation filters.
• T1656 — Impersonation: Alerts on mismatches between display From and Reply-To email addresses.
• T1204.002 — User Execution (Malicious File): Flags references to high-risk executable or script attachments (.exe, .ps1, .vbs, .iso, .lnk).

REST API Usage

Query the live serverless endpoint directly via curl or integrate it into SOAR playbooks:
bash
curl -X POST https://phishlens-threat-sandbox.vercel.app/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "mode": "url",
    "artifact": "http://secure-hdfcbank-kyc.xyz"
  }'
Use code with caution.

Sample Telemetry Response

json
{
  "verdict": "MALICIOUS",
  "threat_score": 95,
  "mode": "URL",
  "mitre_attack": [
    "T1583.001 - Acquire Infrastructure: Domains",
    "T1598.003 - Spearphishing Link"
  ],
  "forensic_findings": [
    "Unencrypted transport (HTTP instead of HTTPS)",
    "High-abuse disposable TLD (.xyz)",
    "Brand impersonation keyword 'hdfcbank' on unofficial domain",
    "Credential harvesting lure keyword in URL"
  ],
  "scan_time_ms": 14.32
}
Use code with caution.

Quick Deployment & Local Testing


Deploy to Vercel

1. Fork or clone this repository to your GitHub account.
2. Import phishlens-threat-sandbox into Vercel (vercel.com/new).
3. Leave all build settings as default (vercel.json handles routing automatically) and click Deploy.

Run Security Tests Locally

bash
git clone https://github.com/luna-codes-08/phishlens-threat-sandbox.git
cd phishlens-threat-sandbox
pip install -r requirements.txt
pytest -v
Use code with caution.
