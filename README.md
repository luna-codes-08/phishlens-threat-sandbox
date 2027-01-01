🛡️ PhishLens — Threat Intelligence & Phishing Forensic Sandbox

Python 3.11 • Vercel Serverless • MITRE ATT&CK® • DNS & Entropy Intel • Pytest CI/CD
Live Demo: phishlens-threat-sandbox.vercel.app (Update with your live Vercel URL after deployment)
PhishLens is a zero-trust, serverless Security Operations Center (SOC) triage and forensic analysis sandbox. Designed to safely inspect suspicious URLs and raw email headers without executing payloads or visiting malicious infrastructure, PhishLens automates Indicator of Compromise (IoC) extraction, DNS/entropy enrichment, and MITRE ATT&CK® mapping in real time.

🎯 Why This Project Matters (Security Engineering Highlights)

• Zero-Interaction Static Forensics: Eliminates analyst exposure to drive-by downloads and tracking pixels by parsing URL structures, Punycode encodings, and RFC-5322 email authentication headers offline.
• Algorithmic Brand & DGA Detection: Combines Levenshtein Edit Distance (to catch typosquatting against financial and enterprise targets) with Shannon Entropy scoring (to flag Domain Generation Algorithms).
• Actionable SOC Telemetry: Converts raw forensic heuristics into deterministic risk scores (0–100), clear verdicts (CLEAN, SUSPICIOUS, MALICIOUS), and structured JSON telemetry mapped to MITRE ATT&CK techniques.
• Production DevSecOps Pipeline: Modular Python engine validated on every commit via automated Pytest regression suites in GitHub Actions and deployed as stateless serverless functions on Vercel.

🏗️ System Architecture

Show Code

🧭 MITRE ATT&CK® Detection Coverage


Technique ID	Tactic / Technique Name	Forensic Detection Logic
T1566.001
	Spearphishing Attachment / Email	Detects SPF, DKIM, and DMARC authentication failures in email headers.
T1566.002
	Spearphishing Link	Flags credential-masking @ authority symbols and credential-harvesting URL lures.
T1036.005
	Match Legitimate Name or Location	Identifies Internationalized Domain Name (IDN) Homograph attacks (xn-- Punycode).
T1583.001
	Acquire Infrastructure: Domains	Computes Levenshtein edit distance (1–2) against protected banking and SaaS brands.
T1568.002
	Domain Generation Algorithms	Flags high subdomain Shannon entropy (>= 3.8) indicative of algorithmic domains.
T1071.001
	Application Layer Protocol: Web	Detects raw IPv4 and hexadecimal hostnames used to bypass domain reputation filters.
T1656
	Impersonation	Alerts on mismatches between display From and Reply-To email addresses.
T1204.002
	User Execution: Malicious File	Flags references to high-risk executable/script extensions (.exe, .ps1, .vbs, .iso, .lnk).

🧭 MITRE ATT&CK® Detection CoverageExport to Sheets

📂 Repository Structure

Show Code

🔌 REST API Usage

You can query the live serverless endpoint directly via curl or integrate it into SOAR playbooks:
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

🚀 Quick Deployment & Local Testing


Deploy to Vercel

1. Fork or clone this repository to your GitHub account.
2. Import the repository into Vercel.
3. Keep the default build settings (vercel.json handles all routing automatically) and click Deploy.

Run Security Tests Locally

bash
git clone https://github.com/luna-codes-08/phishlens-threat-sandbox.git
cd phishlens-threat-sandbox
pip install -r requirements.txt
pytest -v
Use code with caution.
