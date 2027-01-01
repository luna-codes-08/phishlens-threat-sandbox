# 🛡️ PhishLens — Phishing & Threat Forensic Sandbox

**Stack:** `Python 3.11` • `Vercel Serverless` • `MITRE ATT&CK` • `DNS & Entropy Intel` • `Pytest CI`

🌐 **Live App:** https://phishlens-threat-sandbox.vercel.app

---

## 🔍 Overview

**PhishLens** is a serverless SOC triage sandbox that inspects suspicious URLs and email headers without visiting malicious links. It automates IoC extraction, DNS lookups, and **MITRE ATT&CK** mapping.

---

## ⚡ Core Capabilities

- **🔒 Safe Static Analysis:** Parses URLs, Punycode, and email headers offline without triggering drive-by payloads.

- **🎯 Typosquatting & Homograph Checks:** Uses Levenshtein distance and `xn--` detection to catch spoofed banking and SaaS domains.

- **📡 DNS & DGA Telemetry:** Resolves live `A` records and scores subdomain Shannon entropy to spot algorithmic domains.

- **📧 Email Auth Forensics:** Validates `SPF`, `DKIM`, and `DMARC` headers, flags `From`/`Reply-To` mismatches, and scans embedded links.

- **⚙️ Automated DevSecOps:** Runs `pytest` checks via GitHub Actions on every push and deploys statelessly on Vercel.

---

## 🏗️ Architecture Flow

```text
[ index.html ] ---> [ api/scan.py ]
                          |
                          +--> url_forensics.py (Typosquat / Punycode)
                          +--> email_forensics.py (SPF / DKIM / DMARC)
                          +--> threat_intel.py (DNS / Shannon Entropy)
```

---

## 📂 Repository Layout

```text
phishlens-threat-sandbox/
├── .github/workflows/security-ci.yml
├── api/scan.py
├── engine/
│   ├── __init__.py
│   ├── url_forensics.py
│   ├── email_forensics.py
│   └── threat_intel.py
├── tests/test_forensics.py
├── index.html
├── requirements.txt
├── vercel.json
└── README.md
```

---

## 🧭 MITRE ATT&CK Mapping

- **T1566.001:** Spearphishing email authentication failures (`SPF`/`DKIM`/`DMARC`).

- **T1566.002:** Credential-masking `@` symbols and phishing URL lures.

- **T1036.005:** IDN Homograph spoofing via `xn--` Punycode domains.

- **T1583.001:** Brand typosquatting detected via Levenshtein edit distance.

- **T1568.002:** High subdomain Shannon entropy (`>= 3.8`) indicating DGA activity.

- **T1071.001:** Raw IPv4 or hex hostnames used to evade domain filters.

- **T1656:** Display `From` and `Reply-To` email header impersonation.

- **T1204.002:** References to risky attachments (`.exe`, `.ps1`, `.vbs`, `.iso`, `.lnk`).

---

## 🔌 API Example

```bash
curl -X POST https://phishlens-threat-sandbox.vercel.app/api/scan \
  -H "Content-Type: application/json" \
  -d '{"mode": "url", "artifact": "http://secure-hdfcbank-kyc.xyz"}'
```

---

## 🚀 Deploy & Test

1. Import **`phishlens-threat-sandbox`** into [Vercel](https://vercel.com) and click **Deploy**.
2. Run local regression tests with `pip install -r requirements.txt && pytest -v`.
