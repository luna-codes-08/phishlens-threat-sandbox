from http.server import BaseHTTPRequestHandler
import json
import os
import sys
import time
from urllib.parse import urlparse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(ROOT_DIR)
from engine import analyze_url, analyze_email

RECENT_SCANS = [
    {
        "timestamp": "2027-01-01 21:42:10 UTC",
        "artifact": "http://secure-hdfcbank-kyc.xyz",
        "mode": "URL",
        "verdict": "MALICIOUS",
        "threat_score": 95,
        "mitre": ["T1583.001", "T1598.003"]
    },
    {
        "timestamp": "2027-01-01 21:18:04 UTC",
        "artifact": "https://xn--pple-43d.com",
        "mode": "URL",
        "verdict": "MALICIOUS",
        "threat_score": 70,
        "mitre": ["T1036.005"]
    },
    {
        "timestamp": "2027-01-01 20:55:49 UTC",
        "artifact": "From: alert@sbi.co.in | Reply-To: drop@evil.tk (spf=fail)",
        "mode": "EMAIL",
        "verdict": "MALICIOUS",
        "threat_score": 100,
        "mitre": ["T1566.001", "T1656"]
    }
]

class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/api/feed":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"feed": RECENT_SCANS}).encode("utf-8"))
            return

        html_path = os.path.join(ROOT_DIR, "index.html")
        if os.path.exists(html_path):
            with open(html_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(content)
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"index.html not found in root folder")

    def do_POST(self):
        start = time.time()
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")

        mode = body.get("mode", "url").lower()
        artifact = body.get("artifact", "")

        if mode == "email":
            score, findings, mitre, metadata = analyze_email(artifact)
        else:
            score, findings, mitre, metadata = analyze_url(artifact)

        score = min(score, 100)
        verdict = "MALICIOUS" if score >= 60 else ("SUSPICIOUS" if score >= 25 else "CLEAN")
        scan_time_ms = round((time.time() - start) * 1000, 2)

        RECENT_SCANS.insert(0, {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            "artifact": (artifact[:52] + "...") if len(artifact) > 52 else artifact,
            "mode": mode.upper(),
            "verdict": verdict,
            "threat_score": score,
            "mitre": [m.split(" - ")[0] for m in mitre] if mitre else ["None"]
        })
        del RECENT_SCANS[15:]

        result = {
            "verdict": verdict,
            "threat_score": score,
            "mode": mode.upper(),
            "mitre_attack": mitre if mitre else ["None Detected"],
            "forensic_findings": findings if findings else ["No static or DNS indicators of compromise triggered."],
            "metadata": metadata,
            "scan_time_ms": scan_time_ms
        }

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(result).encode("utf-8"))
