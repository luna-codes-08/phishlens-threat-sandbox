from http.server import BaseHTTPRequestHandler
import json
import os
import sys
import time

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from engine import analyze_url, analyze_email

class handler(BaseHTTPRequestHandler):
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

        result = {
            "verdict": verdict,
            "threat_score": score,
            "mode": mode.upper(),
            "mitre_attack": mitre if mitre else ["None Detected"],
            "forensic_findings": findings if findings else ["No static or DNS indicators of compromise triggered."],
            "metadata": metadata,
            "scan_time_ms": round((time.time() - start) * 1000, 2)
        }

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(result).encode("utf-8"))
