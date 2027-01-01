from http.server import BaseHTTPRequestHandler
import json
import os
import sys
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(ROOT_DIR)
from engine import analyze_url, analyze_email

class handler(BaseHTTPRequestHandler):
    def do_GET(self):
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
