import math
import socket
from collections import Counter

def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)

def enrich_domain(hostname: str) -> dict:
    if not hostname:
        return {"resolved_ips": [], "dns_status": "INVALID_HOST", "entropy": 0.0}

    entropy = shannon_entropy(hostname.split(".")[0])
    resolved_ips = []
    dns_status = "NXDOMAIN_OR_UNRESOLVED"

    try:
        socket.setdefaulttimeout(2.0)
        _, _, ip_list = socket.gethostbyname_ex(hostname)
        resolved_ips = ip_list[:5]
        dns_status = "ACTIVE_A_RECORD"
    except Exception:
        pass

    return {
        "hostname": hostname,
        "resolved_ips": resolved_ips,
        "dns_status": dns_status,
        "subdomain_entropy": entropy,
        "dga_suspected": entropy >= 3.8
    }
