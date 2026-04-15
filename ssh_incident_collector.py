import re
import json
import os
import time
import hashlib
from datetime import datetime

LOG_PATH = "/var/log/auth.log"
OUT_DIR = "/soc/incidents"
THROTTLE_SECONDS = 60

PAT = re.compile(r"Failed password for .* from (?P<ip>\d+\.\d+\.\d+\.\d+)")

last_emit = {}      # ip -> epoch seconds
seen_lines = set()  # small in-memory dedupe

def line_hash(s: str) -> str:
    return hashlib.sha1(s.encode("utf-8", errors="ignore")).hexdigest()

def follow(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.2)
                continue
            yield line

def write_incident(ip: str, raw: str):
    day = datetime.now().strftime("%Y%m%d")
    day_dir = os.path.join(OUT_DIR, day)
    os.makedirs(day_dir, exist_ok=True)
    ts = datetime.now().isoformat()

    incident = {
        "incident_id": f"sshfail-{int(time.time())}-{ip.replace('.','')}",
        "timestamp": ts,
        "source": {"ip": ip},
        "destination": {"ip": "192.168.63.131", "port": 22},
        "protocol": "TCP",
        "alert": {
            "signature": "SSH BRUTE FORCE (Failed password)",
            "signature_id": 2000001,
            "severity": 2
        },
        "evidence": {"auth_log_line": raw.strip()},
        "recommended_action": [
            "Verify if source is authorized",
            "If repeated, block via fail2ban",
            "Enforce key-only SSH & allowlist admin IPs"
        ],
    }

    path = os.path.join(day_dir, f"incident-{incident['incident_id']}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(incident, f, ensure_ascii=False, indent=2)
    print(f"[+] SSH incident saved: {path}")

def main():
    print("[*] Watching", LOG_PATH)

    for line in follow(LOG_PATH):
        m = PAT.search(line)
        if not m:
            continue

        h = line_hash(line)
        if h in seen_lines:
            continue
        seen_lines.add(h)
        # keep dedupe set from growing forever
        if len(seen_lines) > 2000:
            seen_lines.clear()

        ip = m.group("ip")
        now = int(time.time())
        prev = last_emit.get(ip, 0)
        if now - prev < THROTTLE_SECONDS:
            continue

        last_emit[ip] = now
        write_incident(ip, line)

if __name__ == "__main__":
    main()

