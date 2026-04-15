import json
import os
import time
import hashlib
from datetime import datetime


SIGNATURE_TYPE_MAP = {
    'ICS LAB TRAFFIC DETECTED': 'ics_port_activity',
    'ICS VALIDATE 5020 TCP': 'ics_port_activity',
    'ICS Modbus Write Single Register': 'ics_modbus_write',
    'ICS Modbus Write Multiple Registers': 'ics_modbus_write',
}

EVE_PATH = "/soc/suricata/eve.json"
OUT_DIR = "/soc/incidents"

os.makedirs(OUT_DIR, exist_ok=True)

def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()

def new_incident_id(ts: str, src: str, dst: str, sig_id: int) -> str:
    base = f"{ts}|{src}|{dst}|{sig_id}"
    return hashlib.sha1(base.encode("utf-8")).hexdigest()[:12]

def write_incident(incident: dict):
    day = datetime.now().strftime("%Y%m%d")
    day_dir = os.path.join(OUT_DIR, day)
    os.makedirs(day_dir, exist_ok=True)

    fname = f"incident-{incident['incident_id']}.json"
    path = os.path.join(day_dir, fname)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(incident, f, ensure_ascii=False, indent=2)
    print(f"[+] incident saved: {path}")

def follow(path: str):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.2)
                continue
            yield line

def main():
    print("[*] Watching:", EVE_PATH)
    seen = set()

    for line in follow(EVE_PATH):
        line = line.strip()
        if not line:
            continue

        # eve.json is JSON-per-line
        try:
            ev = json.loads(line)
        except Exception:
            continue

        if ev.get("event_type") != "alert":
            continue

        alert = ev.get("alert", {})
        ts = ev.get("timestamp", datetime.utcnow().isoformat() + "Z")
        src = f"{ev.get('src_ip')}:{ev.get('src_port')}"
        dst = f"{ev.get('dest_ip')}:{ev.get('dest_port')}"
        sig = alert.get("signature", "unknown")
        sig_id = int(alert.get("signature_id", 0))
        sev = int(alert.get("severity", 3))

        incident_id = new_incident_id(ts, src, dst, sig_id)
        if incident_id in seen:
            continue
        seen.add(incident_id)

        incident = {
            "incident_id": incident_id,
            "type": SIGNATURE_TYPE_MAP.get(sig, "ics_port_activity"),
            "timestamp": ts,
            "source": {"ip": ev.get("src_ip"), "port": ev.get("src_port")},
            "destination": {"ip": ev.get("dest_ip"), "port": ev.get("dest_port")},
            "protocol": ev.get("proto"),
            "sensor": {"host": os.uname().nodename, "iface": ev.get("in_iface")},
            "alert": {
                "signature": sig,
                "signature_id": sig_id,
                "severity": sev,
                "action": alert.get("action", "allowed"),
            },
            "asset_context": {
                "asset_name": "ICS-PLC-SIM",
                "service": "Modbus-TCP",
                "lab_port": ev.get("dest_port"),
            },
            "evidence": {
                "eve_line_sha256": sha256_text(line),
            },
            "recommended_action": [
                "Verify if Modbus write/replay occurred",
                "Identify attacker host and isolate from ICS VLAN",
                "Apply allowlist or block attacker IP temporarily",
            ],
        }

        write_incident(incident)

if __name__ == "__main__":
    if not os.path.exists(EVE_PATH):
        raise SystemExit(f"EVE_PATH not found: {EVE_PATH}")
    main()
