import json
import os
from datetime import datetime

INC_ROOT = "/soc/incidents"
OUT_PATH = "/soc/ioc_feed.json"

def iso_to_dt(s: str) -> datetime:
    try:
        if len(s) >= 5 and (s[-5] in "+-") and s[-2:].isdigit():
            s = s[:-2] + ":" + s[-2:]
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return datetime.utcnow()

def classify_incident(inc: dict) -> str:
    sig = ((inc.get("alert") or {}).get("signature")) or ""
    if sig == "ICS ATTACK - MODBUS WRITE":
        return "ics_modbus_write"
    if "SSH BRUTE FORCE" in sig or "Failed password" in sig:
        return "ssh_bruteforce"
    if "ICS LAB TRAFFIC" in sig:
        return "ics_port_activity"
    return "other"

def main():
    iocs = {}  # ip -> record

    if not os.path.isdir(INC_ROOT):
        raise SystemExit(f"Missing {INC_ROOT}")

    for day in sorted(os.listdir(INC_ROOT)):
        day_dir = os.path.join(INC_ROOT, day)
        if not os.path.isdir(day_dir):
            continue

        for fn in os.listdir(day_dir):
            if not fn.endswith(".json"):
                continue
            path = os.path.join(day_dir, fn)

            try:
                with open(path, "r", encoding="utf-8") as f:
                    inc = json.load(f)
            except Exception:
                continue

            src_ip = (inc.get("source") or {}).get("ip")
            if not src_ip:
                continue

            ts = inc.get("timestamp", "")
            dt = iso_to_dt(ts) if ts else datetime.utcnow()

            alert = inc.get("alert") or {}
            sig = alert.get("signature", "unknown")
            sig_id = int(alert.get("signature_id", 0) or 0)
            sev = int(alert.get("severity", 3) or 3)

            itype = classify_incident(inc)

            rec = iocs.get(src_ip)
            if not rec:
                rec = {
                    "ip": src_ip,
                    "first_seen": dt.isoformat(),
                    "last_seen": dt.isoformat(),
                    "count": 0,
                    "max_severity": sev,
                    "types": {},       # type -> count
                    "signatures": {},  # "sig_id:sig" -> count
                }
                iocs[src_ip] = rec

            rec["count"] += 1
            rec["max_severity"] = max(rec["max_severity"], sev)
            rec["first_seen"] = min(rec["first_seen"], dt.isoformat())
            rec["last_seen"] = max(rec["last_seen"], dt.isoformat())

            rec["types"][itype] = rec["types"].get(itype, 0) + 1
            key = f"{sig_id}:{sig}"
            rec["signatures"][key] = rec["signatures"].get(key, 0) + 1

    # finalize
    out = []
    for ip, rec in iocs.items():
        sigs = sorted(rec["signatures"].items(), key=lambda x: x[1], reverse=True)
        types = sorted(rec["types"].items(), key=lambda x: x[1], reverse=True)

        rec["top_signatures"] = [{"sig": k, "count": v} for k, v in sigs[:5]]
        rec["top_types"] = [{"type": k, "count": v} for k, v in types[:5]]

        del rec["signatures"]
        del rec["types"]

        out.append(rec)

    out.sort(key=lambda r: r["count"], reverse=True)

    feed = {
        "feed_name": "ICS-LAB-IOC-FEED",
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "items": out,
    }

    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(feed, f, ensure_ascii=False, indent=2)

    print(f"[+] wrote {OUT_PATH} with {len(out)} IP(s)")

if __name__ == "__main__":
    main()

